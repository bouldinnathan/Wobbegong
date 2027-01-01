//! Serverless Spaces, `SenderKey` Channels, Threads, Ed25519 Reactions, Delete Tombstones,
//! Cryptographic Member Epoch Revocation, and `SFrame`-style Encrypted Voice/Screen Calls.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::{Arc, Weak};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::SigningKey;
use futures_util::{StreamExt, stream};
use serde_json::json;
use wbg_crypto::{
    AccountId, AttachmentCapability, BlobCid, ChannelCiphertext, CryptoError, DoubleRatchetSession,
    IdentityDescriptor, MediaKey, SUITE_TAG, SenderKeyDistribution, SenderKeyRecipientState,
    SenderKeyState, SpaceEpochBundle, SpaceEpochKey, decode_wbg0_cbor_string, decrypt_call_frame,
    decrypt_media, encode_wbg0_cbor_string, encrypt_call_frame, encrypt_media,
    reconstruct_encrypted_chunks,
};
use wbg_dht::{
    DhtSchema, RecordCapability, SPACE_EPOCH_BUNDLE_SUBKEY, SPACE_HISTORY_SUBKEY,
    SPACE_METADATA_SUBKEY, SignedSubkey, create_space_manifest,
};
use wbg_overlay::{AppMessage, PrivateRoute};
use wbg_vault::{
    ChannelKind, ChannelRecord, DmSessionRecord, MessageRecord, MessageScopeKind, ReceiptState,
    SenderKeyRecord, SpaceRecord, VaultDb, VaultError,
};
use zeroize::{Zeroize, Zeroizing};
use zune_core::{bytestream::ZCursor, options::DecoderOptions};

use crate::error::{DaemonError, Result};
use crate::service::{
    DaemonCore, UnlockedRuntime, decode_cbor_slice, edit_signing_transcript, encode_cbor_vec,
    media_replica_handle, random_hex_8, saved_media_handle, unix_ms,
    wrap_dm_ratchet_payload_for_contact,
};
use crate::space_posts;
use crate::types::{
    ActiveCallView, ActiveCallsResponse, CallRoomRequest, ChannelEnvelopeResponse,
    ChannelFrameBundle, ChannelView, ChannelWirePayload, CreateChannelRequest, CreateSpaceRequest,
    DeleteMessageResponse, DmWirePayload, EditMessageRequest, InviteSpaceMemberRequest,
    InviteSpaceMemberResponse, JoinCallResponse, JoinSpaceRequest, KnownPeerEndpoint,
    LeaveCallResponse, MessageEnvelopeResponse, MessagesListResponse, PendingSpaceInvitation,
    ReactMessageRequest, ReactMessageResponse, RevokeSpaceMemberRequest, RevokeSpaceMemberResponse,
    ScreenStopDispatch, SendCallFrameRequest, SendCallFrameResponse, SendChannelMessageRequest,
    SpaceChannelSyncLog, SpaceEnvelopeResponse, SpaceHistoryMessage, SpaceHistoryPointer,
    SpaceHistoryReaction, SpaceHistorySnapshot, SpaceJoinReview, SpaceSyncPackage, SpaceView,
    SpacesListResponse, TypingRequest, TypingResponse,
};

const SPACE_OWNER_SLOTS: u16 = 8;

// Reuse the exact live edit signature and public descriptor. No routes,
// previous text or unrelated attachment metadata belong in a proof.
fn channel_edit_proof(signature: &[u8], author: &IdentityDescriptor) -> Result<Vec<u8>> {
    let mut proof = signature.to_vec();
    proof.extend_from_slice(&author.to_bytes()?);
    Ok(proof)
}

fn verifies_channel_edit(
    proof: &[u8],
    channel: &str,
    message: &str,
    author: &str,
    body: &str,
    at: u64,
) -> bool {
    if proof.len() > 16 * 1024 || body.len() > 64 * 1024 || at > i64::MAX as u64 {
        return false;
    }
    let Some((signature, descriptor)) = proof.split_first_chunk::<64>() else {
        return false;
    };
    let Ok(identity) = IdentityDescriptor::from_bytes(descriptor) else {
        return false;
    };
    let id = identity.account_id();
    id.to_wbg0_string() == author
        && identity
            .verify_message(
                &edit_signing_transcript("channel", channel, message, &id.to_bytes(), body, at),
                signature,
            )
            .is_ok()
}

pub(crate) fn saved_edit_proof(vault: &VaultDb, rec: &MessageRecord) -> Result<Option<Vec<u8>>> {
    let Some(at) = rec
        .edited_at_ms
        .filter(|_| !rec.deleted && rec.scope_kind == MessageScopeKind::Channel)
    else {
        return Ok(None);
    };
    Ok(vault.channel_edit_proof(&rec.message_id)?.filter(|proof| {
        verifies_channel_edit(
            proof,
            &rec.scope_id,
            &rec.message_id,
            &rec.sender_id,
            &rec.body,
            at,
        )
    }))
}

// An older writer may omit a proof. A malformed or mismatched one cannot
// silently become an older, unverified claim.
fn history_edit_proof(message: &SpaceHistoryMessage) -> std::result::Result<Option<Vec<u8>>, ()> {
    if message.deleted {
        return Ok(None);
    }
    let Some(encoded) = &message.edit_proof else {
        return Ok(None);
    };
    let at = message.edited_at_ms.ok_or(())?;
    if encoded.len() > 16_384usize.div_ceil(3) * 4 {
        return Err(());
    }
    let proof = STANDARD.decode(encoded).map_err(|_| ())?;
    if !verifies_channel_edit(
        &proof,
        &message.channel_id,
        &message.message_id,
        &message.sender_id,
        &message.body,
        at,
    ) {
        return Err(());
    }
    Ok(Some(proof))
}

#[test]
fn space_edit_proof_binds_author_channel_message_body_and_time() {
    let author = wbg_crypto::IdentityKeyPair::generate().unwrap();
    let descriptor = author.descriptor();
    let id = descriptor.account_id();
    let signed = author.sign(&edit_signing_transcript(
        "channel",
        "a",
        "m",
        &id.to_bytes(),
        "safe",
        42,
    ));
    let proof = channel_edit_proof(&signed, &descriptor).unwrap();
    let mut row = SpaceHistoryMessage {
        message_id: "m".into(),
        channel_id: "a".into(),
        thread_root_id: None,
        reply_to_id: None,
        sender_id: id.to_wbg0_string(),
        sender_alias: "Alias".into(),
        body: "safe".into(),
        attachments_json: "[]".into(),
        embed_json: String::new(),
        deleted: false,
        created_at_ms: 40,
        edited_at_ms: Some(42),
        post_proof: None,
        edit_proof: Some(STANDARD.encode(&proof)),
        reactions: vec![],
    };
    assert_eq!(history_edit_proof(&row), Ok(Some(proof)));
    for field in [
        "body",
        "sender_id",
        "channel_id",
        "message_id",
        "edited_at_ms",
        "edit_proof",
    ] {
        let mut changed = row.clone();
        match field {
            "body" => changed.body.push('!'),
            "sender_id" => changed.sender_id.push('!'),
            "channel_id" => changed.channel_id.push('!'),
            "message_id" => changed.message_id.push('!'),
            "edited_at_ms" => changed.edited_at_ms = Some(43),
            _ => changed.edit_proof = Some("malformed".into()),
        }
        assert!(history_edit_proof(&changed).is_err(), "{field}");
    }
    row.edit_proof = None;
    assert_eq!(history_edit_proof(&row), Ok(None));
    row.deleted = true;
    row.edit_proof = Some("malformed".into());
    assert_eq!(history_edit_proof(&row), Ok(None));
}

/// An in-flight channel action belongs to one local membership. Rejoining
/// from the same invitation need not change the owner's key epoch.
pub(crate) struct SpaceAccess {
    id: String,
    revision: u64,
}

impl SpaceAccess {
    fn capture(vault: &VaultDb, id: &str) -> Result<Self> {
        Ok(Self {
            id: id.to_owned(),
            revision: vault.space_access_revision(id)?,
        })
    }

    pub(crate) fn current(&self, vault: &VaultDb) -> bool {
        vault
            .space_access_revision(&self.id)
            .is_ok_and(|v| v == self.revision)
    }
}

/// A history download may span a vault lock or local exit. Never keep the
/// unlocked vault alive just to finish the download.
pub(crate) struct SpaceHistoryRead {
    vault: Weak<VaultDb>,
    access: SpaceAccess,
    epoch: u64,
}

/// A successor can build on a fully merged pointer or on a confirmed empty
/// slot. An unreadable snapshot never produces a base for publication.
struct SpaceHistoryBase {
    read: SpaceHistoryRead,
    pointer: Option<SignedSubkey>,
}

impl SpaceHistoryRead {
    pub(crate) fn capture(vault: &Arc<VaultDb>, space: &SpaceRecord) -> Result<Self> {
        Ok(Self {
            vault: Arc::downgrade(vault),
            access: SpaceAccess::capture(vault, &space.space_id)?,
            epoch: space.epoch,
        })
    }

    pub(crate) fn current(&self, rt: &UnlockedRuntime) -> Result<bool> {
        if !self.vault.ptr_eq(&Arc::downgrade(&rt.vault)) || !self.access.current(&rt.vault) {
            return Ok(false);
        }
        let Some(space) = rt.vault.get_space(&self.access.id)? else {
            return Ok(false);
        };
        Ok(space.epoch == self.epoch
            && DaemonCore::ensure_active_space_member(&space, &rt.account_id_str).is_ok())
    }
}

const SPACE_CHANNEL_SYNC_SUBKEY: u16 = 2;
const SPACE_HISTORY_SNAPSHOT_MIME: &str = "application/x-wbg-space-history";
const SPACE_HISTORY_BLOB_KEY_DOMAIN: &str = "wbg.v0.space-history-blob-aead-v1";
const SPACE_HISTORY_AAD_DOMAIN: &[u8] = b"wbg.v0.space-history-aad-v1\0";
const SPACE_HISTORY_CAP_DOMAIN: &str = "wbg.v0.space-history-v1";
const SPACE_HISTORY_WRITER_DOMAIN: &str = "wbg.v0.space-history-writer-sk-v1";
const MAX_SYNC_LOG_FRAMES: usize = 32;
const MAX_SYNC_LOG_CBOR_BYTES: usize = 24 * 1024;
const REACTION_SIG_DOMAIN: &[u8] = b"wbg.v0.reaction-sig\0";
const TOMBSTONE_SIG_DOMAIN: &[u8] = b"wbg.v0.tombstone-sig\0";
const CHANNEL_DIRECTORY_SIG_DOMAIN: &[u8] = b"wbg.v0.space-channel-directory-v1\0";
const CALL_CTRL_JOIN: &str = "join";
#[path = "group_calls.rs"]
pub(crate) mod group_calls;
const CALL_CTRL_LEAVE: &str = "leave";
const CALL_CAMERA: &str = "camera";
const BROADCAST_PREFIX: &str = "broadcast-";
const PICTURE_FRAME_DISPATCH_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_CONCURRENT_PICTURE_FRAME_ROUTES: usize = 4;
const MAX_CAMERA_BYTES: usize = 48 * 1024;
const MAX_CAMERA_WIDTH: usize = 320;
const MAX_CAMERA_HEIGHT: usize = 240;

/// Resolved cryptographic context for an encrypted voice/screen call room.
struct ResolvedCallRoom {
    space: bool,
    epoch_key: SpaceEpochKey,
    recipient_ids: Vec<String>,
}

#[derive(Clone, Copy)]
enum CallAction {
    Presence,
    Media,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct CallReceiveState {
    replay_window: Option<(u64, u64)>,
    last_control: u64,
    last_screen: u64,
    last_camera: u64,
    joined: bool,
}

impl CallReceiveState {
    fn after_frame(mut self, kind: &str, seq: u64) -> Result<Option<Self>> {
        let window = advance_call_replay_window(self.replay_window, seq)?;
        if seq <= self.last_control
            || (kind == "screen" && seq <= self.last_screen)
            || (kind == CALL_CAMERA && seq <= self.last_camera)
        {
            return Ok(None);
        }
        self.replay_window = Some(window);
        match kind {
            CALL_CTRL_JOIN | CALL_CTRL_LEAVE => {
                self.last_control = seq;
                self.joined = kind == CALL_CTRL_JOIN;
            }
            "screen" => self.last_screen = seq,
            CALL_CAMERA => self.last_camera = seq,
            _ => {}
        }
        Ok(Some(self))
    }
}

fn advance_call_replay_window(current: Option<(u64, u64)>, seq: u64) -> Result<(u64, u64)> {
    if seq == 0 {
        return Err(DaemonError::Crypto(CryptoError::DuplicateOrReplayMessage));
    }
    match current {
        None => Ok((seq, 1u64)),
        Some((highest, mask)) if seq > highest => {
            let shift = seq - highest;
            let new_mask = if shift >= 64 {
                1u64
            } else {
                (mask << shift) | 1u64
            };
            Ok((seq, new_mask))
        }
        Some((highest, mask)) => {
            let diff = highest - seq;
            if diff >= 64 {
                return Err(DaemonError::Crypto(CryptoError::DuplicateOrReplayMessage));
            }
            let bit = 1u64 << diff;
            if (mask & bit) != 0 {
                return Err(DaemonError::Crypto(CryptoError::DuplicateOrReplayMessage));
            }
            Ok((highest, mask | bit))
        }
    }
}

#[cfg(test)]
#[test]
fn newer_screen_and_call_controls_supersede_stale_frames() {
    let mut state = CallReceiveState::default();
    for (kind, seq) in [
        (CALL_CTRL_JOIN, 1),
        ("screen", 5),
        ("audio", 3),
        ("screen", 8),
    ] {
        state = state.after_frame(kind, seq).unwrap().unwrap();
    }
    assert!(state.after_frame("screen", 6).unwrap().is_none());
    assert!(state.after_frame("audio", 7).unwrap().is_some());
    assert!(state.after_frame("screen", 8).is_err());
    state = state.after_frame(CALL_CTRL_LEAVE, 12).unwrap().unwrap();
    assert!(state.after_frame("screen", 10).unwrap().is_none());
    assert!(state.after_frame(CALL_CTRL_JOIN, 11).unwrap().is_none());
    state = state.after_frame(CALL_CTRL_JOIN, 13).unwrap().unwrap();
    assert!(state.after_frame("screen", 14).unwrap().is_some());
}

#[cfg(test)]
#[test]
fn camera_frames_authenticate_separately_from_screen_and_track_latest_picture() {
    let key = SpaceEpochKey::from_bytes(1, [1; 32]);
    let sender = AccountId([2; 32]);
    let room = "dmpair:fixture";
    let context = picture_frame_context(room, CALL_CAMERA);
    let encrypted = encrypt_call_frame(&key, &context, &sender, 7, b"camera fixture").unwrap();
    assert!(decrypt_call_frame(&key, room, &sender, 7, &encrypted).is_err());
    assert_eq!(
        decrypt_call_frame(&key, &context, &sender, 7, &encrypted).unwrap(),
        b"camera fixture"
    );
    let state = CallReceiveState::default()
        .after_frame(CALL_CAMERA, 7)
        .unwrap()
        .unwrap();
    assert!(state.after_frame(CALL_CAMERA, 6).unwrap().is_none());
    assert!(state.after_frame("screen", 6).unwrap().is_some());
    assert!(!state.joined);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SpaceSource<'a> {
    PersonalInvite(&'a SpaceJoinReview, Option<&'a [u8]>),
    Incoming,
    Sync,
}

// This is a fixed local version. Never edit accepted terms in place or
// treat pre-existing membership as acceptance of a later version.
const SPACE_RULES_VERSION: u32 = 1;
const SPACE_RULES_V1: &[&str] = &[
    "The owner adds the recipient to the member list and sends an encrypted Space key before acceptance. Dismissing an invitation here leaves the owner’s list unchanged.",
    "Joining opens every channel and thread and can download earlier messages and files. All members can post. New members may see your earlier posts and account ID.",
    "The owner can add or remove members and remove posts. You can delete your own posts. There is no automatic expiry or guaranteed deletion deadline. People can keep copies outside the app.",
    "Messages stay in members’ vaults. Files can have encrypted router copies. Joining does not volunteer your device to host data. There is no separate public archive or automatic archive on removal.",
    "After removal, this app clears local channel history when it learns of the change. Offline devices may learn later. Saved downloads and screenshots can remain.",
];

fn house_rules_digest(text: Option<&str>) -> Result<Option<[u8; 32]>> {
    let Some(text) = text else { return Ok(None) };
    if text.is_empty() || text.len() > 2048 || text.trim() != text ||
        text.chars().any(|c| (c != '\n' && c.is_control()) ||
            matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(DaemonError::InvalidInput(
            "Use up to 2,048 bytes of plain text for the house rules.".into(),
        ));
    }
    Ok(Some(*blake3::hash(text.as_bytes()).as_bytes()))
}

fn seal_space_membership(
    rt: &UnlockedRuntime,
    id: &str,
    epoch_key: &SpaceEpochKey,
    members: &[IdentityDescriptor],
    rules: Option<&str>,
) -> Result<SpaceEpochBundle> {
    Ok(match house_rules_digest(rules)? {
        Some(digest) => {
            SpaceEpochBundle::seal_with_house_rules(&rt.identity, id, epoch_key, members, digest)?
        }
        None => SpaceEpochBundle::seal(&rt.identity, id, epoch_key, members)?,
    })
}

impl DaemonCore {
    // -------------------------------------------------------------------------
    // Serverless Spaces: Create, List, Channel, Invite, Join & Epoch Revocation
    // -------------------------------------------------------------------------

    /// Creates a new serverless Space (`epoch = 1`) owned by the local account.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn create_space(
        &self,
        req: CreateSpaceRequest,
    ) -> Result<SpaceEnvelopeResponse> {
        let name = sanitize_space_or_channel_name(&req.name, "space name")?;
        let fresh_route = self.allocate_active_private_route().await?;
        let relay_hints = self.active_relay_hints().await;

        let (view, dht_publish_items) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            rt.private_route = fresh_route;

            let space_id = format!("space-{}", random_hex_8()?);
            let now_ms = unix_ms();
            let epoch = 1u64;
            let epoch_key = SpaceEpochKey::generate(epoch)?;
            let bundle = seal_space_membership(
                rt,
                &space_id,
                &epoch_key,
                std::slice::from_ref(&rt.descriptor),
                req.house_rules_v1.as_deref(),
            )?;
            // A DHT address depends on owner and schema, not the record
            // secret. Give each new Space a distinct roster without changing
            // the wire format. The extra slot is unused and its signing key
            // is discarded. All live slots remain exclusively owner-written.
            let reserved = SigningKey::generate(&mut rand_core::OsRng)
                .verifying_key()
                .to_bytes();
            let manifest =
                create_space_manifest(rt.descriptor.ed25519_pk, SPACE_OWNER_SLOTS, vec![reserved])?;
            let dht_cap_token = manifest.owner_capability.encode_token()?;
            let member_ids = vec![rt.account_id_str.clone()];
            let revoked_ids: Vec<String> = Vec::new();

            let space_rec = SpaceRecord {
                space_id: space_id.clone(),
                house_rules_v1: req.house_rules_v1,
                name: name.clone(),
                owner_id: rt.account_id_str.clone(),
                epoch,
                epoch_key_bytes: epoch_key.as_bytes().to_vec(),
                dht_cap: dht_cap_token.as_bytes().to_vec(),
                member_ids_json: serde_json::to_string(&member_ids)?,
                revoked_ids_json: serde_json::to_string(&revoked_ids)?,
                created_at_ms: now_ms,
            };
            rt.vault.put_space(&space_rec)?;
            Self::save_runtime_bundle(rt)?;

            let sync_pkg = Self::build_space_sync_package(rt, &space_rec, &bundle, relay_hints)?;
            let publish = Self::seal_owner_space_manifest_subkeys(
                rt,
                &manifest.owner_capability,
                &sync_pkg,
                &bundle,
            )?;
            let view = Self::build_space_view(rt, &space_rec)?;
            (view, publish)
        };

        for (owner_pk, schema, entry) in dht_publish_items {
            let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
        }
        self.emit_event("space_updated", json!({ "space": view }));
        Ok(SpaceEnvelopeResponse { space: view })
    }

    /// Lists all Spaces stored in the unlocked `VaultDb`.
    pub(crate) async fn list_spaces(&self) -> Result<SpacesListResponse> {
        let _ = self.sync_spaces_from_dht().await;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let spaces = rt
            .vault
            .list_spaces()?
            .iter()
            .filter(|s| !s.epoch_key_bytes.is_empty())
            .map(|s| Self::build_space_view(rt, s))
            .collect::<Result<Vec<_>>>()?;
        let invitations = rt
            .vault
            .pending_space_offers()?
            .into_iter()
            .map(|(space_id, space_name, owner_id)| PendingSpaceInvitation {
                space_id,
                space_name,
                owner_id,
            })
            .collect();
        Ok(SpacesListResponse {
            spaces,
            invitations,
        })
    }

    /// Creates a new channel (`text`, `media`, or `voice`) inside `space_id`.
    pub(crate) async fn create_channel(
        &self,
        space_id: &str,
        req: CreateChannelRequest,
    ) -> Result<ChannelEnvelopeResponse> {
        let name = sanitize_space_or_channel_name(&req.name, "channel name")?;
        let kind_str = req
            .kind
            .as_deref()
            .map_or("text", str::trim)
            .to_ascii_lowercase();
        let kind = ChannelKind::from_str(if kind_str.is_empty() {
            "text"
        } else {
            &kind_str
        })?;

        let relay_hints = self.active_relay_hints().await;
        let (channel_view, space_view, dht_items, pkg_bytes, push_targets, vault_arc) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let space = Self::owned_space(rt, space_id)?;
            let channel_rec = ChannelRecord {
                channel_id: format!("chan-{}", random_hex_8()?),
                space_id: space.space_id.clone(),
                name,
                kind,
                created_at_ms: unix_ms(),
            };
            let ch_view = channel_record_to_view(&channel_rec);
            // Build the publishable directory first. A missing descriptor or
            // oversized manifest must not leave an undiscoverable local channel.
            let bundle = Self::seal_current_space_bundle(rt, &space)?;
            let mut pkg = Self::build_space_sync_package(rt, &space, &bundle, relay_hints)?;
            pkg.channels.push(ch_view.clone());
            Self::sign_channel_directory(rt, &mut pkg)?;
            let cap = decode_space_dht_cap(&space)?;
            let dht_items = Self::seal_owner_space_manifest_subkeys(rt, &cap, &pkg, &bundle)?;
            let pkg_bytes = encode_cbor_vec(&pkg)?;
            let targets = Self::collect_member_routes(rt, &space, true)?;
            rt.vault.put_channel(&channel_rec)?;
            let sp_view = Self::build_space_view(rt, &space)?;
            (
                ch_view,
                sp_view,
                dht_items,
                pkg_bytes,
                targets,
                Arc::clone(&rt.vault),
            )
        };

        for (owner_pk, schema, entry) in dht_items {
            let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
        }
        for (peer_id, route) in push_targets {
            let frame = AppMessage::SpaceInviteFrame {
                payload: pkg_bytes.clone(),
            };
            self.deliver_or_queue_route_push(
                &vault_arc,
                format!("space-ch:{space_id}:{peer_id}:{}", unix_ms()),
                Some(peer_id),
                &route,
                frame,
            )
            .await;
        }

        self.emit_event("space_updated", json!({ "space": space_view }));
        Ok(ChannelEnvelopeResponse {
            channel: channel_view,
        })
    }

    fn owned_space(rt: &UnlockedRuntime, space_id: &str) -> Result<SpaceRecord> {
        let space = rt
            .vault
            .get_space(space_id)?
            .ok_or_else(|| DaemonError::NotFound(format!("space {space_id}")))?;
        if space.owner_id != rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "Only the Space owner can create channels or invite members.".into(),
            ));
        }
        Self::ensure_active_space_member(&space, &rt.account_id_str)?;
        Ok(space)
    }

    fn check_space_exclusion(space: &SpaceRecord, contact_id: &str) -> Result<()> {
        if space.revoked_ids()?.iter().any(|id| id == contact_id) {
            return Err(DaemonError::Forbidden(
                "allow invitations again for this removed member before sending an invite".into(),
            ));
        }
        Ok(())
    }

    /// Read a single local snapshot without allocating a route, creating a
    /// code, publishing a roster or retrieving the entire address book.
    pub(crate) async fn review_space_invitation(
        &self,
        space_id: &str,
        contact_id: &str,
    ) -> Result<serde_json::Value> {
        if contact_id.is_empty() || contact_id.trim() != contact_id {
            return Err(DaemonError::InvalidInput("expected a contact ID".into()));
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let space = Self::owned_space(rt, space_id)?;
        Self::check_space_exclusion(&space, contact_id)?;
        if rt.vault.dm_removed(contact_id)? {
            return Err(DaemonError::Forbidden(
                "restore the contact before inviting them".into(),
            ));
        }
        let contact = rt
            .vault
            .get_contact(contact_id)?
            .ok_or_else(|| DaemonError::NotFound("contact".into()))?;
        let review = crate::types::SpaceInviteReview {
            space_id: Some(space.space_id.clone()),
            space_name: Some(space.name.clone()),
            legacy_record: Some(legacy_space_record(&space)),
            contact_id: Some(contact.contact_id.clone()),
            owner_id: space.owner_id.clone(),
            epoch: space.epoch,
            members: space.member_ids()?,
            alias: contact.alias.clone(),
            verified: contact.verified,
        };
        Ok(json!({
            "space_id": space.space_id, "space_name": space.name,
            "legacy_record": review.legacy_record,
            "contact_id": contact.contact_id, "review": review,
        }))
    }

    /// Invites a known contact into `space_id`, wrapping the active `SpaceEpochKey` for them.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn invite_space_member(
        &self,
        space_id: &str,
        req: InviteSpaceMemberRequest,
    ) -> Result<InviteSpaceMemberResponse> {
        let contact_id = req.contact_id.trim().to_string();
        if contact_id.is_empty() {
            return Err(DaemonError::InvalidInput(
                "contact_id must not be empty".to_string(),
            ));
        }

        let fresh_route = self.allocate_active_private_route().await?;
        let relay_hints = self.active_relay_hints().await;

        let (invite_code, epoch, space_view, dht_items, pkg_bytes, push_targets, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;

            let mut space = Self::owned_space(rt, space_id)?;
            let mut members = space.member_ids()?;
            let contact = rt.vault.get_contact(&contact_id)?;
            if let Some(mut review) = req.review {
                // Another session can invite someone without advancing the epoch.
                // Compare the entire audience while holding the grant's lock.
                let mut current = members.clone();
                current.sort_unstable();
                review.members.sort_unstable();
                if review
                    .space_id
                    .as_ref()
                    .is_some_and(|id| id != &space.space_id)
                    || review
                        .space_name
                        .as_ref()
                        .is_some_and(|name| name != &space.name)
                    || review
                        .legacy_record
                        .is_some_and(|legacy| legacy != legacy_space_record(&space))
                    || review
                        .contact_id
                        .as_ref()
                        .is_some_and(|id| id != &contact_id)
                    || review.owner_id != space.owner_id
                    || review.epoch != space.epoch
                    || review.members != current
                    || contact
                        .as_ref()
                        .is_none_or(|c| c.alias != review.alias || c.verified != review.verified)
                    || rt.vault.dm_removed(&contact_id)?
                {
                    return Err(DaemonError::Conflict(
                        "refresh the Space and review the recipient and members again".into(),
                    ));
                }
            } else if rt.vault.dm_removed(&contact_id)? {
                return Err(DaemonError::Forbidden(
                    "restore the contact before inviting them".into(),
                ));
            }
            Self::check_space_exclusion(&space, &contact_id)?;

            let contact =
                contact.ok_or_else(|| DaemonError::NotFound(format!("contact {contact_id}")))?;
            let contact_desc = IdentityDescriptor::from_bytes(&contact.descriptor_cbor)?;

            rt.private_route = fresh_route;
            rt.known_endpoints.insert(
                contact.contact_id.clone(),
                KnownPeerEndpoint {
                    account_id: contact.contact_id.clone(),
                    alias: contact.alias.clone(),
                    descriptor_bytes: contact_desc.to_bytes()?,
                    route_bytes: contact.route_blob.clone(),
                },
            );

            if !members.contains(&contact_id) {
                members.push(contact_id.clone());
            }
            space.member_ids_json = serde_json::to_string(&members)?;
            rt.vault.put_space(&space)?;
            Self::save_runtime_bundle(rt)?;

            let bundle = Self::seal_current_space_bundle(rt, &space)?;
            let sync_pkg = Self::build_space_sync_package(rt, &space, &bundle, relay_hints)?;
            let invite_code = encode_wbg0_cbor_string(&sync_pkg)?;
            let pkg_bytes = encode_cbor_vec(&sync_pkg)?;
            let cap = decode_space_dht_cap(&space)?;
            let dht_items = Self::seal_owner_space_manifest_subkeys(rt, &cap, &sync_pkg, &bundle)?;
            let targets = Self::collect_member_routes(rt, &space, true)?;
            let sp_view = Self::build_space_view(rt, &space)?;

            (
                invite_code,
                space.epoch,
                sp_view,
                dht_items,
                pkg_bytes,
                targets,
                Arc::clone(&rt.vault),
            )
        };

        for (owner_pk, schema, entry) in dht_items {
            let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
        }
        for (peer_id, route) in push_targets {
            let frame = AppMessage::SpaceInviteFrame {
                payload: pkg_bytes.clone(),
            };
            self.deliver_or_queue_route_push(
                &vault_arc,
                format!("space-inv:{space_id}:{peer_id}:{}", unix_ms()),
                Some(peer_id),
                &route,
                frame,
            )
            .await;
        }

        self.emit_event("space_updated", json!({ "space": space_view }));
        Ok(InviteSpaceMemberResponse {
            space_invite_code: invite_code,
            epoch,
        })
    }

    fn pending_invitation(rt: &UnlockedRuntime, id: &str) -> Result<Zeroizing<Vec<u8>>> {
        rt.vault
            .pending_space_offer(id)?
            .map(Zeroizing::new)
            .ok_or_else(|| {
                DaemonError::NotFound("This invitation has expired or is no longer pending.".into())
            })
    }

    async fn join_package(
        &self,
        req: &JoinSpaceRequest,
    ) -> Result<(SpaceSyncPackage, Option<Zeroizing<Vec<u8>>>)> {
        match (
            req.pending_space_id.as_deref(),
            req.space_invite_code.trim(),
        ) {
            (Some(id), "") if !id.is_empty() => {
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                let bytes = Self::pending_invitation(rt, id)?;
                let pkg: SpaceSyncPackage = decode_cbor_slice(&bytes)?;
                if pkg.space_id != id {
                    return Err(DaemonError::Conflict(
                        "The pending invitation changed.".into(),
                    ));
                }
                Ok((pkg, Some(bytes)))
            }
            (None, code) if !code.is_empty() => Ok((decode_wbg0_cbor_string(code)?, None)),
            _ => Err(DaemonError::InvalidInput(
                "Choose one pending invitation or paste one Space code.".into(),
            )),
        }
    }

    // The Space name and routing hints are outside the owner signatures.
    // Bind the review to the entire package, including those details.
    fn join_review(
        rt: &UnlockedRuntime,
        pkg: &SpaceSyncPackage,
        bundle: &SpaceEpochBundle,
    ) -> Result<SpaceJoinReview> {
        if pkg.owner_id == rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "the owner cannot import their own Space invitation".into(),
            ));
        }
        if !bundle
            .entries
            .iter()
            .any(|entry| entry.recipient_id == rt.identity.account_id())
            || pkg.revoked_ids.contains(&rt.account_id_str)
        {
            return Err(CryptoError::MemberNotAuthorized.into());
        }
        if let Some(prior) = rt.vault.get_space(&pkg.space_id)? {
            if prior.owner_id != pkg.owner_id || prior.epoch > bundle.epoch {
                return Err(CryptoError::MemberNotAuthorized.into());
            }
            if !prior.epoch_key_bytes.is_empty() {
                return Err(DaemonError::Conflict(
                    "This Space is already active. Open it from your Space list.".into(),
                ));
            }
        }
        if rt.vault.request_sender_blocked(&pkg.owner_id)? {
            return Err(VaultError::RequestSenderBlocked.into());
        }
        let bytes = Zeroizing::new(encode_cbor_vec(pkg)?);
        Ok(SpaceJoinReview {
            account_id: rt.account_id_str.clone(),
            space_id: pkg.space_id.clone(),
            owner_id: pkg.owner_id.clone(),
            epoch: bundle.epoch,
            rules_version: SPACE_RULES_VERSION,
            package_id: blake3::hash(&bytes).to_hex().to_string(),
            access_revision: rt.vault.space_access_revision(&pkg.space_id)?,
        })
    }

    pub(crate) async fn review_space_join(
        &self,
        req: JoinSpaceRequest,
    ) -> Result<serde_json::Value> {
        let (pkg, _) = self.join_package(&req).await?;
        let bundle = Self::invitation_bundle(&pkg)?;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let review = Self::join_review(rt, &pkg, &bundle)?;
        let cap = Self::space_member_cap(&pkg, &bundle)?;
        let mut response = json!({
            "space_name": sanitize_space_or_channel_name(&pkg.name, "space name")?,
            "member_count": bundle.entries.len(), "review": review, "rules": SPACE_RULES_V1,
            "channel_directory_verified": !pkg.channel_directory_signature.is_empty(),
            "legacy_record": legacy_manifest(&cap),
            "record_conflict": Self::space_record_conflict(rt, &pkg, &cap)?,
        });
        if let Some(text) = pkg.house_rules_v1 {
            response["house_rules_v1"] = text.into();
        }
        Ok(response)
    }

    pub(crate) async fn dismiss_space_invitation(
        &self,
        id: &str,
        review: &SpaceJoinReview,
    ) -> Result<()> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let bytes = Self::pending_invitation(rt, id)?;
        let pkg: SpaceSyncPackage = decode_cbor_slice(&bytes)?;
        let bundle = Self::invitation_bundle(&pkg)?;
        if pkg.space_id != id || Self::join_review(rt, &pkg, &bundle)? != *review {
            return Err(DaemonError::Conflict(
                "The invitation changed. Review it again.".into(),
            ));
        }
        rt.vault.dismiss_space_offer(id, &bytes)?;
        self.emit_event("space_invitations_changed", json!({}));
        Ok(())
    }

    pub(crate) async fn space_rules(&self, id: &str) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let space = Self::active_space(rt, id)?;
        let mut rules = Self::rules_snapshot(rt, &space)?;
        if self.config.mobile_media_controls {
            rules["export_selection"] = json!(Self::space_export_selection(rt, &space)?);
        }
        Ok(rules)
    }

    // Compare the two sides of Android's file picker across a vault lock.
    // This value grants no access. A local exit invalidates the old choice
    // even when a later invitation restores the exact same membership epoch.
    fn space_export_selection(rt: &UnlockedRuntime, space: &SpaceRecord) -> Result<String> {
        let scope = serde_json::to_vec(&(
            "wobbegong-space-posts-v1",
            &rt.account_id_str,
            &space.space_id,
            &space.owner_id,
            &space.name,
            space.created_at_ms,
            space.epoch,
            &space.member_ids_json,
            rt.vault.space_access_revision(&space.space_id)?,
            SPACE_RULES_VERSION,
        ))
        .map_err(|_| DaemonError::Io)?;
        Ok(blake3::hash(&scope).to_hex().to_string())
    }

    /// Export current locally authored text only. Full message records
    /// contain attachment keys, identifiers and other private metadata.
    pub(crate) async fn export_own_space_posts(
        self: &Arc<Self>,
        id: &str,
        selection: Option<String>,
    ) -> Result<serde_json::Value> {
        const MAX_POSTS: usize = 10_000;
        const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
        let core = Arc::clone(self);
        let locks = self.subscribe_vault_locks();
        let id = id.to_owned();
        tokio::task::spawn_blocking(move || {
            let guard = core.unlocked.blocking_lock();
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if locks.has_changed().unwrap_or(true) {
                return Err(DaemonError::VaultLocked);
            }
            let space = Self::active_space(rt, &id)?;
            if (core.config.mobile_media_controls || selection.is_some())
                && selection.as_deref() != Some(Self::space_export_selection(rt, &space)?.as_str())
            {
                return Err(DaemonError::Conflict(
                    "Reopen Space rules and choose the export again.".into(),
                ));
            }
            let mut posts = Vec::new();
            let mut remaining = MAX_TEXT_BYTES;
            let mut too_large = false;
            let omitted = rt.vault.visit_local_channel_posts(&id, |created, edited, text| {
                if posts.len() >= MAX_POSTS || text.len() > remaining {
                    too_large = true;
                    return Err(VaultError::InvalidInput("Space export limit exceeded".into()));
                }
                remaining -= text.len();
                posts.push(json!({"text": text, "created_at_ms": created, "edited_at_ms": edited}));
                Ok(())
            });
            if too_large {
                return Err(DaemonError::Conflict(
                    "This export exceeds 10,000 posts or 8 MiB of text. No partial file was created.".into(),
                ));
            }
            let mut result = json!({
                "format": "wobbegong-space-posts", "version": 1,
                "omitted_unconfirmed": omitted?,
            });
            result["posts"] = serde_json::Value::Array(posts);
            Ok(result)
        }).await.map_err(|_| DaemonError::Io)?
    }

    fn rules_snapshot(rt: &UnlockedRuntime, space: &SpaceRecord) -> Result<serde_json::Value> {
        let id = &space.space_id;
        let accepted = rt
            .vault
            .accepted_space_rules(id, &rt.account_id_str, &space.owner_id)?
            .filter(|(v, _)| *v == SPACE_RULES_VERSION)
            .map(|(_, time)| time);
        let removal = if space.owner_id == rt.account_id_str {
            None
        } else {
            let channel_count = rt.vault.list_channels_for_space(id)?.len();
            Some(json!({
                "account_id": rt.account_id_str, "owner_id": space.owner_id,
                "space_id": id, "space_name": space.name, "epoch": space.epoch,
                "channel_count": channel_count, "accepted_at_ms": accepted,
                "access_revision": rt.vault.space_access_revision(id)?,
            }))
        };
        let mut response = json!({
            "rules_version": SPACE_RULES_VERSION, "rules": SPACE_RULES_V1,
            "legacy_record": legacy_space_record(space),
            "accepted_at_ms": accepted, "local_removal": removal,
        });
        if let Some(text) = &space.house_rules_v1 {
            response["house_rules_v1"] = json!(text);
        }
        Ok(response)
    }

    /// Forget one joined Space without publishing a roster or claiming the
    /// owner has removed this account from any other copy of the Space.
    pub(crate) async fn remove_local_space(
        &self,
        id: &str,
        review: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let space = Self::active_space(rt, id)?;
        if space.owner_id == rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "The owner cannot remove their own Space locally.".into(),
            ));
        }
        if !review.is_object() || Self::rules_snapshot(rt, &space)?["local_removal"] != *review {
            return Err(DaemonError::Conflict(
                "This Space changed. Open Space rules and review it again.".into(),
            ));
        }
        let channels = self.clear_space_access(rt, id, space.epoch, Some(&space.owner_id))?;
        Ok(json!({"removed": true, "space_id": id, "channel_ids": channels}))
    }

    fn clear_space_access(
        &self,
        rt: &mut UnlockedRuntime,
        id: &str,
        epoch: u64,
        local_exit_owner: Option<&str>,
    ) -> Result<Vec<String>> {
        let channels: Vec<_> = rt
            .vault
            .list_channels_for_space(id)?
            .into_iter()
            .map(|channel| channel.channel_id)
            .collect();
        let channel_set: BTreeSet<_> = channels.iter().map(String::as_str).collect();
        rt.vault
            .clear_space_access(id, epoch, local_exit_owner, saved_media_handle, |packet| {
                let Ok(crate::types::OutboxJournalTask::RoutePush { message, .. }) =
                    decode_cbor_slice(packet)
                else {
                    return false;
                };
                match message {
                    AppMessage::ChannelSenderKeyFrame { space_id, .. } => space_id == id,
                    AppMessage::ReactionFrame {
                        scope_kind,
                        scope_id,
                        ..
                    }
                    | AppMessage::DeleteTombstoneFrame {
                        scope_kind,
                        scope_id,
                        ..
                    } => scope_kind == "channel" && channel_set.contains(scope_id.as_str()),
                    _ => false,
                }
            })?;
        self.reconcile_space_calls(rt, id, &channels, &[], epoch);
        rt.last_synced_history_cid
            .retain(|(space_id, _), _| space_id != id);
        self.emit_event(
            "space_removed",
            json!({"space_id": id, "channel_ids": channels}),
        );
        Ok(channels)
    }

    /// Join only after the recipient accepts this exact offer and rules version.
    pub(crate) async fn join_space(&self, req: JoinSpaceRequest) -> Result<SpaceEnvelopeResponse> {
        let (pkg, pending) = self.join_package(&req).await?;
        if pkg.house_rules_v1.is_some() != req.accept_house_rules_v1 {
            return Err(DaemonError::InvalidInput(
                "Review and separately accept this Space's house rules before joining.".into(),
            ));
        }
        let review = req.accept.as_ref().ok_or_else(|| {
            DaemonError::InvalidInput("Review and accept the Space rules before joining.".into())
        })?;
        let hints = pkg.relay_hints.clone();
        let view = self
            .ingest_space_sync_package(
                pkg,
                SpaceSource::PersonalInvite(review, pending.as_deref().map(Vec::as_slice)),
            )
            .await?
            .ok_or_else(|| DaemonError::Conflict("Review the invitation again.".into()))?;
        self.connect_relay_hints(&hints).await;
        let _ = self.sync_spaces_from_dht().await;
        let refreshed = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let space = rt
                .vault
                .get_space(&view.space_id)?
                .ok_or_else(|| DaemonError::NotFound(view.space_id.clone()))?;
            Self::ensure_active_space_member(&space, &rt.account_id_str)?;
            Self::build_space_view(rt, &space)?
        };
        Ok(SpaceEnvelopeResponse { space: refreshed })
    }

    // Pending invitations never poll the network. Only after deliberate
    // acceptance, check the owner's latest available metadata using existing
    // connections and the local cache, before unwrapping or installing keys.
    async fn check_space_withdrawal(
        &self,
        pkg: &SpaceSyncPackage,
        bundle: &SpaceEpochBundle,
        review: &SpaceJoinReview,
    ) -> Result<()> {
        let cap = Self::space_member_cap(pkg, bundle)?;
        let recipient = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if Self::join_review(rt, pkg, bundle)? != *review {
                return Err(DaemonError::Conflict(
                    "The invitation, account or rules changed. Review the Space again.".into(),
                ));
            }
            Self::require_available_space_record(rt, pkg, &cap)?;
            rt.account_id
        };
        let Some(entry) = self
            .fetch_dht_subkey_from_peers(cap.record_id, SPACE_METADATA_SUBKEY)
            .await?
        else {
            // A signed invitation also works offline. A disconnected device
            // cannot learn of a removal that has never reached it.
            return Ok(());
        };
        let plain = cap
            .open_subkey(&entry)
            .map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
        let current: SpaceSyncPackage =
            decode_cbor_slice(&plain).map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
        let roster = Self::invitation_bundle(&current)
            .map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
        if current.owner_id != pkg.owner_id || current.space_id != pkg.space_id {
            return Err(DaemonError::SpaceMembershipUnavailable);
        }
        if roster.epoch > bundle.epoch
            && !roster
                .entries
                .iter()
                .any(|entry| entry.recipient_id == recipient)
        {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if rt.account_id != recipient {
                return Err(DaemonError::VaultLocked);
            }
            if rt
                .vault
                .revoke_space_offer(&pkg.space_id, &pkg.owner_id, roster.epoch)?
            {
                self.emit_event("space_invitations_changed", json!({}));
            }
            return Err(CryptoError::MemberNotAuthorized.into());
        }
        let advertised = Self::space_member_cap(&current, &roster)
            .map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
        if advertised.record_id != cap.record_id
            || advertised.secret != cap.secret
            || current.house_rules_v1 != pkg.house_rules_v1
        {
            return Err(DaemonError::SpaceMembershipUnavailable);
        }
        Ok(())
    }

    fn revocation_target(
        rt: &UnlockedRuntime,
        space_id: &str,
        member_id: &str,
    ) -> Result<(SpaceRecord, Vec<String>)> {
        let space = Self::active_space(rt, space_id)?;
        if space.owner_id != rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "Only the Space owner can remove members.".into(),
            ));
        }
        if member_id.is_empty() || member_id.trim() != member_id || member_id == rt.account_id_str {
            return Err(DaemonError::InvalidInput(
                "Select a Space member other than the owner.".into(),
            ));
        }
        let members = space.member_ids()?;
        if !members.iter().any(|id| id == member_id) {
            return Err(DaemonError::NotFound("Space member".into()));
        }
        Ok((space, members))
    }

    fn revocation_snapshot(
        rt: &UnlockedRuntime,
        space: &SpaceRecord,
        member_id: &str,
        members: &[String],
    ) -> Result<serde_json::Value> {
        // Removing a DM contact must not hide their Space membership or
        // restore the former contact label during a membership review.
        let contact = if rt.vault.dm_removed(member_id)? {
            None
        } else {
            rt.vault.get_contact(member_id)?
        };
        let mut roster: Vec<_> = members.iter().collect();
        roster.sort_unstable();
        Ok(json!({
            "space_id": space.space_id, "space_name": space.name,
            "owner_id": space.owner_id, "epoch": space.epoch, "members": roster,
            "legacy_record": legacy_space_record(space), "member_id": member_id,
            "alias": contact.as_ref().map(|c| &c.alias),
            "verified": contact.is_some_and(|c| c.verified),
        }))
    }

    pub(crate) async fn review_space_revocation(
        &self,
        space_id: &str,
        member_id: &str,
    ) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (space, members) = Self::revocation_target(rt, space_id, member_id)?;
        Self::revocation_snapshot(rt, &space, member_id, &members)
    }

    /// Rotate to the next epoch for the remaining members. Only the legacy
    /// capability-authenticated host operation may omit the owner's review.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn revoke_space_member(
        &self,
        space_id: &str,
        req: RevokeSpaceMemberRequest,
        review: Option<&serde_json::Value>,
    ) -> Result<RevokeSpaceMemberResponse> {
        let member_id = req.member_id;
        let changed = || {
            DaemonError::Conflict("The Space or member changed. Review the removal again.".into())
        };
        // Reject a stale confirmation before allocating a route. Recheck
        // after the awaits under the same lock as the membership change.
        if let Some(review) = review
            && self.review_space_revocation(space_id, &member_id).await? != *review
        {
            return Err(changed());
        }
        let fresh_route = self.allocate_active_private_route().await?;
        let relay_hints = self.active_relay_hints().await;

        let (new_epoch, space_view, dht_items, pkg_bytes, push_targets, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let (mut space, mut members) = Self::revocation_target(rt, space_id, &member_id)?;
            if let Some(review) = review
                && Self::revocation_snapshot(rt, &space, &member_id, &members)? != *review
            {
                return Err(changed());
            }
            rt.private_route = fresh_route;
            members.retain(|m| m != &member_id);

            let mut revoked = space.revoked_ids()?;
            if !revoked.contains(&member_id) {
                revoked.push(member_id.clone());
            }

            let remaining_descriptors = Self::collect_member_descriptors(rt, &members)?;
            let new_epoch_key = SpaceEpochKey::generate(
                space
                    .epoch
                    .checked_add(1)
                    .ok_or(CryptoError::InvalidSessionState)?,
            )?;
            let new_bundle = seal_space_membership(
                rt,
                space_id,
                &new_epoch_key,
                &remaining_descriptors,
                space.house_rules_v1.as_deref(),
            )?;
            let next_epoch = new_epoch_key.epoch();

            space.epoch = next_epoch;
            space.epoch_key_bytes = new_epoch_key.as_bytes().to_vec();
            space.member_ids_json = serde_json::to_string(&members)?;
            space.revoked_ids_json = serde_json::to_string(&revoked)?;
            rt.vault.put_space(&space)?;
            rt.vault
                .prune_sender_keys_before_epoch(space_id, next_epoch)?;

            // Evict revoked member from any active voice/screen rooms tied to this Space.
            let space_channels: Vec<String> = rt
                .vault
                .list_channels_for_space(space_id)?
                .into_iter()
                .map(|c| c.channel_id)
                .collect();
            self.reconcile_space_calls(rt, space_id, &space_channels, &members, next_epoch);

            let sync_pkg = Self::build_space_sync_package(rt, &space, &new_bundle, relay_hints)?;
            let cap = decode_space_dht_cap(&space)?;
            let mut dht_items =
                Self::seal_owner_space_manifest_subkeys(rt, &cap, &sync_pkg, &new_bundle)?;
            // Reset DHT slot 2 channel sync log to empty for the new epoch so only fresh epoch frames sync.
            if let Ok(empty_slot2) =
                Self::seal_owner_channel_sync_log(rt, &cap, &SpaceChannelSyncLog::default())
            {
                dht_items.push(empty_slot2);
            }

            let pkg_bytes = encode_cbor_vec(&sync_pkg)?;
            // Push ONLY to remaining active members — NEVER to the revoked member!
            let targets = Self::collect_member_routes(rt, &space, true)?;
            let sp_view = Self::build_space_view(rt, &space)?;

            (
                next_epoch,
                sp_view,
                dht_items,
                pkg_bytes,
                targets,
                Arc::clone(&rt.vault),
            )
        };

        for (owner_pk, schema, entry) in dht_items {
            let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
        }
        for (peer_id, route) in push_targets {
            let frame = AppMessage::SpaceInviteFrame {
                payload: pkg_bytes.clone(),
            };
            self.deliver_or_queue_route_push(
                &vault_arc,
                format!("space-rev:{space_id}:{new_epoch}:{peer_id}"),
                Some(peer_id),
                &route,
                frame,
            )
            .await;
        }

        self.emit_event("space_updated", json!({ "space": space_view }));
        Ok(RevokeSpaceMemberResponse {
            space_id: space_id.to_string(),
            new_epoch,
        })
    }

    /// Lifting a restriction only permits a future invitation. No membership,
    /// key, history, queued invitation or endpoint is restored here.
    pub(crate) async fn lift_space_revocation(
        &self,
        space_id: &str,
        member_id: &str,
        expected_epoch: u64,
    ) -> Result<SpaceEnvelopeResponse> {
        let member_id = member_id.trim();
        if member_id.is_empty() || expected_epoch == 0 {
            return Err(DaemonError::InvalidInput(
                "select a removed member and the current Space epoch".into(),
            ));
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut space = Self::active_space(rt, space_id)?;
        if space.owner_id != rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "only the Space owner may allow invitations again".into(),
            ));
        }
        let mut revoked = space.revoked_ids()?;
        if space.epoch != expected_epoch
            || space.member_ids()?.iter().any(|id| id == member_id)
            || !revoked.iter().any(|id| id == member_id)
        {
            return Err(DaemonError::Conflict(
                "refresh the Space and check the removed member before trying again".into(),
            ));
        }
        revoked.retain(|id| id != member_id);
        space.revoked_ids_json = serde_json::to_string(&revoked)?;
        let view = Self::build_space_view(rt, &space)?;
        rt.vault.put_space(&space)?;
        self.emit_event("space_updated", json!({ "space": view }));
        Ok(SpaceEnvelopeResponse { space: view })
    }

    pub(crate) async fn handle_space_invite_frame(&self, payload: &[u8]) -> Result<()> {
        let pkg: SpaceSyncPackage = decode_cbor_slice(payload)?;
        let _ = self
            .ingest_space_sync_package(pkg, SpaceSource::Incoming)
            .await?;
        Ok(())
    }

    fn invitation_bundle(pkg: &SpaceSyncPackage) -> Result<SpaceEpochBundle> {
        // from_bytes verifies the signature without unwrapping the epoch key.
        let bundle = SpaceEpochBundle::from_bytes(&pkg.epoch_bundle_bytes)?;
        if bundle.space_id != pkg.space_id {
            return Err(DaemonError::InvalidInput(
                "SpaceEpochBundle space_id mismatch".to_string(),
            ));
        }
        let issuer_id = bundle.issuer.account_id().to_wbg0_string();
        if issuer_id != pkg.owner_id {
            return Err(DaemonError::Forbidden(
                "SpaceEpochBundle issuer does not match Space owner".to_string(),
            ));
        }

        Ok(bundle)
    }

    // The capability and channel directory are outside the signed roster.
    // Check them before granting access, never before honoring a removal.
    fn space_member_cap(
        pkg: &SpaceSyncPackage,
        bundle: &SpaceEpochBundle,
    ) -> Result<RecordCapability> {
        // Signed removal is processed first, even if someone stripped the
        // separate owner text. Never display or activate unverified rules.
        if house_rules_digest(pkg.house_rules_v1.as_deref())? != bundle.house_rules_v1_digest {
            return Err(DaemonError::SpaceMembershipUnavailable);
        }
        if !pkg.channel_directory_signature.is_empty() {
            let signature: &[u8; 64] = pkg
                .channel_directory_signature
                .as_slice()
                .try_into()
                .map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
            bundle
                .issuer
                .verify_message(&channel_directory_transcript(pkg)?, signature)
                .map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
        }
        let cap = RecordCapability::decode_token(&pkg.dht_member_cap_token)?;
        if cap.owner_pk != bundle.issuer.ed25519_pk
            || cap.writer_secret.is_some()
            || !matches!(&cap.schema, DhtSchema::SlotRoster { owner_slots: SPACE_OWNER_SLOTS, member_writers } if member_writers.len() <= 1)
            || cap.schema.to_canonical_cbor()? != pkg.dht_schema_cbor
        {
            return Err(DaemonError::SpaceMembershipUnavailable);
        }
        Ok(cap)
    }

    fn space_record_conflict(
        rt: &UnlockedRuntime,
        pkg: &SpaceSyncPackage,
        cap: &RecordCapability,
    ) -> Result<bool> {
        // Secret changes do not change the network address. Compare IDs
        // even for records that cannot open one another's data.
        Ok(rt
            .vault
            .other_space_cap_matches(&pkg.owner_id, &pkg.space_id, |bytes| {
                decode_space_cap_bytes(bytes).is_ok_and(|other| other.record_id == cap.record_id)
            })?)
    }

    fn require_available_space_record(
        rt: &UnlockedRuntime,
        pkg: &SpaceSyncPackage,
        cap: &RecordCapability,
    ) -> Result<()> {
        if Self::space_record_conflict(rt, pkg, cap)? {
            return Err(DaemonError::Conflict(
                "Another Space already uses this network record. Ask the owner to create a new Space.".into(),
            ));
        }
        Ok(())
    }

    fn offer_incoming_space(
        &self,
        rt: &UnlockedRuntime,
        pkg: &SpaceSyncPackage,
        bundle: &SpaceEpochBundle,
    ) -> Result<()> {
        let members: Vec<_> = bundle
            .entries
            .iter()
            .map(|entry| entry.recipient_id.to_wbg0_string())
            .collect();
        if !members.contains(&rt.account_id_str) {
            // A later signed roster can withdraw an invitation before the
            // recipient has a Space record. Ignore unrelated rosters.
            if rt
                .vault
                .revoke_space_offer(&pkg.space_id, &pkg.owner_id, bundle.epoch)?
            {
                self.emit_event("space_invitations_changed", json!({}));
            }
            return Err(CryptoError::MemberNotAuthorized.into());
        }
        if pkg.revoked_ids.contains(&rt.account_id_str) {
            return Err(CryptoError::MemberNotAuthorized.into());
        }
        Self::space_member_cap(pkg, bundle)?;
        let summary = SpaceRecord {
            space_id: pkg.space_id.clone(),
            house_rules_v1: pkg.house_rules_v1.clone(),
            name: sanitize_space_or_channel_name(&pkg.name, "space name")?,
            owner_id: pkg.owner_id.clone(),
            epoch: bundle.epoch,
            epoch_key_bytes: Vec::new(),
            dht_cap: Vec::new(),
            member_ids_json: serde_json::to_string(&members)?,
            revoked_ids_json: "[]".into(),
            created_at_ms: pkg.created_at_ms,
        };
        let bytes = Zeroizing::new(encode_cbor_vec(pkg)?);
        if rt.vault.stage_space_offer(&summary, &bytes)? {
            self.emit_event("space_invitations_changed", json!({}));
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    async fn ingest_space_sync_package(
        &self,
        pkg: SpaceSyncPackage,
        source: SpaceSource<'_>,
    ) -> Result<Option<SpaceView>> {
        let bundle = Self::invitation_bundle(&pkg)?;
        let issuer_id = &pkg.owner_id;
        let mut locks = self.subscribe_vault_locks();
        if let SpaceSource::PersonalInvite(review, _) = source {
            tokio::select! {
                biased;
                _ = locks.changed() => return Err(DaemonError::VaultLocked),
                result = self.check_space_withdrawal(&pkg, &bundle, review) => result?,
            }
        }

        {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            if locks.has_changed().unwrap_or(true) {
                return Err(DaemonError::VaultLocked);
            }

            let existing = rt.vault.get_space(&pkg.space_id)?;
            // Only this owner's local actions may change the owner roster.
            // A cached package can have the same epoch but predate a new
            // invitation or a lift. Its revoked_ids are outside the bundle.
            if issuer_id == &rt.account_id_str {
                if source == SpaceSource::Sync
                    && let Some(local) = existing.as_ref()
                    && &local.owner_id == issuer_id
                {
                    Self::ensure_active_space_member(local, &rt.account_id_str)?;
                    return Self::build_space_view(rt, local).map(Some);
                }
                return Err(DaemonError::Forbidden(
                    "the owner cannot import their own Space invitation".into(),
                ));
            }
            if let Some(existing) = existing.as_ref() {
                if existing.owner_id != pkg.owner_id {
                    return Err(DaemonError::Forbidden(
                        "cannot change immutable Space owner_id".to_string(),
                    ));
                }
                if bundle.epoch < existing.epoch {
                    Self::ensure_active_space_member(existing, &rt.account_id_str)?;
                    if matches!(source, SpaceSource::PersonalInvite(..)) {
                        return Err(DaemonError::Conflict(
                            "This invitation is out of date.".into(),
                        ));
                    }
                    return Self::build_space_view(rt, existing).map(Some);
                }
            }

            let already_joined = existing.as_ref().is_some_and(|space| {
                !space.epoch_key_bytes.is_empty()
                    && Self::ensure_active_space_member(space, &rt.account_id_str).is_ok()
            });
            match source {
                SpaceSource::Incoming if !already_joined => {
                    self.offer_incoming_space(rt, &pkg, &bundle)?;
                    return Ok(None);
                }
                SpaceSource::Sync if !already_joined => {
                    return Err(DaemonError::Forbidden(
                        "membership is no longer active".into(),
                    ));
                }
                _ => {}
            }

            // Opening verifies the owner's signature before reporting that we
            // are absent from the signed membership.
            let epoch_key = match bundle.open(&rt.identity) {
                Ok(key) => key,
                Err(CryptoError::MemberNotAuthorized)
                    if existing
                        .as_ref()
                        .is_some_and(|space| bundle.epoch > space.epoch) =>
                {
                    self.clear_space_access(rt, &pkg.space_id, bundle.epoch, None)?;
                    return Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized));
                }
                Err(err) => return Err(DaemonError::Crypto(err)),
            };

            let active_member_ids: Vec<String> = bundle
                .entries
                .iter()
                .map(|e| e.recipient_id.to_wbg0_string())
                .collect();

            let prev_epoch = existing.as_ref().map_or(0, |prev| prev.epoch);

            let cap = Self::space_member_cap(&pkg, &bundle)?;
            let dht_cap_bytes = if let Some(local) = existing.as_ref().filter(|_| already_joined) {
                // Never redirect a joined Space, including on a newer epoch.
                // Keep the saved bytes even for an equivalent incoming token.
                if local.dht_cap != pkg.dht_member_cap_token.as_bytes() {
                    let pinned = decode_space_dht_cap(local)?;
                    if pinned.record_id != cap.record_id || pinned.secret != cap.secret {
                        return Err(DaemonError::SpaceMembershipUnavailable);
                    }
                }
                local.dht_cap.clone()
            } else {
                pkg.dht_member_cap_token.as_bytes().to_vec()
            };

            let space_rec = SpaceRecord {
                space_id: pkg.space_id.clone(),
                house_rules_v1: pkg.house_rules_v1.clone(),
                name: sanitize_space_or_channel_name(&pkg.name, "space name")?,
                owner_id: pkg.owner_id.clone(),
                epoch: epoch_key.epoch(),
                epoch_key_bytes: epoch_key.as_bytes().to_vec(),
                dht_cap: dht_cap_bytes,
                member_ids_json: serde_json::to_string(&active_member_ids)?,
                revoked_ids_json: serde_json::to_string(&pkg.revoked_ids)?,
                created_at_ms: pkg.created_at_ms,
            };
            // A cached manifest can be returned on every tick. Compare only
            // after authenticating membership, including a possible revocation.
            let space_changed = existing.as_ref() != Some(&space_rec);
            if let SpaceSource::PersonalInvite(review, expected) = source {
                // An exit or another acceptance may have completed during
                // the network check. Revalidate under the write guard.
                if Self::join_review(rt, &pkg, &bundle)? != *review {
                    return Err(DaemonError::Conflict("Review the Space again.".into()));
                }
                Self::require_available_space_record(rt, &pkg, &cap)?;
                rt.vault.accept_space_offer(
                    &space_rec,
                    &rt.account_id_str,
                    SPACE_RULES_VERSION,
                    expected,
                )?;
                self.emit_event("space_invitations_changed", json!({}));
            } else if space_changed {
                rt.vault.put_space(&space_rec)?;
            }

            // A refused addition must not leave endpoint hints in the vault.
            let mut dirty_endpoints = false;
            for ep in &pkg.members {
                if ep.account_id != rt.account_id_str
                    && active_member_ids.contains(&ep.account_id)
                    && rt.known_endpoints.get(&ep.account_id) != Some(ep)
                    && let Ok(desc) = IdentityDescriptor::from_bytes(&ep.descriptor_bytes)
                    && desc.account_id().to_wbg0_string() == ep.account_id
                    && PrivateRoute::from_bytes(&ep.route_bytes).is_ok()
                {
                    rt.known_endpoints.insert(ep.account_id.clone(), ep.clone());
                    dirty_endpoints = true;
                }
            }
            if dirty_endpoints {
                let _ = Self::save_runtime_bundle(rt);
            }

            if epoch_key.epoch() > prev_epoch {
                rt.vault
                    .prune_sender_keys_before_epoch(&pkg.space_id, epoch_key.epoch())?;
            }

            let mut view = Self::build_space_view(rt, &space_rec)?;
            // Only Sync opened the pinned owner's signed metadata slot.
            // Legacy pushes and pasted codes can grant membership but cannot
            // populate or edit the directory, even on an initial join.
            let channels_changed = (source == SpaceSource::Sync
                || !pkg.channel_directory_signature.is_empty())
                && view.channels != pkg.channels
                && Self::merge_space_channels(&rt.vault, &pkg)?;
            if channels_changed {
                view = Self::build_space_view(rt, &space_rec)?;
            }
            if space_changed || channels_changed {
                let ids: Vec<_> = view
                    .channels
                    .iter()
                    .map(|ch| ch.channel_id.clone())
                    .collect();
                self.reconcile_space_calls(rt, &pkg.space_id, &ids, &active_member_ids, view.epoch);
            }
            if source != SpaceSource::Sync || space_changed || channels_changed || dirty_endpoints {
                self.emit_event("space_updated", json!({ "space": view }));
            }
            Ok(Some(view))
        }
    }

    fn merge_space_channels(vault: &VaultDb, pkg: &SpaceSyncPackage) -> Result<bool> {
        let mut changed = false;
        for ch in &pkg.channels {
            if ch.space_id != pkg.space_id {
                continue;
            }
            let Ok(kind) = ChannelKind::from_str(&ch.kind) else {
                continue;
            };
            let current = vault.get_channel(&ch.channel_id)?;
            if let Some(old) = &current
                && (old.space_id != pkg.space_id || (old.name == ch.name && old.kind == kind))
            {
                continue;
            }
            // The wire view has no channel timestamp. Keep the local one.
            vault.put_channel(&ChannelRecord {
                channel_id: ch.channel_id.clone(),
                space_id: pkg.space_id.clone(),
                name: ch.name.clone(),
                kind,
                created_at_ms: current.map_or(pkg.created_at_ms, |old| old.created_at_ms),
            })?;
            changed = true;
        }
        Ok(changed)
    }

    /// Polls known Space DHT manifest records (`slot 0` metadata/epoch & `slot 2` channel frames).
    pub(crate) async fn sync_spaces_from_dht(&self) -> Result<()> {
        let space_caps = self.list_local_space_dht_caps().await?;

        for (space_id, cap) in space_caps {
            if let Some(slot0) = self
                .fetch_dht_subkey_from_peers(cap.record_id, SPACE_METADATA_SUBKEY)
                .await?
                && let Ok(plain) = cap.open_subkey(&slot0)
                && let Ok(pkg) = decode_cbor_slice::<SpaceSyncPackage>(&plain)
                && pkg.space_id == space_id
                && matches!(
                    self.ingest_space_sync_package(pkg, SpaceSource::Sync).await,
                    Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized))
                )
            {
                continue;
            }

            let frames = self
                .fetch_dht_subkey_from_peers(cap.record_id, SPACE_CHANNEL_SYNC_SUBKEY)
                .await?;
            // The owner's short frame log can still contain an original post
            // after deletion. Apply snapshot tombstones before replaying it.
            if !matches!(
                self.sync_space_history_for_space(&space_id).await,
                Ok(Some(_))
            ) {
                continue;
            }
            if let Some(slot2) = frames
                && let Ok(plain) = cap.open_subkey(&slot2)
                && let Ok(sync_log) = decode_cbor_slice::<SpaceChannelSyncLog>(&plain)
            {
                for (channel_id, epoch, msg_id, frame_payload) in sync_log.frames {
                    let _ = self
                        .ingest_channel_sender_key_frame_inner(
                            &space_id,
                            &channel_id,
                            epoch,
                            &msg_id,
                            &frame_payload,
                        )
                        .await;
                }
            }
        }
        Ok(())
    }

    async fn sync_space_metadata_only(&self) -> Result<()> {
        let space_caps = self.list_local_space_dht_caps().await?;
        for (space_id, cap) in space_caps {
            if let Some(slot0) = self
                .fetch_dht_subkey_from_peers(cap.record_id, SPACE_METADATA_SUBKEY)
                .await?
                && let Ok(plain) = cap.open_subkey(&slot0)
                && let Ok(pkg) = decode_cbor_slice::<SpaceSyncPackage>(&plain)
                && pkg.space_id == space_id
            {
                let _ = self.ingest_space_sync_package(pkg, SpaceSource::Sync).await;
            }
        }
        Ok(())
    }

    async fn list_local_space_dht_caps(&self) -> Result<Vec<(String, RecordCapability)>> {
        let guard = self.unlocked.lock().await;
        let Some(rt) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        Ok(rt
            .vault
            .list_spaces()?
            .into_iter()
            .filter_map(|s| {
                let cap = decode_space_dht_cap(&s).ok()?;
                Some((s.space_id.clone(), cap))
            })
            .collect())
    }

    // -------------------------------------------------------------------------
    // Channels (`SenderKey` Encryption, Threads & Offline DHT Catch-Up)
    // -------------------------------------------------------------------------

    /// Lists decrypted messages in `channel_id`.
    pub(crate) async fn list_channel_messages(
        &self,
        channel_id: &str,
    ) -> Result<MessagesListResponse> {
        let _ = self.sync_spaces_from_dht().await;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        Self::active_channel_space(rt, channel_id)?;
        let msgs = rt.vault.list_channel_messages(channel_id)?;
        let mut views = Vec::with_capacity(msgs.len());
        for rec in &msgs {
            views.push(Self::build_message_view(&rt.vault, rec)?);
        }
        Ok(MessagesListResponse { messages: views })
    }

    pub(crate) fn active_channel_space(
        rt: &UnlockedRuntime,
        channel_id: &str,
    ) -> Result<SpaceRecord> {
        let channel = rt
            .vault
            .get_channel(channel_id)?
            .ok_or_else(|| DaemonError::NotFound(format!("channel {channel_id}")))?;
        Self::active_space(rt, &channel.space_id)
    }

    pub(crate) fn active_space(rt: &UnlockedRuntime, space_id: &str) -> Result<SpaceRecord> {
        let space = rt
            .vault
            .get_space(space_id)?
            .ok_or_else(|| DaemonError::NotFound(format!("Space {space_id}")))?;
        Self::ensure_active_space_member(&space, &rt.account_id_str)?;
        Ok(space)
    }

    // Keep the vault locked through the final local event so a removal
    // cannot be followed by a late success carrying the old message.
    async fn current_space_action(
        &self,
        vault: &Arc<VaultDb>,
        access: &SpaceAccess,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<UnlockedRuntime>>> {
        let guard = self.unlocked.lock().await;
        let rt = guard
            .as_ref()
            .filter(|rt| Arc::ptr_eq(&rt.vault, vault))
            .ok_or(DaemonError::VaultLocked)?;
        if !access.current(vault) {
            return Err(DaemonError::Conflict("Space membership changed.".into()));
        }
        Self::active_space(rt, &access.id)?;
        Ok(guard)
    }

    /// Encrypts and broadcasts a channel message (or thread reply) using `SenderKeyState`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn send_channel_message(
        &self,
        channel_id: &str,
        req: SendChannelMessageRequest,
    ) -> Result<MessageEnvelopeResponse> {
        if req.body.trim().is_empty() && req.attachments.is_empty() && req.embed.is_none() {
            return Err(DaemonError::InvalidInput(
                "channel message must contain body, attachments, or embed".to_string(),
            ));
        }

        let (access, epoch, msg_id, frame_bytes, push_targets, owner_slot2, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;

            let channel = rt
                .vault
                .get_channel(channel_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("channel {channel_id}")))?;
            let space = rt
                .vault
                .get_space(&channel.space_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("space {}", channel.space_id)))?;
            Self::ensure_active_space_member(&space, &rt.account_id_str)?;

            rt.check_attachment_audience(MessageScopeKind::Channel, channel_id, &req.attachments)?;
            let epoch_key = reconstruct_space_epoch_key(&space)?;
            let mut sender_state = if let Some(existing) = rt.vault.get_sender_key(
                &space.space_id,
                channel_id,
                space.epoch,
                &rt.account_id_str,
            )? {
                SenderKeyState::from_bytes(&existing.state_bytes)?
            } else {
                SenderKeyState::generate(&space.space_id, channel_id, space.epoch, rt.account_id)?
            };

            let now_ms = unix_ms();
            let seq = rt.vault.next_local_seq()?;
            let msg_id = format!("chmsg-{seq}-{}", random_hex_8()?);

            let dist = sender_state.export_distribution();
            let sealed_distribution = dist.seal_with_epoch_key(&epoch_key)?;

            let mut wire_payload = ChannelWirePayload {
                message_id: msg_id.clone(),
                space_id: space.space_id.clone(),
                channel_id: channel_id.to_string(),
                thread_root_id: req.thread_root_id.clone(),
                reply_to_id: req.reply_to_id.clone(),
                sender_id: rt.account_id_str.clone(),
                sender_alias: rt.alias.clone(),
                body: req.body.clone(),
                attachments: req.attachments.clone(),
                embed: req.embed.clone(),
                created_at_ms: now_ms,
                sender_descriptor_bytes: rt.descriptor.to_bytes()?,
                sender_route_bytes: rt.private_route.to_bytes()?,
                edit_target_id: None,
                edited_at_ms: None,
                edit_sig: None,
                post_sig: None,
                typing_only: false,
            };
            let rec = space_posts::from_wire(&wire_payload, ReceiptState::QueuedLocal)?;
            let (signature, post_proof) = space_posts::sign(&rt.identity, &space.space_id, &rec)?;
            wire_payload.post_sig = Some(signature);
            let plain_bytes = Zeroizing::new(encode_cbor_vec(&wire_payload)?);
            let ct = sender_state.encrypt(&plain_bytes)?;

            rt.vault.put_sender_key(&SenderKeyRecord {
                space_id: space.space_id.clone(),
                channel_id: channel_id.to_string(),
                epoch: space.epoch,
                author_id: rt.account_id_str.clone(),
                state_bytes: sender_state.to_bytes()?,
                updated_at_ms: now_ms,
            })?;

            let bundle = ChannelFrameBundle {
                sealed_distribution,
                ciphertext_bytes: ct.to_bytes()?,
            };
            let frame_bytes = encode_cbor_vec(&bundle)?;

            rt.vault.put_local_channel_message(&rec)?;
            rt.vault.save_channel_post_proof(&rec, &post_proof)?;
            rt.finish_attachment_drafts(&req.attachments);
            let access = SpaceAccess::capture(&rt.vault, &space.space_id)?;
            let targets = Self::collect_member_routes(rt, &space, true)?;

            let owner_slot2 = if space.owner_id == rt.account_id_str {
                self.append_and_seal_owner_channel_sync_log(
                    rt,
                    &space,
                    channel_id,
                    space.epoch,
                    &msg_id,
                    &frame_bytes,
                )
                .ok()
            } else {
                None
            };

            (
                access,
                space.epoch,
                msg_id,
                frame_bytes,
                targets,
                owner_slot2,
                Arc::clone(&rt.vault),
            )
        };

        let mut any_carrier_sent = false;
        if let Some((owner_pk, schema, slot2_entry)) = owner_slot2
            && self
                .publish_dht_subkey(owner_pk, &schema, &slot2_entry)
                .await
                .unwrap_or(0)
                > 0
        {
            any_carrier_sent = true;
        }

        for (peer_id, route) in push_targets {
            let app_msg = AppMessage::ChannelSenderKeyFrame {
                space_id: access.id.clone(),
                channel_id: channel_id.to_string(),
                epoch,
                msg_id: msg_id.clone(),
                payload: frame_bytes.clone(),
            };
            any_carrier_sent |= self
                .deliver_scoped_push(
                    &vault_arc,
                    format!("ch:{msg_id}:{peer_id}"),
                    Some(peer_id),
                    &route,
                    app_msg,
                    Some(&access),
                )
                .await;
        }

        if self
            .publish_space_history_snapshot(&access.id)
            .await
            .unwrap_or(0)
            > 0
        {
            any_carrier_sent = true;
        }

        let _guard = self.current_space_action(&vault_arc, &access).await?;
        if any_carrier_sent {
            let _ = vault_arc.record_carrier_acceptance(&msg_id);
        }
        let saved = vault_arc
            .get_message(&msg_id)?
            .ok_or_else(|| DaemonError::NotFound("channel message".into()))?;
        let final_view = Self::build_message_view(&vault_arc, &saved)?;

        self.emit_event(
            "channel_message",
            json!({
                "channel_id": channel_id,
                "message": final_view,
            }),
        );
        Ok(MessageEnvelopeResponse {
            message: final_view,
        })
    }

    pub(crate) async fn handle_channel_sender_key_frame(
        &self,
        space_id: &str,
        channel_id: &str,
        epoch: u64,
        msg_id: &str,
        payload: &[u8],
    ) -> Result<()> {
        // Check if our local Space epoch lags behind a fresh rotation on DHT.
        let need_dht_sync = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            match rt.vault.get_space(space_id)? {
                Some(sp) => epoch > sp.epoch,
                None => true,
            }
        };
        if need_dht_sync {
            let _ = self.sync_space_metadata_only().await;
        }
        self.ingest_channel_sender_key_frame_inner(space_id, channel_id, epoch, msg_id, payload)
            .await
    }

    #[allow(clippy::too_many_lines)]
    async fn ingest_channel_sender_key_frame_inner(
        &self,
        space_id: &str,
        channel_id: &str,
        epoch: u64,
        msg_id: &str,
        payload: &[u8],
    ) -> Result<()> {
        enum InboundChannelAction {
            NoOp,
            Message(Box<crate::types::MessageView>),
            Edited {
                message_id: String,
                body: String,
                edited_at_ms: u64,
                scope_id: String,
            },
            Typing {
                sender_id: String,
                sender_alias: String,
            },
        }

        let bundle: ChannelFrameBundle = decode_cbor_slice(payload)?;
        let ct = ChannelCiphertext::from_bytes(&bundle.ciphertext_bytes)?;
        if ct.space_id != space_id || ct.channel_id != channel_id || ct.epoch != epoch {
            return Err(DaemonError::InvalidInput(
                "ChannelCiphertext context mismatch".to_string(),
            ));
        }
        let author_id_str = ct.author_id.to_wbg0_string();

        let (action, maybe_owner_slot2) = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            if author_id_str == rt.account_id_str {
                return Ok(());
            }

            // Ignore already-ingested message IDs without touching ratchet/sender chains.
            if rt.vault.get_message(msg_id)?.is_some() {
                return Ok(());
            }

            let Some(space) = rt.vault.get_space(space_id)? else {
                return Ok(());
            };
            // Enforce strict active epoch & active non-revoked membership!
            if space.epoch != epoch {
                return Err(DaemonError::Forbidden(
                    "channel message epoch does not match active Space epoch".to_string(),
                ));
            }
            Self::ensure_active_space_member(&space, &rt.account_id_str)?;
            Self::ensure_active_space_member(&space, &author_id_str)?;
            if rt
                .vault
                .get_channel(channel_id)?
                .is_none_or(|channel| channel.space_id != space_id)
            {
                return Err(DaemonError::Forbidden(
                    "channel is outside this Space".into(),
                ));
            }

            let epoch_key = reconstruct_space_epoch_key(&space)?;
            let dist = SenderKeyDistribution::open_with_epoch_key(
                &bundle.sealed_distribution,
                &epoch_key,
            )?;
            if dist.space_id() != space_id
                || dist.channel_id() != channel_id
                || dist.epoch() != epoch
                || dist.author_id() != ct.author_id
            {
                return Err(DaemonError::InvalidInput(
                    "SenderKeyDistribution metadata mismatch".to_string(),
                ));
            }

            let existing_rec =
                rt.vault
                    .get_sender_key(space_id, channel_id, epoch, &author_id_str)?;
            let (mut recipient_state, plain_bytes) = if let Some(rec) = existing_rec {
                let mut st = SenderKeyRecipientState::from_bytes(&rec.state_bytes)?;
                match st.decrypt(&ct) {
                    Ok(plain) => (st, Zeroizing::new(plain)),
                    Err(CryptoError::SignatureVerificationFailed) => {
                        // Author rotated SenderKeyState within the epoch (e.g. after backup restore).
                        let mut fresh = SenderKeyRecipientState::from_distribution(&dist)?;
                        let plain = fresh.decrypt(&ct)?;
                        (fresh, Zeroizing::new(plain))
                    }
                    Err(err) => return Err(DaemonError::Crypto(err)),
                }
            } else {
                let mut fresh = SenderKeyRecipientState::from_distribution(&dist)?;
                let plain = fresh.decrypt(&ct)?;
                (fresh, Zeroizing::new(plain))
            };

            let mut wire: ChannelWirePayload = decode_cbor_slice(&plain_bytes)?;
            if wire.message_id != msg_id
                || wire.space_id != space_id
                || wire.channel_id != channel_id
                || wire.sender_id != author_id_str
            {
                return Err(DaemonError::InvalidInput(
                    "ChannelWirePayload inner metadata mismatch".to_string(),
                ));
            }

            let original = space_posts::receive(&mut wire)?;

            // Persist updated `SenderKeyRecipientState` only after full inner validation.
            let now_ms = unix_ms();
            rt.vault.put_sender_key(&SenderKeyRecord {
                space_id: space_id.to_string(),
                channel_id: channel_id.to_string(),
                epoch,
                author_id: author_id_str.clone(),
                state_bytes: recipient_state.to_bytes()?,
                updated_at_ms: now_ms,
            })?;
            recipient_state.zeroize();

            if let Ok(desc) = IdentityDescriptor::from_bytes(&wire.sender_descriptor_bytes)
                && desc.account_id().to_wbg0_string() == author_id_str
                && PrivateRoute::from_bytes(&wire.sender_route_bytes).is_ok()
            {
                rt.known_endpoints.insert(
                    author_id_str.clone(),
                    KnownPeerEndpoint {
                        account_id: author_id_str.clone(),
                        alias: wire.sender_alias.clone(),
                        descriptor_bytes: wire.sender_descriptor_bytes.clone(),
                        route_bytes: wire.sender_route_bytes.clone(),
                    },
                );
                let _ = Self::save_runtime_bundle(rt);
            }

            if wire.typing_only {
                (
                    InboundChannelAction::Typing {
                        sender_id: author_id_str,
                        sender_alias: wire.sender_alias,
                    },
                    None,
                )
            } else if let Some(ref target_id) = wire.edit_target_id {
                let edited_at_ms = wire.edited_at_ms.ok_or_else(|| {
                    DaemonError::InvalidInput(
                        "missing edited_at_ms in channel edit frame".to_string(),
                    )
                })?;
                let sig_bytes = wire.edit_sig.as_ref().ok_or_else(|| {
                    DaemonError::InvalidInput("missing edit_sig in channel edit frame".to_string())
                })?;
                let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
                    DaemonError::InvalidInput("invalid channel edit signature length".to_string())
                })?;
                let author_desc = IdentityDescriptor::from_bytes(&wire.sender_descriptor_bytes)?;
                if author_desc.account_id() != ct.author_id {
                    return Err(DaemonError::Forbidden(
                        "channel edit author descriptor mismatch".to_string(),
                    ));
                }
                let transcript = edit_signing_transcript(
                    "channel",
                    channel_id,
                    target_id,
                    &ct.author_id.to_bytes(),
                    &wire.body,
                    edited_at_ms,
                );
                author_desc.verify_message(&transcript, &sig_arr)?;

                let proof = channel_edit_proof(&sig_arr, &author_desc)?;
                let updated = rt.vault.apply_verified_channel_edit(
                    target_id,
                    channel_id,
                    &author_id_str,
                    &wire.body,
                    edited_at_ms,
                    &proof,
                    false,
                )?;
                let owner_slot2 = if space.owner_id == rt.account_id_str {
                    self.append_and_seal_owner_channel_sync_log(
                        rt,
                        space_ref(&space),
                        channel_id,
                        epoch,
                        msg_id,
                        payload,
                    )
                    .ok()
                } else {
                    None
                };
                if updated {
                    (
                        InboundChannelAction::Edited {
                            message_id: target_id.clone(),
                            body: wire.body,
                            edited_at_ms,
                            scope_id: channel_id.to_string(),
                        },
                        owner_slot2,
                    )
                } else {
                    (InboundChannelAction::NoOp, owner_slot2)
                }
            } else {
                let (msg_rec, proof) = original.ok_or_else(|| {
                    DaemonError::InvalidInput("Missing original channel post.".into())
                })?;
                rt.vault.put_message(&msg_rec)?;
                if let Some(proof) = proof {
                    rt.vault.save_channel_post_proof(&msg_rec, &proof)?;
                }
                let stored = rt
                    .vault
                    .get_message(msg_id)?
                    .ok_or_else(|| DaemonError::NotFound(msg_id.to_string()))?;
                let view = Self::build_message_view(&rt.vault, &stored)?;

                let owner_slot2 = if space.owner_id == rt.account_id_str {
                    self.append_and_seal_owner_channel_sync_log(
                        rt,
                        space_ref(&space),
                        channel_id,
                        epoch,
                        msg_id,
                        payload,
                    )
                    .ok()
                } else {
                    None
                };
                (InboundChannelAction::Message(Box::new(view)), owner_slot2)
            }
        };

        if let Some((owner_pk, schema, entry)) = maybe_owner_slot2 {
            let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
        }
        match action {
            InboundChannelAction::NoOp => {}
            InboundChannelAction::Message(view) => {
                self.emit_event(
                    "channel_message",
                    json!({
                        "channel_id": channel_id,
                        "message": view,
                    }),
                );
            }
            InboundChannelAction::Edited {
                message_id,
                body,
                edited_at_ms,
                scope_id,
            } => {
                self.emit_event(
                    "message_edited",
                    json!({
                        "message_id": message_id,
                        "body": body,
                        "edited_at_ms": edited_at_ms,
                        "edit_verified": true,
                        "scope_id": scope_id,
                    }),
                );
            }
            InboundChannelAction::Typing {
                sender_id,
                sender_alias,
            } => {
                self.emit_event(
                    "typing",
                    json!({
                        "scope_kind": "channel",
                        "scope_id": channel_id,
                        "sender_id": sender_id,
                        "sender_alias": sender_alias,
                    }),
                );
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Ed25519-Signed Reactions & Anti-Resurrection Delete Tombstones
    // -------------------------------------------------------------------------

    /// Adds or removes an `Ed25519`-signed emoji reaction on `message_id`.
    pub(crate) async fn react_message(
        &self,
        message_id: &str,
        req: ReactMessageRequest,
    ) -> Result<ReactMessageResponse> {
        let emoji = req.emoji.trim().to_string();
        if emoji.is_empty() || emoji.chars().count() > 32 {
            return Err(DaemonError::InvalidInput(
                "emoji must be 1..=32 characters".to_string(),
            ));
        }

        let (reactions, frame, targets, access, vault_arc) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let msg = rt
                .vault
                .get_message(message_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("message {message_id}")))?;

            let access = if msg.scope_kind == MessageScopeKind::Channel {
                let space = Self::active_channel_space(rt, &msg.scope_id)?;
                Some(SpaceAccess::capture(&rt.vault, &space.space_id)?)
            } else {
                rt.ensure_dm_allowed(&msg.scope_id)?;
                None
            };

            let targets = Self::resolve_message_scope_routes(rt, &msg)?;
            let summaries =
                rt.vault
                    .set_reaction(message_id, &rt.account_id_str, &emoji, req.remove)?;
            let mut map = BTreeMap::new();
            for s in summaries {
                map.insert(s.emoji, s.sender_ids);
            }

            let scope_kind = msg.scope_kind.as_str().to_string();
            let scope_id = msg.scope_id.clone();
            let sender_bytes = rt.account_id.to_bytes();
            let transcript = reaction_signing_transcript(
                &scope_kind,
                &scope_id,
                message_id,
                &sender_bytes,
                &emoji,
                req.remove,
            );
            let sig = rt.identity.sign(&transcript).to_vec();

            let frame = AppMessage::ReactionFrame {
                scope_kind,
                scope_id,
                msg_id: message_id.to_string(),
                sender_id: sender_bytes,
                emoji,
                remove: req.remove,
                sig,
            };
            (map, frame, targets, access, Arc::clone(&rt.vault))
        };

        for (peer_id, route) in targets {
            self.deliver_scoped_push(
                &vault_arc,
                format!("react:{message_id}:{peer_id}:{}", unix_ms()),
                Some(peer_id),
                &route,
                frame.clone(),
                access.as_ref(),
            )
            .await;
        }

        let _guard = if let Some(access) = &access {
            let _ = self.publish_space_history_snapshot(&access.id).await;
            Some(self.current_space_action(&vault_arc, access).await?)
        } else {
            None
        };

        self.emit_event(
            "reaction_update",
            json!({
                "message_id": message_id,
                "reactions": reactions,
            }),
        );
        Ok(ReactMessageResponse {
            message_id: message_id.to_string(),
            reactions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn handle_reaction_frame(
        &self,
        scope_kind: &str,
        scope_id: &str,
        msg_id: &str,
        sender_id: [u8; 32],
        emoji: &str,
        remove: bool,
        sig: &[u8],
    ) -> Result<()> {
        let sig_arr: [u8; 64] = sig
            .try_into()
            .map_err(|_| DaemonError::InvalidInput("invalid reaction signature length".into()))?;
        let sender_id_str = AccountId(sender_id).to_wbg0_string();
        let transcript =
            reaction_signing_transcript(scope_kind, scope_id, msg_id, &sender_id, emoji, remove);

        let reactions = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            let Some(sender_desc) = Self::lookup_known_descriptor(rt, &sender_id_str) else {
                return Ok(());
            };
            sender_desc.verify_message(&transcript, &sig_arr)?;

            // Reactions are stored by message ID. A shared channel must never
            // authorize a reaction on the sender's blocked direct conversation.
            let Some(target) = rt.vault.get_message(msg_id)? else {
                return Ok(());
            };
            match scope_kind {
                "dm" => {
                    rt.ensure_dm_allowed(&sender_id_str)?;
                    if rt.vault.get_contact(&sender_id_str)?.is_none() {
                        return Err(DaemonError::Forbidden("unknown DM reactor".to_string()));
                    }
                    if target.scope_kind != MessageScopeKind::Dm
                        || target.scope_id != sender_id_str
                        || (scope_id != rt.account_id_str && scope_id != sender_id_str)
                    {
                        return Err(DaemonError::Forbidden("DM reaction scope mismatch".into()));
                    }
                }
                "channel" => {
                    if target.scope_kind != MessageScopeKind::Channel || target.scope_id != scope_id
                    {
                        return Err(DaemonError::Forbidden(
                            "channel reaction scope mismatch".into(),
                        ));
                    }
                    let Some(ch) = rt.vault.get_channel(scope_id)? else {
                        return Ok(());
                    };
                    let Some(sp) = rt.vault.get_space(&ch.space_id)? else {
                        return Ok(());
                    };
                    Self::ensure_active_space_member(&sp, &sender_id_str)?;
                }
                _ => return Ok(()),
            }

            let summaries = rt
                .vault
                .set_reaction(msg_id, &sender_id_str, emoji, remove)?;
            let mut map = BTreeMap::new();
            for s in summaries {
                map.insert(s.emoji, s.sender_ids);
            }
            map
        };

        self.emit_event(
            "reaction_update",
            json!({
                "message_id": msg_id,
                "reactions": reactions,
            }),
        );
        Ok(())
    }

    /// Compare metadata without disclosing message text in a terminal review.
    fn received_dm_review(rt: &UnlockedRuntime, id: &str) -> Result<serde_json::Value> {
        let msg = rt
            .vault
            .get_message(id)?
            .filter(|msg| !msg.deleted)
            .ok_or_else(|| DaemonError::NotFound("received message".into()))?;
        if msg.scope_kind != MessageScopeKind::Dm
            || msg.sender_id != msg.scope_id
            || msg.sender_id == rt.account_id_str
        {
            return Err(DaemonError::Forbidden("Choose a received DM.".into()));
        }
        if rt.vault.dm_removed(&msg.scope_id)? {
            return Err(DaemonError::NotFound("received message".into()));
        }
        Ok(json!({
            "account_id": rt.account_id_str, "contact_id": msg.scope_id,
            "message_id": id, "created_at_ms": msg.created_at_ms,
            "edited_at_ms": msg.edited_at_ms,
        }))
    }

    pub(crate) async fn review_received_dm_removal(&self, id: &str) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        Self::received_dm_review(guard.as_ref().ok_or(DaemonError::VaultLocked)?, id)
    }

    /// Keep a redacted row for duplicate delivery and late edits. This local
    /// action never signs a deletion, resolves routes or queues a peer frame.
    pub(crate) async fn remove_received_dm(
        &self,
        id: &str,
        review: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let current = Self::received_dm_review(rt, id)?;
        if &current != review {
            return Err(DaemonError::Conflict(
                "The message or account changed. Review it again.".into(),
            ));
        }
        rt.vault.apply_tombstone(
            id,
            &rt.account_id_str,
            unix_ms(),
            crate::service::saved_media_handle,
        )?;
        rt.media_chunks.cancel_video_for_message(id);
        self.offline_message_removed();
        self.emit_event(
            "message_deleted",
            json!({
                "message_id": id, "scope_kind": "dm", "scope_id": current["contact_id"],
            }),
        );
        Ok(json!({ "message_id": id, "deleted": true, "local_only": true }))
    }

    /// Issues an `Ed25519`-signed deletion tombstone (permitted for message author or Space owner).
    pub(crate) async fn delete_message(&self, message_id: &str) -> Result<DeleteMessageResponse> {
        let (frame, targets, access, vault_arc, dm_retraction_queued) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let msg = rt
                .vault
                .get_message(message_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("message {message_id}")))?;

            let mut access = None;
            let is_author = msg.sender_id == rt.account_id_str;
            let is_space_owner = if msg.scope_kind == MessageScopeKind::Channel {
                let space = Self::active_channel_space(rt, &msg.scope_id)?;
                access = Some(SpaceAccess::capture(&rt.vault, &space.space_id)?);
                space.owner_id == rt.account_id_str
            } else {
                false
            };

            if !is_author && !is_space_owner {
                return Err(DaemonError::Forbidden(
                    "only the message author or Space owner may delete this message".to_string(),
                ));
            }

            let mut targets = Self::resolve_message_scope_routes(rt, &msg)?;
            let scope_kind = msg.scope_kind.as_str().to_string();
            let scope_id = msg.scope_id.clone();
            let sender_bytes = rt.account_id.to_bytes();
            let transcript =
                tombstone_signing_transcript(&scope_kind, &scope_id, message_id, &sender_bytes);
            let sig = rt.identity.sign(&transcript).to_vec();

            let frame = AppMessage::DeleteTombstoneFrame {
                scope_kind,
                scope_id,
                msg_id: message_id.to_string(),
                sender_id: sender_bytes,
                sig,
            };
            // The managed mesh does not admit deletion frames. Never save
            // one there to send later under a different policy.
            let retraction = if msg.scope_kind == MessageScopeKind::Dm && !self.managed_mesh() {
                Some(self.route_push_outbox_entry(
                    format!("del:{message_id}:{}", msg.scope_id),
                    Some(msg.scope_id.clone()),
                    targets.first().map(|(_, route)| route),
                    frame.clone(),
                    0,
                )?)
            } else {
                None
            };
            rt.vault.apply_tombstone_with_retraction(
                message_id,
                &rt.account_id_str,
                unix_ms(),
                crate::service::saved_media_handle,
                retraction.as_ref(),
            )?;
            rt.media_chunks.cancel_video_for_message(message_id);
            self.offline_message_removed();
            let queued = (msg.scope_kind == MessageScopeKind::Dm).then_some(retraction.is_some());
            if queued.is_some() {
                // The journal worker owns even the first attempt, so a
                // late failure cannot replace an already completed retry.
                targets.clear();
            }
            if retraction.is_some() {
                self.outbox_notify.notify_one();
            }
            (frame, targets, access, Arc::clone(&rt.vault), queued)
        };

        for (peer_id, route) in targets {
            self.deliver_scoped_push(
                &vault_arc,
                format!("del:{message_id}:{peer_id}"),
                Some(peer_id),
                &route,
                frame.clone(),
                access.as_ref(),
            )
            .await;
        }

        let _guard = if let Some(access) = &access {
            let _ = self.publish_space_history_snapshot(&access.id).await;
            Some(self.current_space_action(&vault_arc, access).await?)
        } else {
            None
        };

        self.emit_event("message_deleted", json!({ "message_id": message_id }));
        Ok(DeleteMessageResponse {
            deleted: true,
            message_id: message_id.to_string(),
            dm_retraction_queued,
        })
    }

    pub(crate) async fn handle_delete_tombstone_frame(
        &self,
        scope_kind: &str,
        scope_id: &str,
        msg_id: &str,
        sender_id: [u8; 32],
        sig: &[u8],
    ) -> Result<()> {
        let sig_arr: [u8; 64] = sig
            .try_into()
            .map_err(|_| DaemonError::InvalidInput("invalid tombstone signature length".into()))?;
        let sender_id_str = AccountId(sender_id).to_wbg0_string();
        let transcript = tombstone_signing_transcript(scope_kind, scope_id, msg_id, &sender_id);

        let deleted_scope_kind = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            let Some(sender_desc) = Self::lookup_known_descriptor(rt, &sender_id_str) else {
                return Ok(());
            };
            sender_desc.verify_message(&transcript, &sig_arr)?;

            let deleted_scope_kind = if let Some(existing_msg) = rt.vault.get_message(msg_id)? {
                // A DM sender addresses our account. Both sides use the same
                // channel ID for a Space message.
                let matches_scope = match existing_msg.scope_kind {
                    MessageScopeKind::Dm => {
                        scope_kind == "dm"
                            && scope_id == rt.account_id_str
                            && existing_msg.scope_id == sender_id_str
                    }
                    MessageScopeKind::Channel => {
                        scope_kind == "channel" && scope_id == existing_msg.scope_id
                    }
                };
                if !matches_scope {
                    return Err(DaemonError::Forbidden("deletion scope mismatch".into()));
                }
                let is_author = existing_msg.sender_id == sender_id_str;
                let is_space_owner = if existing_msg.scope_kind == MessageScopeKind::Channel {
                    rt.vault
                        .get_channel(&existing_msg.scope_id)?
                        .and_then(|ch| rt.vault.get_space(&ch.space_id).ok().flatten())
                        .is_some_and(|sp| sp.owner_id == sender_id_str)
                } else {
                    false
                };
                if !is_author && !is_space_owner {
                    return Err(DaemonError::Forbidden(
                        "unauthorized tombstone issuer".to_string(),
                    ));
                }
                existing_msg.scope_kind.as_str()
            } else {
                // Out-of-order tombstone arrived before message: authorize scope membership so
                // delayed message replay cannot resurrect deleted content!
                match scope_kind {
                    "dm" => {
                        if scope_id != rt.account_id_str
                            || rt.vault.get_contact(&sender_id_str)?.is_none()
                        {
                            return Err(DaemonError::Forbidden("unknown DM sender".into()));
                        }
                    }
                    "channel" => {
                        let Some(ch) = rt.vault.get_channel(scope_id)? else {
                            return Ok(());
                        };
                        let Some(sp) = rt.vault.get_space(&ch.space_id)? else {
                            return Ok(());
                        };
                        Self::ensure_active_space_member(&sp, &sender_id_str)?;
                    }
                    _ => return Ok(()),
                }
                scope_kind
            };

            rt.vault.apply_tombstone(
                msg_id,
                &sender_id_str,
                unix_ms(),
                crate::service::saved_media_handle,
            )?;
            rt.media_chunks.cancel_video_for_message(msg_id);
            self.offline_message_removed();
            deleted_scope_kind
        };

        self.emit_event(
            "message_deleted",
            json!({
                "message_id": msg_id,
                "scope_kind": deleted_scope_kind,
            }),
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Author-Signed Message Editing, Ephemeral Typing, & Space History Sync
    // -------------------------------------------------------------------------

    /// Applies an `Ed25519` author-signed edit to `message_id` and transmits it over Double Ratchet or `SenderKey`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn edit_message(
        &self,
        message_id: &str,
        req: EditMessageRequest,
    ) -> Result<MessageEnvelopeResponse> {
        enum EditDispatch {
            Dm {
                contact_id: String,
                route: PrivateRoute,
                frame: AppMessage,
                vault: Arc<VaultDb>,
            },
            Channel {
                access: SpaceAccess,
                channel_id: String,
                epoch: u64,
                frame_msg_id: String,
                frame_bytes: Vec<u8>,
                targets: Vec<(String, PrivateRoute)>,
                owner_slot2: Option<([u8; 32], DhtSchema, wbg_dht::SignedSubkey)>,
                vault: Arc<VaultDb>,
            },
        }

        if req.body.trim().is_empty() {
            return Err(DaemonError::InvalidInput(
                "edited message body must not be empty".to_string(),
            ));
        }
        if req.body.len() > 64 * 1024 {
            return Err(DaemonError::PayloadTooLarge);
        }

        let (view, edited_at_ms, scope_id, dispatch) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let msg = rt
                .vault
                .get_message(message_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("message {message_id}")))?;
            if msg.deleted {
                return Err(DaemonError::Conflict(
                    "cannot edit tombstoned message".to_string(),
                ));
            }
            if msg.sender_id != rt.account_id_str {
                return Err(DaemonError::Forbidden(
                    "only the original author may edit this message".to_string(),
                ));
            }
            if msg.scope_kind == MessageScopeKind::Dm {
                rt.authorized_dm_contact(&msg.scope_id)?;
            }

            let now_ms = unix_ms();
            let edited_at_ms =
                now_ms.max(msg.edited_at_ms.map_or(0, |prev| prev.saturating_add(1)));
            let sender_bytes = rt.account_id.to_bytes();
            let scope_kind_str = msg.scope_kind.as_str();
            let scope_id = msg.scope_id.clone();
            let transcript = edit_signing_transcript(
                scope_kind_str,
                &scope_id,
                message_id,
                &sender_bytes,
                &req.body,
                edited_at_ms,
            );
            let sig = rt.identity.sign(&transcript).to_vec();

            let applied = match msg.scope_kind {
                MessageScopeKind::Dm => rt.vault.edit_message(
                    message_id,
                    &rt.account_id_str,
                    &req.body,
                    edited_at_ms,
                )?,
                MessageScopeKind::Channel => {
                    Self::active_channel_space(rt, &scope_id)?;
                    rt.vault.apply_verified_channel_edit(
                        message_id,
                        &scope_id,
                        &rt.account_id_str,
                        &req.body,
                        edited_at_ms,
                        &channel_edit_proof(&sig, &rt.descriptor)?,
                        true,
                    )?
                }
            };
            if !applied {
                return Err(DaemonError::Conflict(
                    "message could not be edited".to_string(),
                ));
            }
            let updated_rec = rt
                .vault
                .get_message(message_id)?
                .ok_or_else(|| DaemonError::NotFound(message_id.to_string()))?;
            let view = Self::build_message_view(&rt.vault, &updated_rec)?;

            let dispatch = match msg.scope_kind {
                MessageScopeKind::Dm => {
                    let contact = rt
                        .vault
                        .get_contact(&scope_id)?
                        .ok_or_else(|| DaemonError::NotFound(format!("contact {scope_id}")))?;
                    let sess_rec = rt
                        .vault
                        .get_dm_session(&scope_id)?
                        .ok_or_else(|| DaemonError::NotFound(format!("dm_session {scope_id}")))?;
                    let mut session =
                        DoubleRatchetSession::from_bytes(&sess_rec.ratchet_state_bytes)?;
                    let my_route_bytes = rt.private_route.to_bytes()?;
                    let wire = DmWirePayload::Edit {
                        message_id: message_id.to_string(),
                        new_body: req.body.clone(),
                        edited_at_ms,
                        author_sig: sig,
                        sender_route_bytes: my_route_bytes.clone(),
                    };
                    let plain_bytes = Zeroizing::new(encode_cbor_vec(&wire)?);
                    let ratchet_msg = session.encrypt(&plain_bytes)?;
                    rt.vault.put_dm_session(&DmSessionRecord {
                        contact_id: scope_id.clone(),
                        ratchet_state_bytes: session.to_bytes()?,
                        updated_at_ms: now_ms,
                    })?;
                    let raw_ratchet = ratchet_msg.to_bytes()?;
                    let payload = wrap_dm_ratchet_payload_for_contact(
                        &contact,
                        &my_route_bytes,
                        &raw_ratchet,
                    )?;
                    let peer_id = AccountId::from_wbg0_string(&scope_id)?;
                    let seq = rt.vault.next_local_seq()?;
                    let frame = AppMessage::DmRatchetFrame {
                        sender_id: sender_bytes,
                        recipient_id: peer_id.to_bytes(),
                        msg_id: format!("dmedit-{seq}-{}", random_hex_8()?),
                        payload,
                    };
                    let route = PrivateRoute::from_bytes(&contact.route_blob)?;
                    EditDispatch::Dm {
                        contact_id: scope_id.clone(),
                        route,
                        frame,
                        vault: Arc::clone(&rt.vault),
                    }
                }
                MessageScopeKind::Channel => {
                    let channel = rt
                        .vault
                        .get_channel(&scope_id)?
                        .ok_or_else(|| DaemonError::NotFound(format!("channel {scope_id}")))?;
                    let space = rt.vault.get_space(&channel.space_id)?.ok_or_else(|| {
                        DaemonError::NotFound(format!("space {}", channel.space_id))
                    })?;
                    Self::ensure_active_space_member(&space, &rt.account_id_str)?;

                    let epoch_key = reconstruct_space_epoch_key(&space)?;
                    let mut sender_state = if let Some(existing) = rt.vault.get_sender_key(
                        &space.space_id,
                        &scope_id,
                        space.epoch,
                        &rt.account_id_str,
                    )? {
                        SenderKeyState::from_bytes(&existing.state_bytes)?
                    } else {
                        SenderKeyState::generate(
                            &space.space_id,
                            &scope_id,
                            space.epoch,
                            rt.account_id,
                        )?
                    };

                    let seq = rt.vault.next_local_seq()?;
                    let frame_msg_id = format!("chedit-{seq}-{}", random_hex_8()?);
                    let dist = sender_state.export_distribution();
                    let sealed_distribution = dist.seal_with_epoch_key(&epoch_key)?;

                    let wire_payload = ChannelWirePayload {
                        message_id: frame_msg_id.clone(),
                        space_id: space.space_id.clone(),
                        channel_id: scope_id.clone(),
                        thread_root_id: updated_rec.thread_root_id.clone(),
                        reply_to_id: updated_rec.reply_to_id.clone(),
                        sender_id: rt.account_id_str.clone(),
                        sender_alias: rt.alias.clone(),
                        body: req.body.clone(),
                        attachments: Vec::new(),
                        embed: None,
                        created_at_ms: updated_rec.created_at_ms,
                        sender_descriptor_bytes: rt.descriptor.to_bytes()?,
                        sender_route_bytes: rt.private_route.to_bytes()?,
                        edit_target_id: Some(message_id.to_string()),
                        edited_at_ms: Some(edited_at_ms),
                        edit_sig: Some(sig),
                        post_sig: None,
                        typing_only: false,
                    };
                    let plain_bytes = Zeroizing::new(encode_cbor_vec(&wire_payload)?);
                    let ct = sender_state.encrypt(&plain_bytes)?;
                    rt.vault.put_sender_key(&SenderKeyRecord {
                        space_id: space.space_id.clone(),
                        channel_id: scope_id.clone(),
                        epoch: space.epoch,
                        author_id: rt.account_id_str.clone(),
                        state_bytes: sender_state.to_bytes()?,
                        updated_at_ms: now_ms,
                    })?;

                    let bundle = ChannelFrameBundle {
                        sealed_distribution,
                        ciphertext_bytes: ct.to_bytes()?,
                    };
                    let frame_bytes = encode_cbor_vec(&bundle)?;
                    let targets = Self::collect_member_routes(rt, &space, true)?;
                    let owner_slot2 = if space.owner_id == rt.account_id_str {
                        self.append_and_seal_owner_channel_sync_log(
                            rt,
                            &space,
                            &scope_id,
                            space.epoch,
                            &frame_msg_id,
                            &frame_bytes,
                        )
                        .ok()
                    } else {
                        None
                    };

                    EditDispatch::Channel {
                        access: SpaceAccess::capture(&rt.vault, &space.space_id)?,
                        channel_id: scope_id.clone(),
                        epoch: space.epoch,
                        frame_msg_id,
                        frame_bytes,
                        targets,
                        owner_slot2,
                        vault: Arc::clone(&rt.vault),
                    }
                }
            };

            (view, edited_at_ms, scope_id, dispatch)
        };

        let _guard = match dispatch {
            EditDispatch::Dm {
                contact_id,
                route,
                frame,
                vault,
            } => {
                // Deletion may have won the race since we released the vault guard.
                if vault.get_tombstone(message_id)?.is_some() {
                    return Err(DaemonError::Conflict("message was deleted".to_string()));
                }
                self.deliver_or_queue_route_push(
                    &vault,
                    format!("dmedit:{message_id}:{edited_at_ms}"),
                    Some(contact_id),
                    &route,
                    frame,
                )
                .await;
                None
            }
            EditDispatch::Channel {
                access,
                channel_id,
                epoch,
                frame_msg_id,
                frame_bytes,
                targets,
                owner_slot2,
                vault,
            } => {
                if let Some((owner_pk, schema, entry)) = owner_slot2 {
                    let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await;
                }
                for (peer_id, route) in targets {
                    let app_msg = AppMessage::ChannelSenderKeyFrame {
                        space_id: access.id.clone(),
                        channel_id: channel_id.clone(),
                        epoch,
                        msg_id: frame_msg_id.clone(),
                        payload: frame_bytes.clone(),
                    };
                    self.deliver_scoped_push(
                        &vault,
                        format!("chedit:{frame_msg_id}:{peer_id}"),
                        Some(peer_id),
                        &route,
                        app_msg,
                        Some(&access),
                    )
                    .await;
                }
                let _ = self.publish_space_history_snapshot(&access.id).await;
                let guard = self.current_space_action(&vault, &access).await?;
                if !vault.get_message(message_id)?.is_some_and(|saved| {
                    !saved.deleted
                        && saved.scope_id == scope_id
                        && saved.edited_at_ms == Some(edited_at_ms)
                }) {
                    return Err(DaemonError::Conflict("The channel message changed.".into()));
                }
                Some(guard)
            }
        };

        self.emit_event(
            "message_edited",
            json!({
                "message_id": message_id,
                "body": view.body,
                "edited_at_ms": edited_at_ms,
                "edit_verified": view.edit_verified,
                "scope_id": scope_id,
            }),
        );
        Ok(MessageEnvelopeResponse { message: view })
    }

    /// Transmits an ephemeral encrypted typing indicator over Double Ratchet (`"dm"`) or
    /// Space `SenderKey` (`"channel"`) without storing rows in `messages` or `outbox_journal`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn send_typing(&self, req: TypingRequest) -> Result<TypingResponse> {
        let scope_kind = req.scope_kind.trim();
        let scope_id = req.scope_id.trim();
        if scope_id.is_empty() {
            return Err(DaemonError::InvalidInput(
                "scope_id must not be empty".to_string(),
            ));
        }

        let (vault, targets, frame) = match scope_kind {
            "dm" => {
                let (route, frame, vault) = {
                    let guard = self.unlocked.lock().await;
                    let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                    if !crate::types::DevicePrivacy::load(&rt.vault).share_typing() {
                        return Ok(TypingResponse { sent: false });
                    }
                    let wire = DmWirePayload::Typing {
                        sender_alias: rt.alias.clone(),
                        sender_route_bytes: rt.private_route.to_bytes()?,
                    };
                    let (route, frame) = Self::prepare_live_dm_locked(
                        rt,
                        scope_id,
                        format!("dmtype-{}", random_hex_8()?),
                        &wire,
                    )?;
                    (route, frame, Arc::clone(&rt.vault))
                };
                if let Err(DaemonError::DmContactBlocked) =
                    self.send_dm_frame(scope_id, &route, frame, &vault).await
                {
                    return Err(DaemonError::DmContactBlocked);
                }
                return Ok(TypingResponse { sent: true });
            }
            "channel" => {
                let guard = self.unlocked.lock().await;
                let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
                if !crate::types::DevicePrivacy::load(&rt.vault).share_typing() {
                    return Ok(TypingResponse { sent: false });
                }
                let channel = rt
                    .vault
                    .get_channel(scope_id)?
                    .ok_or_else(|| DaemonError::NotFound(format!("channel {scope_id}")))?;
                let space = rt
                    .vault
                    .get_space(&channel.space_id)?
                    .ok_or_else(|| DaemonError::NotFound(format!("space {}", channel.space_id)))?;
                Self::ensure_active_space_member(&space, &rt.account_id_str)?;

                let epoch_key = reconstruct_space_epoch_key(&space)?;
                let mut sender_state = if let Some(existing) = rt.vault.get_sender_key(
                    &space.space_id,
                    scope_id,
                    space.epoch,
                    &rt.account_id_str,
                )? {
                    SenderKeyState::from_bytes(&existing.state_bytes)?
                } else {
                    SenderKeyState::generate(&space.space_id, scope_id, space.epoch, rt.account_id)?
                };

                let now_ms = unix_ms();
                let frame_msg_id = format!("chtype-{}", random_hex_8()?);
                let dist = sender_state.export_distribution();
                let sealed_distribution = dist.seal_with_epoch_key(&epoch_key)?;
                let wire = ChannelWirePayload {
                    message_id: frame_msg_id.clone(),
                    space_id: space.space_id.clone(),
                    channel_id: scope_id.to_string(),
                    thread_root_id: None,
                    reply_to_id: None,
                    sender_id: rt.account_id_str.clone(),
                    sender_alias: rt.alias.clone(),
                    body: String::new(),
                    attachments: Vec::new(),
                    embed: None,
                    created_at_ms: now_ms,
                    sender_descriptor_bytes: rt.descriptor.to_bytes()?,
                    sender_route_bytes: rt.private_route.to_bytes()?,
                    edit_target_id: None,
                    edited_at_ms: None,
                    edit_sig: None,
                    post_sig: None,
                    typing_only: true,
                };
                let plain = Zeroizing::new(encode_cbor_vec(&wire)?);
                let ct = sender_state.encrypt(&plain)?;
                rt.vault.put_sender_key(&SenderKeyRecord {
                    space_id: space.space_id.clone(),
                    channel_id: scope_id.to_string(),
                    epoch: space.epoch,
                    author_id: rt.account_id_str.clone(),
                    state_bytes: sender_state.to_bytes()?,
                    updated_at_ms: now_ms,
                })?;

                let bundle = ChannelFrameBundle {
                    sealed_distribution,
                    ciphertext_bytes: ct.to_bytes()?,
                };
                let frame_bytes = encode_cbor_vec(&bundle)?;
                let targets = Self::collect_member_routes(rt, &space, true)?;
                let frame = AppMessage::ChannelSenderKeyFrame {
                    space_id: space.space_id.clone(),
                    channel_id: scope_id.to_string(),
                    epoch: space.epoch,
                    msg_id: frame_msg_id,
                    payload: frame_bytes,
                };
                (Arc::clone(&rt.vault), targets, frame)
            }
            _ => {
                return Err(DaemonError::InvalidInput(
                    "scope_kind must be 'dm' or 'channel'".to_string(),
                ));
            }
        };

        for (peer, route) in targets {
            let _ = self
                .send_route_message_report_for(&route, frame.clone(), Some((&vault, &peer)))
                .await;
        }
        Ok(TypingResponse { sent: true })
    }

    /// Uploads a `SpaceEpochKey`+`MediaKey`-sealed `SpaceHistorySnapshot` blob to `BlockStore`
    /// (and connected relay `BlockStore`s) and publishes its pointer to `SPACE_HISTORY_SUBKEY`.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn publish_space_history_snapshot(&self, space_id: &str) -> Result<usize> {
        let relays = self.eligible_media_destinations(self.client_routers().await);
        if relays.is_empty() {
            return Ok(0);
        }
        // Never advance the sequence past a snapshot whose deletions we
        // couldn't apply. A later authorized action can retry the local state.
        let Some(base) = self.sync_space_history_for_space(space_id).await? else {
            return Ok(0);
        };
        let prev_seq = base.pointer.as_ref().map_or(0, |sub| sub.seq);

        let (raw_ciphertexts, replica_handle, history_cap, entry, epoch, cid) = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(0);
            };
            if !base.read.current(rt)? {
                return Ok(0);
            }
            let Some(space) = rt.vault.get_space(space_id)? else {
                return Ok(0);
            };
            let epoch_key = reconstruct_space_epoch_key(&space)?;
            let (writer_sk, history_cap) =
                derive_space_history_capability(space_id, space.epoch, &epoch_key)?;
            if self
                .dht
                .get_subkey(history_cap.record_id, SPACE_HISTORY_SUBKEY)
                != base.pointer
            {
                return Ok(0);
            }

            let channels = rt.vault.list_channels_for_space(space_id)?;
            let mut history_messages = Vec::new();
            for ch in &channels {
                for rec in rt.vault.list_channel_messages(&ch.channel_id)? {
                    let reactions = if rec.deleted {
                        Vec::new()
                    } else {
                        rt.vault
                            .get_reaction_counts(&rec.message_id)?
                            .into_iter()
                            .map(|r| SpaceHistoryReaction {
                                emoji: r.emoji,
                                sender_ids: r.sender_ids,
                            })
                            .collect()
                    };
                    history_messages.push(SpaceHistoryMessage {
                        message_id: rec.message_id.clone(),
                        channel_id: ch.channel_id.clone(),
                        thread_root_id: rec.thread_root_id.clone(),
                        reply_to_id: rec.reply_to_id.clone(),
                        sender_id: rec.sender_id.clone(),
                        sender_alias: rec.sender_alias.clone(),
                        body: if rec.deleted {
                            String::new()
                        } else {
                            rec.body.clone()
                        },
                        attachments_json: if rec.deleted {
                            "[]".to_string()
                        } else {
                            rec.attachments_json.clone()
                        },
                        embed_json: if rec.deleted {
                            String::new()
                        } else {
                            rec.embed_json.clone()
                        },
                        deleted: rec.deleted,
                        created_at_ms: rec.created_at_ms,
                        edited_at_ms: if rec.deleted { None } else { rec.edited_at_ms },
                        edit_proof: saved_edit_proof(&rt.vault, &rec)?
                            .map(|proof| STANDARD.encode(proof)),
                        post_proof: space_posts::saved(&rt.vault, space_id, &rec)?
                            .map(|proof| STANDARD.encode(proof)),
                        reactions,
                    });
                }
            }
            history_messages.sort_by(|a, b| {
                a.created_at_ms
                    .cmp(&b.created_at_ms)
                    .then_with(|| a.message_id.cmp(&b.message_id))
            });

            let now_ms = unix_ms();
            let snapshot = SpaceHistorySnapshot {
                space_id: space_id.to_string(),
                epoch: space.epoch,
                updated_at_ms: now_ms,
                messages: history_messages,
            };
            let sealed_snapshot = Zeroizing::new(seal_space_history_snapshot(
                &epoch_key,
                space_id,
                space.epoch,
                &snapshot,
            )?);
            let (chunks, media_cap) = encrypt_media(&sealed_snapshot, SPACE_HISTORY_SNAPSHOT_MIME)?;
            let raw_ciphertexts: Vec<Vec<u8>> = chunks.into_iter().map(|c| c.ciphertext).collect();
            let cid_bytes = media_cap.blob_cid.to_bytes();
            self.blockstore
                .put_verified_blob(&cid_bytes, &raw_ciphertexts)?;

            rt.last_synced_history_cid
                .insert((space_id.to_string(), space.epoch), cid_bytes);

            let local_seq = rt.vault.next_local_seq()?;
            let seq = now_ms.max(local_seq).max(prev_seq.saturating_add(1));
            let ptr = SpaceHistoryPointer {
                space_id: space_id.to_string(),
                epoch: space.epoch,
                blob_cid: cid_bytes,
                media_key: *media_cap.media_key.as_bytes(),
                total_bytes: media_cap.total_bytes,
                chunk_count: media_cap.chunk_count,
                sha256_or_b3: *media_cap.plaintext_blake3(),
                updated_at_ms: now_ms,
            };
            let ptr_plain = Zeroizing::new(encode_cbor_vec(&ptr)?);
            let entry =
                history_cap.seal_subkey(SPACE_HISTORY_SUBKEY, seq, &writer_sk, &ptr_plain)?;
            let replica_handle = media_replica_handle(&cid_bytes, &media_cap.media_key);
            (
                raw_ciphertexts,
                replica_handle,
                history_cap,
                entry,
                space.epoch,
                cid_bytes,
            )
        };

        let report = self
            .replicate_media_chunks(replica_handle, &raw_ciphertexts, &relays, None)
            .await?;
        // Keep any previous pointer when no router accepted the replacement.
        if report.replicas_stored == 0 {
            return Ok(0);
        }

        // Another member may have published a deletion during the upload.
        // Recheck the exact predecessor, not just the numerical sequence.
        let (latest, complete) = self
            .poll_dht_subkey(history_cap.record_id, SPACE_HISTORY_SUBKEY)
            .await?;
        if !complete || latest != base.pointer {
            return Ok(0);
        }
        {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(0);
            };
            if !base.read.current(rt)?
                || self
                    .dht
                    .get_subkey(history_cap.record_id, SPACE_HISTORY_SUBKEY)
                    != base.pointer
                || rt
                    .last_synced_history_cid
                    .get(&(space_id.to_owned(), epoch))
                    != Some(&cid)
            {
                return Ok(0);
            }
        }
        self.publish_dht_subkey(history_cap.owner_pk, &history_cap.schema, &entry)
            .await
    }

    /// Fetches, decrypts, and merges the encrypted Space channel history snapshot from
    /// `SPACE_HISTORY_SUBKEY` + `BlockStore` for late joiners and offline catch-up.
    #[allow(clippy::too_many_lines)]
    async fn sync_space_history_for_space(
        &self,
        space_id: &str,
    ) -> Result<Option<SpaceHistoryBase>> {
        let (read, epoch_key, history_cap, last_cid) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(None);
            };
            let Some(space) = rt.vault.get_space(space_id)? else {
                return Ok(None);
            };
            if Self::ensure_active_space_member(&space, &rt.account_id_str).is_err() {
                return Ok(None);
            }
            let epoch_key = reconstruct_space_epoch_key(&space)?;
            let (_, cap) = derive_space_history_capability(space_id, space.epoch, &epoch_key)?;
            let last_cid = rt
                .last_synced_history_cid
                .get(&(space_id.to_string(), space.epoch))
                .copied();
            (
                SpaceHistoryRead::capture(&rt.vault, &space)?,
                epoch_key,
                cap,
                last_cid,
            )
        };
        let epoch = read.epoch;

        let (pointer, complete) = self
            .poll_dht_subkey(history_cap.record_id, SPACE_HISTORY_SUBKEY)
            .await?;
        let Some(subkey) = pointer.as_ref() else {
            return Ok(complete.then_some(SpaceHistoryBase { read, pointer }));
        };
        let ptr_plain = Zeroizing::new(history_cap.open_subkey(subkey)?);
        let ptr: SpaceHistoryPointer = decode_cbor_slice(&ptr_plain)?;
        if ptr.space_id != space_id
            || ptr.epoch != epoch
            || ptr.chunk_count == 0
            || ptr.chunk_count > 4096
        {
            return Ok(None);
        }
        if last_cid == Some(ptr.blob_cid) {
            return Ok(complete.then_some(SpaceHistoryBase { read, pointer }));
        }

        let media_key = MediaKey::from_bytes(ptr.media_key);
        let replica_handle = media_replica_handle(&ptr.blob_cid, &media_key);
        let mut raw_chunks = Vec::with_capacity(usize::try_from(ptr.chunk_count).unwrap_or(0));
        let peers = self.client_routers().await;
        for chunk_index in 0..ptr.chunk_count {
            if let Some(local_bytes) = self.blockstore.get_chunk(&ptr.blob_cid, chunk_index)? {
                raw_chunks.push(local_bytes);
                continue;
            }
            {
                let guard = self.unlocked.lock().await;
                let Some(rt) = guard.as_ref() else {
                    return Ok(None);
                };
                if !read.current(rt)? {
                    return Ok(None);
                }
            }
            let Some(chunk_bytes) = self
                .fetch_media_replica_chunk(&peers, replica_handle, chunk_index)
                .await?
            else {
                return Ok(None);
            };
            raw_chunks.push(chunk_bytes);
        }

        let att_cap = AttachmentCapability {
            suite: SUITE_TAG,
            blob_cid: BlobCid(ptr.blob_cid),
            media_key,
            mime: SPACE_HISTORY_SNAPSHOT_MIME.to_string(),
            total_bytes: ptr.total_bytes,
            chunk_count: ptr.chunk_count,
            sha256_or_b3: ptr.sha256_or_b3,
        };
        let encrypted_chunks = reconstruct_encrypted_chunks(&raw_chunks, &att_cap)?;
        let sealed_snapshot = Zeroizing::new(decrypt_media(&encrypted_chunks, &att_cap)?);
        let snapshot = open_space_history_snapshot(&epoch_key, space_id, epoch, &sealed_snapshot)?;
        if snapshot.space_id != space_id || snapshot.epoch != epoch {
            return Ok(None);
        }

        // Serialize the cache, merge and final notification with space_removed.
        let mut guard = self.unlocked.lock().await;
        let mut fully_merged = complete;
        let (new_messages, new_edits, new_reactions, new_deletes) = {
            let Some(rt) = guard.as_mut() else {
                return Ok(None);
            };
            if !read.current(rt)?
                || self
                    .dht
                    .get_subkey(history_cap.record_id, SPACE_HISTORY_SUBKEY)
                    != pointer
            {
                return Ok(None);
            }
            let _ = self
                .blockstore
                .put_verified_blob(&ptr.blob_cid, &raw_chunks);

            let valid_channels: BTreeSet<String> = rt
                .vault
                .list_channels_for_space(space_id)?
                .into_iter()
                .map(|c| c.channel_id)
                .collect();

            let mut new_messages = Vec::new();
            let mut new_edits = Vec::new();
            let mut new_reactions = Vec::new();
            let mut new_deletes = Vec::new();

            // Never emit a stale text or edit event for a post also deleted
            // later in this same snapshot.
            let mut messages = snapshot.messages;
            messages.sort_by_key(|message| !message.deleted);
            for hm in messages {
                // Apply known deletions even if another peer was unavailable.
                // Live backfill and frame replay wait for a successful poll.
                if !complete && !hm.deleted {
                    continue;
                }
                if !valid_channels.contains(&hm.channel_id) {
                    fully_merged = false;
                    continue;
                }
                let Ok(proof) = history_edit_proof(&hm) else {
                    // One invalid edit can't hold up the signed frame log.
                    continue;
                };
                match rt.vault.get_message(&hm.message_id)? {
                    None => {
                        if hm.deleted {
                            rt.vault.apply_tombstone(
                                &hm.message_id,
                                &hm.sender_id,
                                snapshot.updated_at_ms,
                                crate::service::saved_media_handle,
                            )?;
                        }
                        let rec = MessageRecord {
                            message_id: hm.message_id.clone(),
                            scope_kind: MessageScopeKind::Channel,
                            scope_id: hm.channel_id.clone(),
                            thread_root_id: hm.thread_root_id,
                            reply_to_id: hm.reply_to_id,
                            sender_id: hm.sender_id.clone(),
                            sender_alias: hm.sender_alias,
                            body: if hm.deleted { String::new() } else { hm.body },
                            attachments_json: if hm.deleted {
                                "[]".to_string()
                            } else {
                                hm.attachments_json
                            },
                            embed_json: if hm.deleted {
                                String::new()
                            } else {
                                hm.embed_json
                            },
                            receipt_state: ReceiptState::DeliveredToRecipient,
                            deleted: hm.deleted,
                            created_at_ms: hm.created_at_ms,
                            edited_at_ms: if hm.deleted { None } else { hm.edited_at_ms },
                        };
                        let Ok(original) =
                            space_posts::history(space_id, hm.post_proof.as_deref(), &rec)
                        else {
                            continue;
                        };
                        let stored_live = rt.vault.put_message(&rec)? && !hm.deleted;
                        if stored_live {
                            if let Some(original) = original {
                                rt.vault.save_channel_post_proof(&rec, &original)?;
                            }
                            if let (Some(at), Some(proof)) = (rec.edited_at_ms, proof.as_deref()) {
                                rt.vault.save_channel_edit_proof(
                                    &rec.message_id,
                                    &rec.scope_id,
                                    &rec.sender_id,
                                    &rec.body,
                                    at,
                                    proof,
                                )?;
                            }
                            for r in &hm.reactions {
                                for sid in &r.sender_ids {
                                    let _ =
                                        rt.vault.set_reaction(&hm.message_id, sid, &r.emoji, false);
                                }
                            }
                        }
                        if let Some(stored) = rt.vault.get_message(&hm.message_id)?
                            && let Ok(view) = Self::build_message_view(&rt.vault, &stored)
                        {
                            new_messages.push((hm.channel_id, view));
                        }
                    }
                    Some(existing) => {
                        // A history snapshot cannot change grants or content
                        // belonging to a different channel or conversation.
                        if existing.scope_kind != MessageScopeKind::Channel
                            || existing.scope_id != hm.channel_id
                            || existing.sender_id != hm.sender_id
                        {
                            fully_merged = false;
                            continue;
                        }
                        if hm.deleted && !existing.deleted {
                            rt.vault.apply_tombstone(
                                &hm.message_id,
                                &hm.sender_id,
                                snapshot.updated_at_ms,
                                crate::service::saved_media_handle,
                            )?;
                            rt.media_chunks.cancel_video_for_message(&hm.message_id);
                            self.offline_message_removed();
                            new_deletes.push(hm.message_id);
                        } else if !existing.deleted && !hm.deleted {
                            // An older client may have relayed the same post
                            // without the signature. Verify a late proof against
                            // the exact local content. Never replace it here.
                            if existing.edited_at_ms.is_none()
                                && hm.edited_at_ms.is_none()
                                && hm.post_proof.is_some()
                                && rt.vault.channel_post_proof(&hm.message_id)?.is_none()
                                && let Ok(Some(original)) = space_posts::history(
                                    space_id,
                                    hm.post_proof.as_deref(),
                                    &existing,
                                )
                                && rt.vault.save_channel_post_proof(&existing, &original)?
                            {
                                new_messages.push((
                                    hm.channel_id.clone(),
                                    Self::build_message_view(&rt.vault, &existing)?,
                                ));
                            }
                            // A legacy first observation remains unconfirmed.
                            // Its timestamp cannot replace an existing post.
                            if let (Some(remote_edit_ts), Some(proof)) =
                                (hm.edited_at_ms, proof.as_deref())
                                && rt.vault.apply_verified_channel_edit(
                                    &hm.message_id,
                                    &hm.channel_id,
                                    &hm.sender_id,
                                    &hm.body,
                                    remote_edit_ts,
                                    proof,
                                    false,
                                )?
                            {
                                new_edits.push((
                                    hm.message_id.clone(),
                                    hm.body.clone(),
                                    remote_edit_ts,
                                    hm.channel_id.clone(),
                                ));
                            }

                            let mut local_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
                            for s in rt.vault.get_reaction_counts(&hm.message_id)? {
                                local_map.insert(s.emoji, s.sender_ids.into_iter().collect());
                            }
                            let mut changed_reactions = false;
                            for r in &hm.reactions {
                                for sid in &r.sender_ids {
                                    let already = local_map
                                        .get(&r.emoji)
                                        .is_some_and(|set| set.contains(sid));
                                    if !already
                                        && rt
                                            .vault
                                            .set_reaction(&hm.message_id, sid, &r.emoji, false)
                                            .is_ok()
                                    {
                                        changed_reactions = true;
                                    }
                                }
                            }
                            if changed_reactions {
                                let mut updated_map = BTreeMap::new();
                                for s in rt.vault.get_reaction_counts(&hm.message_id)? {
                                    updated_map.insert(s.emoji, s.sender_ids);
                                }
                                new_reactions.push((hm.message_id, updated_map));
                            }
                        }
                    }
                }
            }

            if fully_merged {
                rt.last_synced_history_cid
                    .insert((space_id.to_string(), epoch), ptr.blob_cid);
            }
            (new_messages, new_edits, new_reactions, new_deletes)
        };

        for (channel_id, view) in new_messages {
            self.emit_event(
                "channel_message",
                json!({
                    "channel_id": channel_id,
                    "message": view,
                }),
            );
        }
        for (message_id, body, edited_at_ms, scope_id) in new_edits {
            self.emit_event(
                "message_edited",
                json!({
                    "message_id": message_id,
                    "body": body,
                    "edited_at_ms": edited_at_ms,
                    "edit_verified": true,
                    "scope_id": scope_id,
                }),
            );
        }
        for (message_id, reactions) in new_reactions {
            self.emit_event(
                "reaction_update",
                json!({
                    "message_id": message_id,
                    "reactions": reactions,
                }),
            );
        }
        for message_id in new_deletes {
            self.emit_event("message_deleted", json!({ "message_id": message_id }));
        }
        drop(guard);
        Ok(fully_merged.then_some(SpaceHistoryBase { read, pointer }))
    }

    // -------------------------------------------------------------------------
    // Encrypted Voice & Screen-Share Calls (`SFrame` AEAD via `SpaceEpochKey`)
    // -------------------------------------------------------------------------

    /// Returns currently active call rooms and participant rosters.
    pub(crate) async fn list_active_calls(&self) -> Result<ActiveCallsResponse> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let calls = rt
            .active_calls
            .iter()
            .map(|(room_id, roster)| ActiveCallView {
                room_id: room_id.clone(),
                participants: roster.iter().cloned().collect(),
            })
            .collect();
        Ok(ActiveCallsResponse { calls })
    }

    // A signed Space roster can remove someone but cannot join them to
    // a call. Apply this on the owner, on remaining peers and on removal.
    fn reconcile_space_calls(
        &self,
        rt: &mut UnlockedRuntime,
        space_id: &str,
        channels: &[String],
        members: &[String],
        epoch: u64,
    ) {
        let belongs = |room: &str| room_belongs_to_space(room, space_id, channels);
        rt.group_calls.retain(|room, call| {
            if !belongs(room) {
                return true;
            }
            if !members.contains(&rt.account_id_str) {
                return false;
            }
            call.reconcile(epoch, members);
            true
        });
        if !members.contains(&rt.account_id_str) {
            rt.joined_calls.retain(|room| !belongs(room));
        }
        rt.call_rx_seq
            .retain(|(room, _, prior), _| *prior == epoch || !belongs(room));
        rt.active_calls.retain(|room, roster| {
            if !belongs(room) {
                return true;
            }
            let before = roster.len();
            roster.retain(|id| members.contains(id));
            if before != roster.len() {
                self.emit_event(
                    "call_state",
                    json!({"room_id": room, "participants": roster}),
                );
            }
            !roster.is_empty()
        });
    }

    /// Joins an encrypted voice/screen call room and broadcasts an encrypted join control frame.
    pub(crate) async fn join_call(&self, req: CallRoomRequest) -> Result<JoinCallResponse> {
        let room_id = call_room_id(&req.room_id)?;
        if let Some(peer) = direct_peer(&room_id) {
            let participants = self.change_direct_call(peer, true, req.answer_only).await?;
            return Ok(JoinCallResponse {
                room_id: format!("dm-{peer}"),
                joined: true,
                participants,
            });
        }
        if req.answer_only {
            return Err(DaemonError::InvalidInput("Expected a direct call.".into()));
        }
        let (participants, wire_msg, routes) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let resolved = Self::resolve_call_room_outbound(rt, &room_id, CallAction::Presence)?;
            let wire_msg = group_calls::change(rt, &room_id, &resolved, true)?;
            let roster = rt.active_calls.entry(room_id.clone()).or_default();
            roster.insert(rt.account_id_str.clone());
            let participants: Vec<String> = roster.iter().cloned().collect();
            rt.joined_calls.insert(room_id.clone());
            self.emit_event(
                "call_state",
                json!({"room_id": room_id, "participants": participants}),
            );
            let routes = Self::routes_for_peer_ids(rt, &resolved.recipient_ids);
            (participants, wire_msg, routes)
        };

        if let Some(wire_msg) = wire_msg {
            for route in routes {
                let _ = self.send_route_message(&route, wire_msg.clone()).await;
            }
        }
        Ok(JoinCallResponse {
            room_id,
            joined: true,
            participants,
        })
    }

    /// Leaves an encrypted call room and broadcasts an encrypted leave control frame.
    pub(crate) async fn leave_call(&self, req: CallRoomRequest) -> Result<LeaveCallResponse> {
        let room_id = call_room_id(&req.room_id)?;
        if let Some(peer) = direct_peer(&room_id) {
            self.change_direct_call(peer, false, false).await?;
            return Ok(LeaveCallResponse {
                room_id: format!("dm-{peer}"),
                left: true,
            });
        }
        let maybe_wire_and_routes = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            rt.joined_calls.remove(&room_id);
            let maybe_send = Self::resolve_call_room_outbound(rt, &room_id, CallAction::Presence)
                .ok()
                .and_then(|resolved| {
                    let msg = group_calls::change(rt, &room_id, &resolved, false).ok()??;
                    Some((msg, Self::routes_for_peer_ids(rt, &resolved.recipient_ids)))
                });
            // Local withdrawal always succeeds, including a failed announcement.
            if let Some(call) = rt.group_calls.get_mut(&room_id) {
                call.local_join(None);
            }
            let participants = if let Some(roster) = rt.active_calls.get_mut(&room_id) {
                roster.remove(&rt.account_id_str);
                let rem: Vec<String> = roster.iter().cloned().collect();
                if roster.is_empty() {
                    rt.active_calls.remove(&room_id);
                }
                rem
            } else {
                Vec::new()
            };
            self.emit_event(
                "call_state",
                json!({"room_id": room_id, "participants": participants}),
            );
            maybe_send
        };

        if let Some((msg, routes)) = maybe_wire_and_routes {
            for route in routes {
                let _ = self.send_route_message(&route, msg.clone()).await;
            }
        }
        Ok(LeaveCallResponse {
            room_id,
            left: true,
        })
    }

    /// Encrypts a real-time audio or picture frame with `wbg_crypto::encrypt_call_frame`
    /// and transmits it over the sealed overlay.
    pub(crate) async fn send_call_frame(
        &self,
        req: SendCallFrameRequest,
    ) -> Result<SendCallFrameResponse> {
        let room_id = call_room_id(&req.room_id)?;
        let room_id = direct_peer(&room_id)
            .map(|peer| format!("dm-{peer}"))
            .unwrap_or(room_id);
        let kind = req.kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "audio" | "screen" | CALL_CAMERA) {
            return Err(DaemonError::InvalidInput(
                "call frame kind must be 'audio', 'screen', or 'camera'".to_string(),
            ));
        }
        let raw_frame = Zeroizing::new(
            STANDARD
                .decode(req.data_b64.trim())
                .map_err(|_| DaemonError::InvalidInput("invalid base64 call frame".to_string()))?,
        );
        if raw_frame.len() > 2 * 1024 * 1024 {
            return Err(DaemonError::PayloadTooLarge);
        }

        let screen = kind == "screen";
        let camera = kind == CALL_CAMERA;
        if camera {
            validate_camera_frame(&raw_frame)?;
        }
        let (routes, recipient_count, dm_vault) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !rt.joined_calls.contains(&room_id) {
                return Err(DaemonError::Forbidden(
                    "Join the call before sharing media.".into(),
                ));
            }
            let resolved = if camera && !room_id.starts_with(BROADCAST_PREFIX) {
                resolve_camera_dm(rt, &room_id)?
            } else {
                Self::resolve_call_room_outbound(rt, &room_id, CallAction::Media)?
            };
            let outbound_room_wire =
                outbound_wire_room_id(&room_id, &rt.account_id_str, &resolved.recipient_ids);
            let seq =
                next_room_tx_seq(rt, &outbound_room_wire, !resolved.recipient_ids.is_empty())?;
            if resolved.space {
                self.expire_group_call(rt, &room_id);
                let (sends, count) =
                    group_calls::prepare(rt, &room_id, &resolved, &kind, seq, &raw_frame)?;
                (sends, count, None)
            } else {
                let encrypted_frame = encrypt_call_frame(
                    &resolved.epoch_key,
                    &picture_frame_context(&outbound_room_wire, &kind),
                    &rt.account_id,
                    seq,
                    &raw_frame,
                )?;
                let msg = AppMessage::VoiceCallFrame {
                    room_id: outbound_room_wire,
                    epoch: resolved.epoch_key.epoch(),
                    sender_id: rt.account_id.to_bytes(),
                    kind,
                    seq,
                    encrypted_frame,
                };
                let sends = Self::routes_for_peer_ids(rt, &resolved.recipient_ids)
                    .into_iter()
                    .map(|route| (route, msg.clone()))
                    .collect();
                let dm_vault = direct_peer(&room_id).map(|_| Arc::clone(&rt.vault));
                (sends, resolved.recipient_ids.len(), dm_vault)
            }
        };

        let dm = dm_vault.as_deref().zip(direct_peer(&room_id));
        let picture_stop = if screen || camera {
            let mut sends = stream::iter(routes)
                .map(move |(route, frame)| async move {
                    self.send_route_message_report_for(&route, frame, dm).await
                })
                .buffer_unordered(MAX_CONCURRENT_PICTURE_FRAME_ROUTES);
            let mut submitted_routes = 0;
            let _ = tokio::time::timeout(PICTURE_FRAME_DISPATCH_TIMEOUT, async {
                while let Some(result) = sends.next().await {
                    submitted_routes += usize::from(result.is_ok());
                }
            })
            .await;
            raw_frame.is_empty().then_some(ScreenStopDispatch {
                recipient_count,
                submitted_routes,
            })
        } else {
            for (route, frame) in routes {
                let _ = self.send_route_message_report_for(&route, frame, dm).await;
            }
            None
        };
        let (screen_stop, camera_stop) = if camera {
            (None, picture_stop)
        } else {
            (picture_stop, None)
        };
        Ok(SendCallFrameResponse {
            accepted: true,
            screen_stop,
            camera_stop,
        })
    }

    pub(crate) async fn handle_voice_call_frame(
        &self,
        wire_room_id: &str,
        epoch: u64,
        sender_id_bytes: [u8; 32],
        kind: &str,
        seq: u64,
        encrypted_frame: &[u8],
    ) -> Result<()> {
        let sender_account = AccountId(sender_id_bytes);
        if !wire_room_id.starts_with("dmpair:") {
            return self
                .receive_group_frame(
                    wire_room_id,
                    epoch,
                    &sender_account,
                    kind,
                    seq,
                    encrypted_frame,
                )
                .await;
        }
        let sender_id_str = sender_account.to_wbg0_string();

        let (local_room_id, decrypted_b64, maybe_roster) = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            if sender_id_str == rt.account_id_str {
                return Ok(());
            }

            if !matches!(kind, "audio" | "screen" | CALL_CAMERA) {
                return Ok(());
            }
            let local_room_id = format!("dm-{sender_id_str}");
            let resolved = resolve_direct_media(rt, &local_room_id, kind == CALL_CAMERA, true)?;
            if epoch != resolved.epoch_key.epoch()
                || wire_room_id
                    != outbound_wire_room_id(
                        &local_room_id,
                        &rt.account_id_str,
                        &resolved.recipient_ids,
                    )
            {
                return Ok(());
            }
            let epoch_key = resolved.epoch_key;

            // Keep the replay window for interleaved direct-call tracks.
            // A newer picture or stop supersedes older screen frames.
            let local_room_id = call_room_id(&local_room_id)?;
            if !rt.joined_calls.contains(&local_room_id) {
                return Ok(());
            }
            let rx_key = (wire_room_id.to_string(), sender_id_bytes, epoch);
            let Some(next) = rt
                .call_rx_seq
                .get(&rx_key)
                .copied()
                .unwrap_or_default()
                .after_frame(kind, seq)?
            else {
                return Ok(());
            };

            let plaintext = Zeroizing::new(decrypt_call_frame(
                &epoch_key,
                &picture_frame_context(wire_room_id, kind),
                &sender_account,
                seq,
                encrypted_frame,
            )?);

            if kind == CALL_CAMERA {
                validate_camera_frame(&plaintext)?;
            }
            rt.call_rx_seq.insert(rx_key, next);

            match kind {
                "audio" | "screen" => {
                    let roster = rt.active_calls.entry(local_room_id.clone()).or_default();
                    let updated = roster
                        .insert(sender_id_str.clone())
                        .then(|| roster.iter().cloned().collect::<Vec<_>>());
                    (local_room_id, Some(STANDARD.encode(&*plaintext)), updated)
                }
                CALL_CAMERA => (local_room_id, Some(STANDARD.encode(&*plaintext)), None),
                _ => return Ok(()),
            }
        };

        if let Some(participants) = maybe_roster {
            self.emit_event(
                "call_state",
                json!({
                    "room_id": local_room_id,
                    "participants": participants,
                }),
            );
        }
        if let Some(data_b64) = decrypted_b64 {
            self.emit_event(
                "call_frame",
                json!({
                    "room_id": local_room_id,
                    "kind": kind,
                    "sender_id": sender_id_str,
                    "seq": seq,
                    "data_b64": data_b64,
                }),
            );
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Internal Space, Channel & Call Helpers
    // -------------------------------------------------------------------------

    fn build_space_view(rt: &UnlockedRuntime, space: &SpaceRecord) -> Result<SpaceView> {
        let channels = rt
            .vault
            .list_channels_for_space(&space.space_id)?
            .iter()
            .map(channel_record_to_view)
            .collect();
        Ok(SpaceView {
            space_id: space.space_id.clone(),
            name: space.name.clone(),
            epoch: space.epoch,
            owner_id: space.owner_id.clone(),
            legacy_record: legacy_space_record(space),
            members: space.member_ids()?,
            revoked_members: if space.owner_id == rt.account_id_str {
                space.revoked_ids()?
            } else {
                Vec::new()
            },
            channels,
        })
    }

    /// Revalidate the original recipient. A saved route or queued packet
    /// gives no membership authority. Release the lock before network I/O.
    pub(crate) async fn space_push_is_current(
        &self,
        vault: &VaultDb,
        peer: Option<&str>,
        message: &AppMessage,
    ) -> Result<bool> {
        let Some(peer) = peer else { return Ok(false) };
        let guard = self.unlocked.lock().await;
        let rt = guard
            .as_ref()
            .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
            .ok_or(DaemonError::VaultLocked)?;
        Self::space_push_allowed(rt, peer, message)
    }

    pub(crate) fn space_push_allowed(
        rt: &UnlockedRuntime,
        peer: &str,
        message: &AppMessage,
    ) -> Result<bool> {
        let vault = &rt.vault;
        let space = match message {
            AppMessage::SpaceInviteFrame { payload } => {
                let Ok(pkg) = decode_cbor_slice::<SpaceSyncPackage>(payload) else {
                    return Ok(false);
                };
                let Ok(bundle) = SpaceEpochBundle::from_bytes(&pkg.epoch_bundle_bytes) else {
                    return Ok(false);
                };
                let Some(space) = vault.get_space(&pkg.space_id)? else {
                    return Ok(false);
                };
                if pkg.owner_id != rt.account_id_str
                    || pkg.owner_id != space.owner_id
                    || bundle.issuer.account_id().to_wbg0_string() != space.owner_id
                    || bundle.space_id != space.space_id
                    || bundle.epoch != space.epoch
                    || pkg.house_rules_v1 != space.house_rules_v1
                    || house_rules_digest(pkg.house_rules_v1.as_deref())?
                        != bundle.house_rules_v1_digest
                {
                    return Ok(false);
                }
                // Adding someone need not change the epoch. An older signed
                // roster must not overwrite a newer one on retry.
                let wrapped: BTreeSet<_> = bundle
                    .entries
                    .iter()
                    .map(|entry| entry.recipient_id.to_wbg0_string())
                    .collect();
                if wrapped != space.member_ids()?.into_iter().collect() {
                    return Ok(false);
                }
                space
            }
            AppMessage::ChannelSenderKeyFrame {
                space_id,
                channel_id,
                epoch,
                ..
            }
            | AppMessage::ChannelWatch {
                space_id,
                channel_id,
                epoch,
                ..
            } => {
                if !vault
                    .get_channel(channel_id)?
                    .is_some_and(|channel| channel.space_id == *space_id)
                {
                    return Ok(false);
                }
                let Some(space) = vault.get_space(space_id)? else {
                    return Ok(false);
                };
                if space.epoch != *epoch {
                    return Ok(false);
                }
                space
            }
            AppMessage::ReactionFrame {
                scope_kind,
                scope_id,
                ..
            }
            | AppMessage::DeleteTombstoneFrame {
                scope_kind,
                scope_id,
                ..
            } if scope_kind == "channel" => {
                let Some(channel) = vault.get_channel(scope_id)? else {
                    return Ok(false);
                };
                let Some(space) = vault.get_space(&channel.space_id)? else {
                    return Ok(false);
                };
                space
            }
            _ => return Ok(false),
        };
        let members = space.member_ids()?;
        let revoked = space.revoked_ids()?;
        Ok(!space.epoch_key_bytes.is_empty()
            && peer != rt.account_id_str
            && [rt.account_id_str.as_str(), peer].into_iter().all(|id| {
                members.iter().any(|member| member == id)
                    && !revoked.iter().any(|member| member == id)
            }))
    }

    pub(crate) fn ensure_active_space_member(space: &SpaceRecord, account_id: &str) -> Result<()> {
        let revoked = space.revoked_ids()?;
        if revoked.iter().any(|m| m == account_id) {
            return Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized));
        }
        let members = space.member_ids()?;
        if !members.iter().any(|m| m == account_id) {
            return Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized));
        }
        Ok(())
    }

    fn collect_member_descriptors(
        rt: &UnlockedRuntime,
        member_ids: &[String],
    ) -> Result<Vec<IdentityDescriptor>> {
        let mut out = Vec::with_capacity(member_ids.len());
        for mid in member_ids {
            let desc = Self::lookup_known_descriptor(rt, mid).ok_or_else(|| {
                DaemonError::NotFound(format!("identity descriptor for member {mid}"))
            })?;
            out.push(desc);
        }
        Ok(out)
    }

    fn seal_current_space_bundle(
        rt: &UnlockedRuntime,
        space: &SpaceRecord,
    ) -> Result<SpaceEpochBundle> {
        let epoch_key = reconstruct_space_epoch_key(space)?;
        let members = space.member_ids()?;
        let descriptors = Self::collect_member_descriptors(rt, &members)?;
        seal_space_membership(
            rt,
            &space.space_id,
            &epoch_key,
            &descriptors,
            space.house_rules_v1.as_deref(),
        )
    }

    fn sign_channel_directory(rt: &UnlockedRuntime, pkg: &mut SpaceSyncPackage) -> Result<()> {
        if pkg.owner_id != rt.account_id_str {
            return Err(DaemonError::Forbidden(
                "Only the Space owner can sign the channel directory.".into(),
            ));
        }
        pkg.channel_directory_signature = rt
            .identity
            .sign(&channel_directory_transcript(pkg)?)
            .to_vec();
        Ok(())
    }

    fn build_space_sync_package(
        rt: &UnlockedRuntime,
        space: &SpaceRecord,
        bundle: &SpaceEpochBundle,
        relay_hints: Vec<String>,
    ) -> Result<SpaceSyncPackage> {
        let cap = decode_space_dht_cap(space)?;
        let read_only_cap = cap.without_writer_secret();
        let channels = rt
            .vault
            .list_channels_for_space(&space.space_id)?
            .iter()
            .map(channel_record_to_view)
            .collect();

        let member_ids = space.member_ids()?;
        let mut member_endpoints = Vec::with_capacity(member_ids.len());
        for mid in &member_ids {
            if let Some(desc) = Self::lookup_known_descriptor(rt, mid)
                && let Some(route) = Self::lookup_known_route(rt, mid)
                && let (Ok(desc_bytes), Ok(route_bytes)) = (desc.to_bytes(), route.to_bytes())
            {
                let alias = if mid == &rt.account_id_str {
                    rt.alias.clone()
                } else if let Ok(Some(c)) = rt.vault.get_contact(mid) {
                    c.alias.clone()
                } else if let Some(ep) = rt.known_endpoints.get(mid) {
                    ep.alias.clone()
                } else {
                    "Member".to_string()
                };
                member_endpoints.push(KnownPeerEndpoint {
                    account_id: mid.clone(),
                    alias,
                    descriptor_bytes: desc_bytes,
                    route_bytes,
                });
            }
        }

        let mut pkg = SpaceSyncPackage {
            space_id: space.space_id.clone(),
            house_rules_v1: space.house_rules_v1.clone(),
            name: space.name.clone(),
            owner_id: space.owner_id.clone(),
            epoch_bundle_bytes: bundle.to_bytes()?,
            dht_member_cap_token: read_only_cap.encode_token()?,
            dht_schema_cbor: cap.schema.to_canonical_cbor()?,
            channels,
            members: member_endpoints,
            // The signed roster already excludes former members. Keep the
            // legacy field for compatibility without publishing the block list.
            revoked_ids: Vec::new(),
            created_at_ms: space.created_at_ms,
            relay_hints,
            channel_directory_signature: Vec::new(),
        };
        Self::sign_channel_directory(rt, &mut pkg)?;
        Ok(pkg)
    }

    fn seal_owner_space_manifest_subkeys(
        rt: &UnlockedRuntime,
        cap: &RecordCapability,
        sync_pkg: &SpaceSyncPackage,
        bundle: &SpaceEpochBundle,
    ) -> Result<Vec<([u8; 32], wbg_dht::DhtSchema, wbg_dht::SignedSubkey)>> {
        let owner_sk = extract_ed25519_signing_key(rt);
        let seq0 = rt.vault.next_local_seq()?;
        let seq1 = rt.vault.next_local_seq()?;
        let slot0_plain = encode_cbor_vec(sync_pkg)?;
        let slot1_plain = bundle.to_bytes()?;
        let slot0 = cap.seal_subkey(SPACE_METADATA_SUBKEY, seq0, &owner_sk, &slot0_plain)?;
        let slot1 = cap.seal_subkey(SPACE_EPOCH_BUNDLE_SUBKEY, seq1, &owner_sk, &slot1_plain)?;
        Ok(vec![
            (cap.owner_pk, cap.schema.clone(), slot0),
            (cap.owner_pk, cap.schema.clone(), slot1),
        ])
    }

    fn seal_owner_channel_sync_log(
        rt: &UnlockedRuntime,
        cap: &RecordCapability,
        log: &SpaceChannelSyncLog,
    ) -> Result<([u8; 32], wbg_dht::DhtSchema, wbg_dht::SignedSubkey)> {
        let owner_sk = extract_ed25519_signing_key(rt);
        let seq = rt.vault.next_local_seq()?;
        let mut bounded = log.clone();
        while bounded.frames.len() > MAX_SYNC_LOG_FRAMES {
            bounded.frames.remove(0);
        }
        let mut plain = encode_cbor_vec(&bounded)?;
        while plain.len() > MAX_SYNC_LOG_CBOR_BYTES && !bounded.frames.is_empty() {
            bounded.frames.remove(0);
            plain = encode_cbor_vec(&bounded)?;
        }
        let entry = cap.seal_subkey(SPACE_CHANNEL_SYNC_SUBKEY, seq, &owner_sk, &plain)?;
        Ok((cap.owner_pk, cap.schema.clone(), entry))
    }

    fn append_and_seal_owner_channel_sync_log(
        &self,
        rt: &UnlockedRuntime,
        space: &SpaceRecord,
        channel_id: &str,
        epoch: u64,
        msg_id: &str,
        frame_bytes: &[u8],
    ) -> Result<([u8; 32], wbg_dht::DhtSchema, wbg_dht::SignedSubkey)> {
        let cap = decode_space_dht_cap(space)?;
        let mut log = self
            .dht
            .get_subkey(cap.record_id, SPACE_CHANNEL_SYNC_SUBKEY)
            .and_then(|sub| cap.open_subkey(&sub).ok())
            .and_then(|plain| decode_cbor_slice::<SpaceChannelSyncLog>(&plain).ok())
            .unwrap_or_default();

        // Retain only active-epoch frames and deduplicate by `msg_id`.
        log.frames
            .retain(|(_, ep, id, _)| *ep == epoch && id != msg_id);
        log.frames.push((
            channel_id.to_string(),
            epoch,
            msg_id.to_string(),
            frame_bytes.to_vec(),
        ));
        Self::seal_owner_channel_sync_log(rt, &cap, &log)
    }

    fn collect_member_routes(
        rt: &UnlockedRuntime,
        space: &SpaceRecord,
        exclude_self: bool,
    ) -> Result<Vec<(String, PrivateRoute)>> {
        let revoked: BTreeSet<String> = space.revoked_ids()?.into_iter().collect();
        let mut out = Vec::new();
        for mid in space.member_ids()? {
            if exclude_self && mid == rt.account_id_str {
                continue;
            }
            if revoked.contains(&mid) {
                continue;
            }
            if let Some(route) = Self::lookup_known_route(rt, &mid) {
                out.push((mid, route));
            }
        }
        Ok(out)
    }

    fn resolve_message_scope_routes(
        rt: &UnlockedRuntime,
        msg: &MessageRecord,
    ) -> Result<Vec<(String, PrivateRoute)>> {
        match msg.scope_kind {
            MessageScopeKind::Dm => {
                if let Some(route) = Self::lookup_known_route(rt, &msg.scope_id) {
                    Ok(vec![(msg.scope_id.clone(), route)])
                } else {
                    Ok(Vec::new())
                }
            }
            MessageScopeKind::Channel => {
                let ch = rt
                    .vault
                    .get_channel(&msg.scope_id)?
                    .ok_or_else(|| DaemonError::NotFound(format!("channel {}", msg.scope_id)))?;
                let sp = rt
                    .vault
                    .get_space(&ch.space_id)?
                    .ok_or_else(|| DaemonError::NotFound(format!("space {}", ch.space_id)))?;
                Self::ensure_active_space_member(&sp, &rt.account_id_str)?;
                Self::collect_member_routes(rt, &sp, true)
            }
        }
    }

    // A broadcast is a separate room bound to exactly one existing channel.
    // Both directions check the Space owner from the authenticated membership.
    // Signed presence remains available to every current member.
    fn call_space(
        rt: &UnlockedRuntime,
        room_id: &str,
        sender: &str,
        action: CallAction,
    ) -> Result<Option<SpaceRecord>> {
        let broadcast = room_id.strip_prefix(BROADCAST_PREFIX);
        let channel_candidate = broadcast
            .or_else(|| room_id.strip_prefix("channel-"))
            .unwrap_or(room_id);
        if let Some(ch) = rt.vault.get_channel(channel_candidate)?
            && let Some(sp) = rt.vault.get_space(&ch.space_id)?
        {
            if broadcast.is_some() && matches!(action, CallAction::Media) && sp.owner_id != sender {
                return Err(DaemonError::Forbidden(
                    "Only the Space owner can share media in this broadcast.".into(),
                ));
            }
            return Ok(Some(sp));
        }
        if broadcast.is_some() {
            // A missing or revoked channel must never open a local room.
            return Err(DaemonError::Forbidden(
                "An active Space channel is required for a broadcast.".into(),
            ));
        }
        Ok(rt.vault.get_space(room_id)?)
    }

    fn resolve_call_room_outbound(
        rt: &mut UnlockedRuntime,
        room_id: &str,
        action: CallAction,
    ) -> Result<ResolvedCallRoom> {
        if let Some(sp) = Self::call_space(rt, room_id, &rt.account_id_str, action)? {
            Self::ensure_active_space_member(&sp, &rt.account_id_str)?;
            let epoch_key = reconstruct_space_epoch_key(&sp)?;
            let recipient_ids = active_other_members(&sp, &rt.account_id_str)?;
            return Ok(ResolvedCallRoom {
                space: true,
                epoch_key,
                recipient_ids,
            });
        }

        if direct_peer(room_id).is_some() {
            return resolve_direct_media(rt, room_id, false, false);
        }

        // Local/custom room fallback (e.g. UI smoke room `"lobby"`).
        let key = if let Some(existing) = rt.local_room_keys.get(room_id) {
            existing.clone()
        } else {
            let generated = SpaceEpochKey::generate(1)?;
            rt.local_room_keys
                .insert(room_id.to_string(), generated.clone());
            generated
        };
        Ok(ResolvedCallRoom {
            space: false,
            epoch_key: key,
            recipient_ids: Vec::new(),
        })
    }

    fn resolve_call_room_inbound(
        rt: &UnlockedRuntime,
        wire_room_id: &str,
        epoch: u64,
        sender_id_str: &str,
        action: CallAction,
    ) -> Result<SpaceEpochKey> {
        let sp = Self::call_space(rt, wire_room_id, sender_id_str, action)?
            .ok_or_else(|| DaemonError::NotFound(format!("call room {wire_room_id}")))?;
        if sp.epoch != epoch {
            return Err(DaemonError::Crypto(CryptoError::EpochMismatch {
                expected: sp.epoch,
                actual: epoch,
            }));
        }
        Self::ensure_active_space_member(&sp, &rt.account_id_str)?;
        Self::ensure_active_space_member(&sp, sender_id_str)?;
        reconstruct_space_epoch_key(&sp)
    }

    fn routes_for_peer_ids(rt: &UnlockedRuntime, peer_ids: &[String]) -> Vec<PrivateRoute> {
        peer_ids
            .iter()
            .filter_map(|pid| Self::lookup_known_route(rt, pid))
            .collect()
    }
}

const fn space_ref(space: &SpaceRecord) -> &SpaceRecord {
    space
}

fn sanitize_space_or_channel_name(raw: &str, label: &str) -> Result<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    if cleaned.is_empty() {
        return Err(DaemonError::InvalidInput(format!(
            "{label} must not be empty"
        )));
    }
    Ok(cleaned)
}

fn channel_record_to_view(rec: &ChannelRecord) -> ChannelView {
    ChannelView {
        channel_id: rec.channel_id.clone(),
        space_id: rec.space_id.clone(),
        name: rec.name.clone(),
        kind: rec.kind.as_str().to_string(),
    }
}

fn reconstruct_space_epoch_key(space: &SpaceRecord) -> Result<SpaceEpochKey> {
    let arr: [u8; 32] = space
        .epoch_key_bytes
        .as_slice()
        .try_into()
        .map_err(|_| DaemonError::InvalidInput("corrupt SpaceEpochKey length".to_string()))?;
    Ok(SpaceEpochKey::from_bytes(space.epoch, arr))
}

fn decode_space_dht_cap(space: &SpaceRecord) -> Result<RecordCapability> {
    decode_space_cap_bytes(&space.dht_cap)
}

fn decode_space_cap_bytes(bytes: &[u8]) -> Result<RecordCapability> {
    let token = std::str::from_utf8(bytes)
        .map_err(|_| DaemonError::InvalidInput("corrupt Space DHT capability UTF-8".to_string()))?;
    Ok(RecordCapability::decode_token(token.trim())?)
}

fn legacy_manifest(cap: &RecordCapability) -> bool {
    matches!(&cap.schema, DhtSchema::SlotRoster { owner_slots: SPACE_OWNER_SLOTS, member_writers } if member_writers.is_empty())
}

fn legacy_space_record(space: &SpaceRecord) -> bool {
    decode_space_dht_cap(space).is_ok_and(|cap| legacy_manifest(&cap))
}

fn extract_ed25519_signing_key(rt: &UnlockedRuntime) -> SigningKey {
    let secret = rt.identity.to_secret_bytes();
    let mut ed_bytes = [0u8; 32];
    ed_bytes.copy_from_slice(&secret[..32]);
    let sk = SigningKey::from_bytes(&ed_bytes);
    ed_bytes.zeroize();
    sk
}

fn active_other_members(space: &SpaceRecord, self_id: &str) -> Result<Vec<String>> {
    let revoked: BTreeSet<String> = space.revoked_ids()?.into_iter().collect();
    Ok(space
        .member_ids()?
        .into_iter()
        .filter(|m| m != self_id && !revoked.contains(m))
        .collect())
}

fn call_room_id(raw: &str) -> Result<String> {
    let name = sanitize_space_or_channel_name(raw, "room_id")?;
    // Unlike ordinary local rooms, broadcasts cannot be trimmed, truncated,
    // wrapped in the old channel alias, or redirected using a second prefix.
    let lower = name.to_ascii_lowercase();
    let bare = lower.trim_start_matches("channel-");
    if (bare.starts_with(BROADCAST_PREFIX) || bare == "broadcast")
        && (name != raw
            || !name
                .strip_prefix(BROADCAST_PREFIX)
                .and_then(|channel| channel.strip_prefix("chan-"))
                .is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())))
    {
        return Err(DaemonError::InvalidInput(
            "Use broadcast- followed by the exact channel ID.".into(),
        ));
    }
    // An older channel shortcut wrapped the existing chan- ID a second
    // time. Keep the original wire context for incoming authenticated data.
    Ok(if name.starts_with("channel-chan-") {
        name["channel-".len()..].to_owned()
    } else {
        name
    })
}

fn room_belongs_to_space(room_id: &str, space_id: &str, channel_ids: &[String]) -> bool {
    if let Some(channel) = room_id.strip_prefix(BROADCAST_PREFIX) {
        return channel_ids.iter().any(|id| id == channel);
    }
    if room_id == space_id {
        return true;
    }
    let ch_candidate = room_id.strip_prefix("channel-").unwrap_or(room_id);
    channel_ids.iter().any(|cid| cid == ch_candidate)
}

fn next_room_tx_seq(rt: &mut UnlockedRuntime, wire_room_id: &str, routed: bool) -> Result<u64> {
    let key = (wire_room_id.to_owned(), routed);
    if let Some(seq) = rt.call_tx_seq.get_mut(&key).and_then(Iterator::next) {
        return Ok(seq);
    }
    let mut sequences = if routed {
        rt.vault.reserve_call_sequences(wire_room_id)?
    } else if rt.call_tx_seq.contains_key(&key) {
        return Err(VaultError::CounterOverflow.into());
    } else {
        1..=u64::MAX
    };
    let seq = sequences.next().ok_or(VaultError::CounterOverflow)?;
    rt.call_tx_seq.insert(key, sequences);
    Ok(seq)
}

fn outbound_wire_room_id(room_id: &str, my_id: &str, recipients: &[String]) -> String {
    if (room_id.starts_with("dm-") || room_id.starts_with("WBG0:")) && recipients.len() == 1 {
        let peer_id = &recipients[0];
        let (low, high) = if my_id <= peer_id.as_str() {
            (my_id, peer_id.as_str())
        } else {
            (peer_id.as_str(), my_id)
        };
        return format!("dmpair:{low}:{high}");
    }
    room_id.to_string()
}

fn resolve_camera_dm(rt: &UnlockedRuntime, room_id: &str) -> Result<ResolvedCallRoom> {
    resolve_direct_media(rt, room_id, true, false)
}

fn resolve_direct_media(
    rt: &UnlockedRuntime,
    room_id: &str,
    camera: bool,
    incoming: bool,
) -> Result<ResolvedCallRoom> {
    let forbidden = || {
        DaemonError::Forbidden("Both parties must join. Camera requires a verified contact.".into())
    };
    let contact_id = direct_peer(room_id).ok_or_else(forbidden)?;
    if !rt.joined_calls.contains(&format!("dm-{contact_id}")) {
        return Err(forbidden());
    }
    let contact = rt.authorized_dm_contact(contact_id)?;
    if camera && !contact.verified {
        return Err(forbidden());
    }
    let call = rt
        .direct_calls
        .get(contact_id)
        .filter(|call| call.live())
        .ok_or_else(forbidden)?;
    let tx = call.outgoing.as_ref().ok_or_else(forbidden)?;
    let rx = call.incoming.as_ref().ok_or_else(forbidden)?;
    Ok(ResolvedCallRoom {
        space: false,
        epoch_key: if incoming { rx } else { tx }.clone(),
        recipient_ids: vec![contact_id.to_owned()],
    })
}

fn picture_frame_context<'a>(wire_room_id: &'a str, kind: &str) -> Cow<'a, str> {
    if wire_room_id.starts_with("dmpair:") {
        // The direct-call receiver never interprets one media track as another.
        Cow::Owned(format!("{wire_room_id}\0{kind}"))
    } else if kind == CALL_CAMERA {
        // NUL is outside every routed call room ID. The existing room-bound
        // KDF and AAD therefore give the camera its own key and frame context.
        Cow::Owned(format!("wbg-camera-v1\0{wire_room_id}"))
    } else {
        Cow::Borrowed(wire_room_id)
    }
}

fn validate_camera_frame(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if bytes.len() > MAX_CAMERA_BYTES {
        return Err(DaemonError::PayloadTooLarge);
    }
    let invalid = || DaemonError::InvalidInput("expected a camera JPEG up to 320 × 240".into());
    if !bytes.starts_with(&[0xff, 0xd8]) || !bytes.ends_with(&[0xff, 0xd9]) {
        return Err(invalid());
    }
    let options = DecoderOptions::new_safe()
        .set_strict_mode(true)
        .set_max_width(MAX_CAMERA_WIDTH)
        .set_max_height(MAX_CAMERA_HEIGHT);
    let mut jpeg = zune_jpeg::JpegDecoder::new_with_options(ZCursor::new(bytes), options);
    jpeg.decode_headers().map_err(|_| invalid())?;
    if !jpeg.dimensions().is_some_and(|(w, h)| {
        (1..=MAX_CAMERA_WIDTH).contains(&w) && (1..=MAX_CAMERA_HEIGHT).contains(&h)
    }) {
        return Err(invalid());
    }
    Ok(())
}

// A direct call has independent sending and receiving keys. Only a live,
// authenticated DM ratchet message can install one. Keep the high-water mark
// when retiring keys so reordered offers cannot resurrect a finished call.
#[derive(Default)]
pub(crate) struct DirectCall {
    attempt: Option<String>,
    outgoing: Option<SpaceEpochKey>,
    incoming: Option<SpaceEpochKey>,
    last_remote: u64,
    expires: Option<std::time::Instant>,
}

impl DirectCall {
    fn retire(&mut self) {
        self.attempt = None;
        self.outgoing = None;
        self.incoming = None;
        self.expires = None;
    }

    fn live(&self) -> bool {
        self.expires
            .is_some_and(|deadline| deadline > std::time::Instant::now())
    }

    fn refresh(&mut self) {
        let answered = self.outgoing.is_some() && self.incoming.is_some();
        self.expires = Some(
            std::time::Instant::now()
                + Duration::from_secs(if answered { 4 * 60 * 60 } else { 60 }),
        );
    }
}

fn direct_peer(room_id: &str) -> Option<&str> {
    room_id
        .strip_prefix("dm-")
        .or_else(|| room_id.starts_with("WBG0:").then_some(room_id))
}

impl UnlockedRuntime {
    pub(crate) fn stop_blocked_dm_call(&mut self, peer: &str) -> Option<String> {
        // Keep the remote sequence watermark, but discard both media keys.
        if let Some(call) = self.direct_calls.get_mut(peer) {
            call.retire();
        }
        self.clear_direct_frames(peer);
        let room = format!("dm-{peer}");
        self.joined_calls.remove(&room);
        self.active_calls.remove(&room).map(|_| room)
    }

    fn clear_direct_frames(&mut self, peer: &str) {
        let room = format!("dm-{peer}");
        let wire = outbound_wire_room_id(&room, &self.account_id_str, &[peer.to_owned()]);
        self.call_rx_seq.retain(|(name, _, _), _| *name != wire);
        self.call_tx_seq.remove(&(wire, true));
    }

    pub(crate) fn expire_direct_calls(&mut self) -> Vec<String> {
        let mut expired = Vec::new();
        for (peer, call) in &mut self.direct_calls {
            if call.expires.is_some()
                && (!call.live()
                    || (self.vault.require_verified_contacts().unwrap_or(true)
                        && !self
                            .vault
                            .get_contact(peer)
                            .is_ok_and(|contact| contact.is_some_and(|c| c.verified))))
            {
                call.retire();
                expired.push(peer.clone());
            }
        }
        for peer in &expired {
            self.clear_direct_frames(peer);
            let room = format!("dm-{peer}");
            self.active_calls.remove(&room);
            self.joined_calls.remove(&room);
        }
        expired
    }

    pub(crate) fn receive_direct_call(
        &mut self,
        peer: &str,
        attempt: String,
        offer: Option<SpaceEpochKey>,
        sequence: u64,
        sent_at_ms: u64,
    ) -> Result<Option<(String, Vec<String>)>> {
        let now = unix_ms();
        if sequence == 0
            || offer.as_ref().is_some_and(|key| {
                key.epoch() != sequence
                    || sent_at_ms > now.saturating_add(5_000)
                    || now.saturating_sub(sent_at_ms) > 60_000
            })
        {
            return Ok(None);
        }
        if offer.is_some() {
            self.authorized_dm_contact(peer)?;
        } else {
            self.ensure_dm_allowed(peer)?;
        }
        let room = format!("dm-{peer}");
        let call = self.direct_calls.entry(peer.to_owned()).or_default();
        if sequence <= call.last_remote {
            return Ok(None);
        }
        let new_offer = offer.is_some() && attempt == format!("{peer}/{sequence}");
        if !new_offer && (!call.live() || call.attempt.as_ref() != Some(&attempt)) {
            return Ok(None);
        }
        call.last_remote = sequence;
        if let Some(key) = offer {
            if new_offer {
                call.retire();
                self.joined_calls.remove(&room);
                self.active_calls.remove(&room);
                call.attempt = Some(attempt);
            } else if call.outgoing.is_none() || call.incoming.is_some() {
                return Ok(None);
            }
            call.incoming = Some(key);
            call.refresh();
            self.active_calls
                .entry(room.clone())
                .or_default()
                .insert(peer.to_owned());
        } else {
            call.retire();
            self.joined_calls.remove(&room);
            self.active_calls.remove(&room);
        }
        self.clear_direct_frames(peer);
        let roster = self
            .active_calls
            .get(&room)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        Ok(Some((room, roster)))
    }
}

impl DaemonCore {
    async fn change_direct_call(
        &self,
        peer: &str,
        join: bool,
        answer_only: bool,
    ) -> Result<Vec<String>> {
        let room = format!("dm-{peer}");
        let (route, frame, vault, sequence, attempt) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let previous = rt
                .direct_calls
                .get(peer)
                .filter(|call| call.live() && (!join || call.outgoing.is_none()))
                .and_then(|call| call.attempt.clone());
            if answer_only && previous.is_none() {
                return Err(DaemonError::Conflict("This call has already ended.".into()));
            }
            if !join {
                // Retire even if the vault cannot write or the peer has disappeared.
                if let Some(call) = rt.direct_calls.get_mut(peer) {
                    call.retire();
                }
                rt.clear_direct_frames(peer);
                rt.joined_calls.remove(&room);
                rt.active_calls.remove(&room);
                if previous.is_none() {
                    return Ok(Vec::new());
                }
            }
            rt.authorized_dm_contact(peer)?;
            let sequence = rt.vault.next_local_seq()?;
            let attempt = previous.unwrap_or_else(|| format!("{}/{sequence}", rt.account_id_str));
            let offer = join
                .then(|| SpaceEpochKey::generate(sequence))
                .transpose()?;
            let wire = DmWirePayload::DirectCall {
                attempt: attempt.clone(),
                offer: offer.clone(),
                sequence,
                sent_at_ms: unix_ms(),
                sender_route_bytes: rt.private_route.to_bytes()?,
            };
            let (route, frame) =
                Self::prepare_live_dm_locked(rt, peer, format!("call-{}", random_hex_8()?), &wire)?;
            if join {
                let call = rt.direct_calls.entry(peer.to_owned()).or_default();
                if !call.live() || call.outgoing.is_some() {
                    call.retire();
                    rt.active_calls.remove(&room);
                }
                call.attempt = Some(attempt.clone());
                call.outgoing = offer;
                call.refresh();
                rt.clear_direct_frames(peer);
                rt.joined_calls.insert(room.clone());
                rt.active_calls
                    .entry(room.clone())
                    .or_default()
                    .insert(rt.account_id_str.clone());
            }
            (route, frame, Arc::clone(&rt.vault), sequence, attempt)
        };
        let sent = self.send_dm_frame(peer, &route, frame, &vault).await;
        if join && let Err(error) = sent {
            let mut guard = self.unlocked.lock().await;
            if let Some(rt) = guard.as_mut().filter(|rt| Arc::ptr_eq(&rt.vault, &vault))
                && let Some(call) = rt.direct_calls.get_mut(peer)
                && call
                    .outgoing
                    .as_ref()
                    .is_some_and(|key| key.epoch() == sequence)
            {
                call.retire();
                rt.clear_direct_frames(peer);
                rt.active_calls.remove(&room);
                rt.joined_calls.remove(&room);
            }
            return Err(error);
        }
        let guard = self.unlocked.lock().await;
        let rt = guard
            .as_ref()
            .filter(|rt| Arc::ptr_eq(&rt.vault, &vault))
            .ok_or(DaemonError::VaultLocked)?;
        if join
            && !rt.direct_calls.get(peer).is_some_and(|call| {
                call.live()
                    && call.attempt.as_ref() == Some(&attempt)
                    && call
                        .outgoing
                        .as_ref()
                        .is_some_and(|key| key.epoch() == sequence)
            })
        {
            return Err(DaemonError::Forbidden(
                "This call has already ended.".into(),
            ));
        }
        let participants: Vec<_> = rt
            .active_calls
            .get(&room)
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        self.emit_event(
            "call_state",
            json!({ "room_id": room, "participants": participants }),
        );
        Ok(participants)
    }
}

fn append_len_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn channel_directory_transcript(pkg: &SpaceSyncPackage) -> Result<Vec<u8>> {
    let mut buf = CHANNEL_DIRECTORY_SIG_DOMAIN.to_vec();
    buf.extend_from_slice(&SUITE_TAG);
    append_len_str(&mut buf, &pkg.space_id);
    // Bind the exact signed roster, including its issuer and epoch. A
    // membership change can replace the bundle without advancing the epoch.
    buf.extend_from_slice(blake3::hash(&pkg.epoch_bundle_bytes).as_bytes());
    let count =
        u32::try_from(pkg.channels.len()).map_err(|_| DaemonError::SpaceMembershipUnavailable)?;
    buf.extend_from_slice(&count.to_be_bytes());
    for channel in &pkg.channels {
        if channel.space_id != pkg.space_id {
            return Err(DaemonError::SpaceMembershipUnavailable);
        }
        append_len_str(&mut buf, &channel.space_id);
        append_len_str(&mut buf, &channel.channel_id);
        append_len_str(&mut buf, &channel.name);
        append_len_str(&mut buf, &channel.kind);
    }
    Ok(buf)
}

fn reaction_signing_transcript(
    scope_kind: &str,
    scope_id: &str,
    msg_id: &str,
    sender_id: &[u8; 32],
    emoji: &str,
    remove: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(REACTION_SIG_DOMAIN);
    buf.extend_from_slice(&SUITE_TAG);
    append_len_str(&mut buf, scope_kind);
    append_len_str(&mut buf, scope_id);
    append_len_str(&mut buf, msg_id);
    buf.extend_from_slice(sender_id);
    append_len_str(&mut buf, emoji);
    buf.push(u8::from(remove));
    buf
}

fn tombstone_signing_transcript(
    scope_kind: &str,
    scope_id: &str,
    msg_id: &str,
    sender_id: &[u8; 32],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128);
    buf.extend_from_slice(TOMBSTONE_SIG_DOMAIN);
    buf.extend_from_slice(&SUITE_TAG);
    append_len_str(&mut buf, scope_kind);
    append_len_str(&mut buf, scope_id);
    append_len_str(&mut buf, msg_id);
    buf.extend_from_slice(sender_id);
    buf
}

fn derive_space_history_capability(
    space_id: &str,
    epoch: u64,
    epoch_key: &SpaceEpochKey,
) -> Result<(SigningKey, RecordCapability)> {
    let mut kdf_in = Vec::with_capacity(64 + space_id.len());
    kdf_in.extend_from_slice(&SUITE_TAG);
    append_len_str(&mut kdf_in, space_id);
    kdf_in.extend_from_slice(&epoch.to_be_bytes());
    kdf_in.extend_from_slice(epoch_key.as_bytes());

    let writer_key_bytes = Zeroizing::new(blake3::derive_key(SPACE_HISTORY_WRITER_DOMAIN, &kdf_in));
    let signing_key = SigningKey::from_bytes(&writer_key_bytes);
    let verifying_pk = signing_key.verifying_key().to_bytes();

    let cap_seed = Zeroizing::new(blake3::derive_key(SPACE_HISTORY_CAP_DOMAIN, &kdf_in));
    kdf_in.zeroize();

    let schema = DhtSchema::SingleOwner { subkey_count: 3 };
    let cap = RecordCapability::from_deterministic_seed(verifying_pk, schema, &cap_seed)?;
    Ok((signing_key, cap))
}

fn space_history_aad(space_id: &str, epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + space_id.len());
    aad.extend_from_slice(SPACE_HISTORY_AAD_DOMAIN);
    aad.extend_from_slice(&SUITE_TAG);
    append_len_str(&mut aad, space_id);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

fn seal_space_history_snapshot(
    epoch_key: &SpaceEpochKey,
    space_id: &str,
    epoch: u64,
    snapshot: &SpaceHistorySnapshot,
) -> Result<Vec<u8>> {
    let plain = Zeroizing::new(encode_cbor_vec(snapshot)?);
    let key_bytes = Zeroizing::new(blake3::derive_key(
        SPACE_HISTORY_BLOB_KEY_DOMAIN,
        epoch_key.as_bytes(),
    ));
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key_bytes));
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|_| DaemonError::Io)?;
    let aad = space_history_aad(space_id, epoch);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| DaemonError::Crypto(CryptoError::AeadFailed))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open_space_history_snapshot(
    epoch_key: &SpaceEpochKey,
    space_id: &str,
    epoch: u64,
    sealed: &[u8],
) -> Result<SpaceHistorySnapshot> {
    if sealed.len() < 24 + 16 {
        return Err(DaemonError::InvalidInput(
            "truncated Space history snapshot ciphertext".to_string(),
        ));
    }
    let key_bytes = Zeroizing::new(blake3::derive_key(
        SPACE_HISTORY_BLOB_KEY_DOMAIN,
        epoch_key.as_bytes(),
    ));
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key_bytes));
    let aad = space_history_aad(space_id, epoch);
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&sealed[..24]),
                Payload {
                    msg: &sealed[24..],
                    aad: &aad,
                },
            )
            .map_err(|_| DaemonError::Crypto(CryptoError::AeadFailed))?,
    );
    decode_cbor_slice(&plain)
}
