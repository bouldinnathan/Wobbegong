//! Core `wbgd` runtime: account/vault lifecycle, overlay RPC
//! handlers (`DhtEngine` + isolated `BlockStore`), 1-shot `SlotRoster` invites (`X3DH` +
//! `DoubleRatchetSession`), honest 4-stage DM receipts, `outbox_journal` worker, and
//! 64 KiB encrypt-before-transfer media replication.

mod channel_watch;
mod delivery_paths;
use delivery_paths::{DeliveryPaths, Ingress};
mod device_link;
#[cfg(target_os = "linux")]
pub(crate) use device_link::offline_qrs;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod device_text;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::future::Future;
use std::io::Cursor;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex, RwLock as StdRwLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::SigningKey;
use futures_util::{StreamExt, stream, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, MutexGuard, Notify, RwLock, Semaphore, broadcast, watch};
use tokio::task::JoinHandle;
use wbg_crypto::{
    AccountId, AttachmentCapability, BlobCid, CryptoError, DoubleRatchetSession,
    IdentityDescriptor, IdentityKeyPair, MediaKey, OneTimePreKeyPair, PreKeyBundle, RatchetMessage,
    SUITE_TAG, SignedPreKeyPair, SpaceEpochKey, X3dhRecipientKeys, decode_wbg0_cbor_string,
    decode_wbg0_fixed, decrypt_media_chunk, encode_wbg0_cbor_string, encode_wbg0_string,
    encrypt_media, safety_code, x3dh_initiate, x3dh_respond,
};
use wbg_dht::{
    DEFAULT_DIRECTORY_SUBKEY_COUNT, DIRECTORY_DESCRIPTOR_SUBKEY, DhtEngine, DhtSchema,
    HANDLE_DIRECTORY_SUBKEY, INVITE_OFFER_SUBKEY, INVITE_RESPONSE_SUBKEY, OpaqueRecordId,
    RecordCapability, SignedSubkey, create_contact_directory, create_contact_invite,
    derive_handle_lookup_capability, open_invite_offer, open_invite_response, seal_invite_offer,
    seal_invite_response,
};
use wbg_overlay::{
    AppCall, AppMessage, AppReply, CallHandler, InboundAppMessage, NodePublicDescriptor,
    OverlayConfig, OverlayError, OverlayNode, PeerEntry, PrivateRoute, ReplicaStageRefusal,
    RouteHop, SafetyRoute, parse_peer_spec,
};
use wbg_vault::blockstore::{
    BlockReservation, OfflineAttachmentReservation, ReclaimedRelayStorage,
};
use wbg_vault::{
    BlockStore, ContactRecord, DEFAULT_BLOCKSTORE_QUOTA_BYTES, DhtSubkeyEntry, DmSearchCursor,
    DmSearchMatch, DmSessionRecord, LocalAccountRecord, MessageRecord, MessageScopeKind,
    OutboxEntry, PreKeyKind, PreKeyRecord, ReceiptState, RelayDhtStore, SavedMessageMatch,
    SpaceSearchMatch, VaultDb, VaultError,
};
use zeroize::{Zeroize, Zeroizing};

use crate::commons_media::{
    saved_commons_page, saved_commons_revision_matches, saved_commons_source_matches,
};
use crate::config::{
    BYTES_PER_MIB, DaemonConfig, acquire_data_dir_lock, append_saved_relay, forget_saved_relay,
    is_loopback_peer_spec, load_saved_home_domain, normalize_relay_endpoint,
    read_saved_media_limit, read_saved_media_relay_limit, read_saved_relays, relay_pin_address,
    require_saved_relay_slot, save_connected_relay, save_home_domain, saved_relay_at,
};
use crate::error::{DaemonError, Result};
use crate::media_repair::{ReplicaRepairAccess, dm_attachment, validate_replica_extent};
use crate::media_seeds::MediaSeeds;
use crate::replicas::{
    HostSpace, ReplicaChunk, ReplicaStaging, StageOutcome, StageRefusal, replica_chunk,
    replica_part_hashes, replica_probe,
};
use crate::spaces::CallReceiveState;
use crate::types::{
    AcceptInviteRequest, AccountActivationResponse, AccountSummary, ActiveContactInvite,
    AttachmentRef, CommonsFileRevision, CommonsMediaSource, ConnectPeerRequest,
    ConnectPeerResponse, ContactRemovalRequest, ContactView, ContactsListResponse,
    CreateAccountRequest, CreateInviteResponse, DaemonEvent, DirectX3dhBootstrap,
    DirectX3dhEnvelope, DmAlertsRequest, DmAlertsSnapshot, DmBlockRequest, DmBlocksSnapshot,
    DmReceiptKey, DmWirePayload, EmbedPreview, HandleDirectoryCard, InviteOfferPayload,
    InviteResponsePayload, InviteWireToken, KnownPeerEndpoint, LanReplyStatus, LockAccountResponse,
    MarkReadRequest, MarkReadResponse, MediaCacheFailure, MediaDownloadRequest,
    MediaDownloadResponse, MediaReplicationReport, MediaStorageStatus, MediaUploadRequest,
    MediaUploadResponse, MessageEnvelopeResponse, MessageView, MessagesListResponse,
    OutboxJournalTask, PassphraseRequest, PendingContactInvite, PersistedIdentityBundle,
    RelayConnectionRole, RelayConnectionStatus, RelayConnectionsStatus, RelayCopyGoalRequest,
    RelayCopyGoalsSnapshot, RelayPinRequest, ResolveContactRequest, RouterStatus,
    SelectServerRequest, SendDmRequest, ShareDmAttachmentRequest, ShareDmAttachmentResponse,
    StatusResponse, VaultStatus, VerifyContactRequest, VerifyContactResponse,
    WATCH_LINK_NO_ATTACHMENT, WatchSyncRequest, WatchSyncSignal, format_receipt_pascal,
};
use crate::video::{
    MediaChunkCache, playable_video_type, sanitize_video_choices, validate_video_choices,
};

#[path = "media_placement.rs"]
mod media_placement;
use media_placement::UploadPlacement;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "dm_files.rs"]
pub(crate) mod dm_files;
#[path = "handle_lookup.rs"]
mod handle_lookup;
#[path = "handle_publication.rs"]
mod handle_publication;
#[cfg(test)]
#[path = "managed_mesh_tests.rs"]
mod managed_mesh_tests;
#[path = "media_fetch.rs"]
mod media_fetch;
#[path = "membership.rs"]
mod membership;
#[cfg(feature = "android-app")]
#[path = "mobile_mail.rs"]
pub(crate) mod mobile_mail;
#[path = "mobile_media.rs"]
pub(crate) mod mobile_media;
#[cfg(feature = "android-inbox-lab")]
pub use mobile_mail::copy_linked_mailbox;
#[cfg(feature = "android-app")]
pub use mobile_mail::{MobileMailboxResult, copy_mobile_mailbox};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) mod device_sync;
#[path = "network.rs"]
mod network;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) use network::device_relay;
#[cfg(feature = "android-app")]
pub use network::{check_mobile_mailbox, mobile_mailbox_target};
#[path = "node_links.rs"]
pub(crate) mod node_links;
#[path = "offline_saves.rs"]
mod offline_saves;
#[path = "relay_replace.rs"]
mod relay_replace;
#[path = "request_limits.rs"]
pub(crate) mod request_limits;
#[path = "router_controls.rs"]
mod router_controls;

const INITIAL_ONE_TIME_PREKEYS: u32 = 16;
const DM_HISTORY_PAGE_SIZE: u16 = 32;
const MAX_RECENT_COMMONS_COPIES: usize = 24;
const MAX_STARTUP_RELAY_ATTEMPTS: usize = 4;
const MAX_NEW_RELAYS_PER_DISCOVERY: usize = 4;
const MAX_SAFETY_RELAY_CHECKS: usize = 2;
const MAX_ACTIVE_CONTACT_INVITES: usize = 16;
const CONTACT_INVITE_LIFETIME_MS: u64 = 24 * 60 * 60 * 1_000;
const CONTACT_INVITE_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;
const CONTACT_INVITE_REVOCATION: &[u8] = b"wbg.contact-invite.revoked.v1";
const INVITE_REVOCATION_RELAY_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LOCKED_INBOUND_BUFFER: usize = 256;
const OUTBOX_DM_ACK_RETRY_MS: u64 = 1_200;
const MAILBOX_COPY_COOLDOWN_MS: u64 = 120_000;
const OUTBOX_UNREADABLE_RETRY_MS: u64 = 60 * 60 * 1_000;
const MANUAL_DM_RETRY_INTERVAL: Duration = Duration::from_secs(1);
const MAX_ACTIVE_OUTBOX_TARGETS: usize = 4;
const WATCH_SYNC_LIFETIME_MS: u64 = 15_000;
const WATCH_SYNC_CLOCK_SKEW_MS: u64 = 5_000;
const SEED_NOTICE_LIFETIME_MS: u64 = 120_000;
const MAX_WATCH_POSITION_MS: u64 = 24 * 60 * 60 * 1_000;
pub(crate) const OUTBOX_PUSH_RETRY_MS: u64 = 800;
const MAX_DM_RETRY_MS: u64 = 30_000;
const MAX_CONTROL_PUSH_ATTEMPTS: u32 = 64;
const DM_RECEIPT_DOMAIN: &[u8] = b"wbg.v0.dm-receipt-v1\0";
pub(crate) const HANDLE_CLAIM_SIG_DOMAIN: &[u8] = b"wbg.v0.handle-claim-v1";
pub(crate) const MESSAGE_EDIT_SIG_DOMAIN: &[u8] = b"wbg.v0.message-edit-sig\0";
pub(crate) const DIRECT_X3DH_MAGIC: &[u8; 8] = b"WBG0X3DH";
pub(crate) const DIRECT_X3DH_BOOT_MARKER: &[u8; 9] = b"WBG0XBOOT";

#[derive(Serialize, Deserialize)]
struct ContactDirectoryPayload {
    alias: String,
    descriptor_bytes: Vec<u8>,
    route_bytes: Vec<u8>,
    updated_at_ms: u64,
}

/// Unlocked in-memory cryptographic state dropped and zeroized on `account/lock` or shutdown.
pub(crate) struct UnlockedRuntime {
    members: Arc<StdRwLock<crate::mesh_access::Members>>,
    pub(crate) vault: Arc<VaultDb>,
    // Clients can observe the session ending without retaining the old vault.
    pub(crate) session_lifetime: watch::Sender<()>,
    pub(crate) discord_archives_changed: watch::Sender<()>,
    pub(crate) account_id: AccountId,
    pub(crate) account_id_str: String,
    local_device_id: [u8; 32],
    media_preference_scope: Option<[u8; 16]>,
    pub(crate) alias: String,
    pub(crate) identity: IdentityKeyPair,
    pub(crate) descriptor: IdentityDescriptor,
    pub(crate) directory_cap: RecordCapability,
    pub(crate) private_route: PrivateRoute,
    /// The issuer's unconsumed offers, keyed by sealed record ID.
    pub(crate) pending_invites: HashMap<[u8; 32], PendingContactInvite>,
    // The inline send owns the ID until it finishes or is cancelled.
    initial_dm_sends: HashMap<String, Weak<str>>,
    delivery_paths: DeliveryPaths,
    mobile_mail_disk_full: bool,
    dm_alerts_revision: u64,
    dm_blocks_revision: u64,
    relay_copy_goals_revision: u64,
    relay_placements_revision: u64,
    // Ordinary uploads track destination changes. DMs that require separate
    // groups track the full placement revision including label changes.
    upload_policy_revision: u64,
    // Advisory only. Never query the vault for each chunk of a video.
    relay_read_groups: BTreeMap<String, u8>,
    pub(crate) draft_audiences: HashMap<[u8; 32], (MessageScopeKind, String)>,
    /// Known Space co-members (`account_id -> KnownPeerEndpoint`).
    pub(crate) known_endpoints: BTreeMap<String, KnownPeerEndpoint>,
    /// Active call room participants (`room_id -> sorted AccountIds`).
    pub(crate) active_calls: BTreeMap<String, BTreeSet<String>>,
    /// Rooms the local user explicitly joined during this unlock session.
    pub(crate) joined_calls: BTreeSet<String>,
    /// Remaining call sequences keyed by canonical wire room and whether the call is routed.
    pub(crate) call_tx_seq: HashMap<(String, bool), RangeInclusive<u64>>,
    /// Per-room, sender, and epoch call replay and presentation state.
    pub(crate) call_rx_seq: HashMap<(String, [u8; 32], u64), CallReceiveState>,
    /// Ephemeral fallback call keys for standalone/custom local rooms.
    pub(crate) local_room_keys: HashMap<String, SpaceEpochKey>,
    pub(crate) direct_calls: HashMap<String, crate::spaces::DirectCall>,
    pub(crate) group_calls: HashMap<String, crate::spaces::group_calls::GroupCall>,
    channel_watches: channel_watch::Subscriptions,
    /// Last synced Space history snapshot `BlobCid` per `(space_id, epoch)`.
    pub(crate) last_synced_history_cid: HashMap<(String, u64), [u8; 32]>,
    pub(crate) media_chunks: MediaChunkCache,
    pub(crate) media_sources: media_fetch::SourceHealth,
    pub(crate) media_seeds: MediaSeeds,
    pub(crate) media_draft_session: [u8; 16],
    pub(crate) recent_commons_copies: VecDeque<AttachmentRef>,
}

impl UnlockedRuntime {
    pub(crate) fn check_media_grant(&self, handle: &[u8; 32]) -> Result<()> {
        if self
            .vault
            .media_handle_allowed(handle, unix_ms(), saved_media_handle)?
        {
            Ok(())
        } else {
            Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized))
        }
    }

    /// Hold the session lock through the message commit. A raw attachment
    /// may carry the same capability as a saved reference, even with a
    /// different filename, attribution or identifier encoding.
    pub(crate) fn check_attachment_audience(
        &self,
        scope: MessageScopeKind,
        destination: &str,
        attachments: &[AttachmentRef],
    ) -> Result<()> {
        if attachments.is_empty() {
            return Ok(());
        }
        validate_video_choices(scope, attachments)?;
        let mut cids = BTreeSet::new();
        let mut keys = Zeroizing::new(Vec::with_capacity(attachments.len()));
        for attachment in attachments {
            let cid = parse_wbg0_or_hex_32(&attachment.blob_cid)?;
            if self
                .draft_audiences
                .get(&cid)
                .is_some_and(|(kind, id)| *kind != scope || id != destination)
            {
                return Err(DaemonError::AttachmentAudienceMismatch);
            }
            let key = Zeroizing::new(parse_wbg0_or_hex_32(&attachment.media_key)?);
            self.check_media_grant(&media_replica_handle(&cid, &MediaKey::from_bytes(*key)))?;
            cids.insert(cid);
            keys.push(*key);
        }
        keys.sort_unstable();
        if self
            .vault
            .any_other_conversation_attachment(scope, destination, |cid, key| {
                parse_wbg0_or_hex_32(cid).is_ok_and(|id| cids.contains(&id))
                    || parse_wbg0_or_hex_32(key)
                        .is_ok_and(|bytes| keys.binary_search(&Zeroizing::new(bytes)).is_ok())
            })?
        {
            return Err(DaemonError::AttachmentAudienceMismatch);
        }
        Ok(())
    }

    // The vault's committed attachment references take over the audience
    // check after a successful send. Only pending drafts belong in memory.
    pub(crate) fn finish_attachment_drafts(&mut self, attachments: &[AttachmentRef]) {
        for attachment in attachments {
            if let Ok(cid) = parse_wbg0_or_hex_32(&attachment.blob_cid) {
                self.draft_audiences.remove(&cid);
            }
        }
    }

    pub(crate) fn ensure_dm_allowed(&self, contact_id: &str) -> Result<()> {
        if self.vault.dm_blocked(contact_id)? {
            return Err(DaemonError::DmContactBlocked);
        }
        Ok(())
    }

    pub(crate) fn authorized_dm_contact(&self, contact_id: &str) -> Result<ContactRecord> {
        self.ensure_dm_allowed(contact_id)?;
        let contact = self
            .vault
            .get_contact(contact_id)?
            .ok_or_else(|| DaemonError::NotFound(format!("contact {contact_id}")))?;
        self.check_mesh_contact(&contact)?;
        if !contact.verified && self.vault.require_verified_contacts()? {
            return Err(DaemonError::Forbidden(
                "Verify this contact's safety code before sending or calling.".to_owned(),
            ));
        }
        Ok(contact)
    }

    fn account_summary(
        &self,
        home_domain: Option<&str>,
        publish_public_handles: bool,
    ) -> Result<AccountSummary> {
        Ok(AccountSummary {
            account_id: self.account_id_str.clone(),
            local_device_id: Some(hex::encode(self.local_device_id)),
            alias: self.alias.clone(),
            identity_pk: self.descriptor.to_wbg0_string()?,
            media_preference_scope: self.media_preference_scope.map(hex::encode),
            device_privacy: Some(crate::types::DevicePrivacy::load(&self.vault)),
            address: home_domain
                .filter(|_| {
                    publish_public_handles && !self.vault.handles_withdrawn().unwrap_or(true)
                })
                .map(|domain| format_canonical_handle(&self.alias, domain)),
        })
    }
}

impl Drop for UnlockedRuntime {
    fn drop(&mut self) {
        self.identity.zeroize();
        self.private_route.zeroize();
        self.pending_invites.clear();
        self.known_endpoints.clear();
        self.active_calls.clear();
        self.call_tx_seq.clear();
        self.call_rx_seq.clear();
        self.local_room_keys.clear();
        self.direct_calls.clear();
        self.group_calls.clear();
        self.last_synced_history_cid.clear();
    }
}

/// One deadline per pinned endpoint. A failed dial must not delay another peer.
#[derive(Default)]
struct RelayRetries {
    deadlines: HashMap<String, (Instant, u32)>,
    last_scan: Option<Instant>,
}

impl RelayRetries {
    fn retain<'a>(&mut self, specs: impl Iterator<Item = &'a str>) {
        if !self.deadlines.is_empty() {
            let current: BTreeSet<_> = specs.collect();
            self.deadlines
                .retain(|spec, _| current.contains(spec.as_str()));
        }
    }

    fn ready(&self, spec: &str) -> bool {
        self.deadlines
            .get(spec)
            .is_none_or(|(until, _)| Instant::now() >= *until)
    }

    fn record(&mut self, spec: String, connected: bool) {
        if connected {
            self.deadlines.remove(&spec);
            return;
        }
        let failures = self.deadlines.get(&spec).map_or(0, |(_, n)| (n + 1).min(4));
        let ceiling = (500_u64 << failures).min(5000);
        let delay = ceiling / 2 + rand::random::<u64>() % (ceiling / 2);
        self.deadlines.insert(
            spec,
            (Instant::now() + Duration::from_millis(delay), failures),
        );
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutboxPass {
    Due,
    FirstTunnel,
    Rebind,
}

#[derive(Clone, Copy)]
enum RelayChoice<'a> {
    Primary,
    Backup(&'a watch::Receiver<()>),
    Lookup,
}

/// Shared headless daemon state coordinating overlay, DHT, `BlockStore`, and `VaultDb`.
pub(crate) struct DaemonCore {
    handle_publish_lock: Mutex<()>,
    handle_changes: watch::Sender<()>,
    router_controls: StdRwLock<router_controls::RouterControls>,
    node_owner: StdMutex<node_links::RouterOwner>,
    node_link_operation: Mutex<()>,
    members: Arc<StdRwLock<crate::mesh_access::Members>>,
    pub(crate) config: DaemonConfig,
    pub(crate) overlay: OverlayNode,
    pub(crate) dht: DhtEngine,
    pub(crate) blockstore: Arc<BlockStore>,
    pub(crate) local_large_body_slots: Semaphore,
    pub(crate) local_buffered_responses: crate::ipc::BufferedResponses,
    pub(crate) video_stream_slots: Semaphore,
    pub(crate) commons_requests: Semaphore,
    pub(crate) commons_acquisition: Mutex<()>,
    replica_staging: StdMutex<ReplicaStaging>,
    media_limit_reload: StdMutex<()>,
    mobile_media: Option<mobile_media::MobileMedia>,
    #[cfg(feature = "android-inbox-lab")]
    pub(crate) linked_mail:
        std::sync::OnceLock<tokio::sync::mpsc::Sender<Vec<zeroize::Zeroizing<[u8; 48]>>>>,
    pub(crate) attachment_transfer_slot: Semaphore,
    pub(crate) relay_repair_notify: Notify,
    offline_saves: offline_saves::SaveWorker,
    pub(crate) history_search_slot: Arc<Semaphore>,
    /// Vaultless persistent zero-knowledge DHT store (`<data-dir>/relay-dht/dht.sqlite`) when `relay_enabled`.
    pub(crate) relay_dht: Option<Arc<RelayDhtStore>>,
    /// Orders local vault creation, activation, and lock without holding relay setup.
    account_transition: Arc<Mutex<()>>,
    /// Keeps a previously populated directory out of new-account onboarding.
    existing_vault_seen: AtomicBool,
    pub(crate) unlocked: Mutex<Option<UnlockedRuntime>>,
    vault_lock_generation: watch::Sender<u64>,
    /// Fast synchronous handle allowing the `OverlayNode` DHT `CallHandler` to mirror
    /// accepted zero-knowledge DHT writes into `VaultDb` without awaiting async locks.
    unlocked_vault_mirror: StdRwLock<Option<Arc<VaultDb>>>,
    /// User-selected or persisted home server display domain (`<data-dir>/server.json`).
    pub(crate) home_domain: Mutex<Option<String>>,
    /// Primary connected blind-relay `"host:port"` endpoint.
    pub(crate) primary_relay_addr: Mutex<Option<String>>,
    relay_pins: RwLock<()>,
    /// Bounded queue of `AppMessage`s that arrived while `VaultDb` was locked, replayed on unlock.
    locked_inbound_buffer: Mutex<VecDeque<InboundAppMessage>>,
    inbound_replay_notify: Notify,
    #[cfg(all(test, feature = "android-app"))]
    test_inbound_dm_disk_full: AtomicBool,
    automatic_retries: Mutex<RelayRetries>,
    mesh_retries: Mutex<RelayRetries>,
    network: network::NetworkState,
    pub(crate) events_tx: broadcast::Sender<DaemonEvent>,
    pub(crate) sync_notify: Notify,
    directory_publish_notify: Notify,
    replicate_dht_on_publish: AtomicBool,
    pub(crate) outbox_notify: Notify,
    retry_outbox_after_rebind: AtomicBool,
    last_manual_dm_retry: Mutex<Option<Instant>>,
    lan_replies: watch::Sender<LanReplyStatus>,
    shutdown_tx: watch::Sender<bool>,
    // Hold through all tasks with access to the vault and blockstore.
    _data_dir_lock: File,
}

impl DaemonCore {
    /// Initializes storage directories, binds the `OverlayNode`, installs zero-knowledge DHT
    /// and `BlockStore` RPC handlers, and spawns background worker tasks.
    pub(crate) async fn spawn(
        mut config: DaemonConfig,
    ) -> Result<(Arc<Self>, Vec<JoinHandle<()>>)> {
        config.validate()?;
        let data_dir_lock = acquire_data_dir_lock(&config.data_dir)?;
        if config.mobile_media_controls {
            config.load_mobile_media_quota()?;
        }
        let vault_status = config.vault_status();
        let hop_keypair = crate::config::bind_profile_identity(&config, vault_status)?;
        let network = network::NetworkState::load(&mut config);
        let existing_vault_seen = vault_status == VaultStatus::Found;
        if config.media_relay_limit.is_none() {
            // An unreadable preference must not turn local-only uploads into relay copies.
            config.media_relay_limit =
                read_saved_media_relay_limit(&config.data_dir).unwrap_or(Some(0));
        }

        let controls = router_controls::RouterControls::load(&config.data_dir)?;
        let mut policy = crate::mesh_access::startup(
            &config.data_dir,
            hop_keypair.public_key(),
            config.relay_enabled,
        )?;
        if policy.access.is_restricted() {
            config.advertise_on_lan = false;
        }
        if policy.members.managed() || config.relay_enabled {
            config.publish_public_handles = false;
        }
        let blockstore = Arc::new(crate::config::open_profile_blockstore(
            &config,
            &hop_keypair.public_key(),
        )?);
        let dht = DhtEngine::new();
        let relay_dht = if config.relay_enabled {
            let store = Arc::new(RelayDhtStore::open(&config.data_dir.join("relay-dht"))?);
            let _ = store.load_into_engine(&dht)?;
            Some(store)
        } else {
            None
        };
        let initial_home_domain = load_saved_home_domain(&config.data_dir);

        let mailbox_dir = if config.relay_enabled {
            Some(config.data_dir.join("mailboxes"))
        } else {
            None
        };
        let replica_retention_ms = config
            .relay_retention_hours
            .map(|hours| u64::from(hours.get()) * 3_600_000);
        let mut replica_staging =
            ReplicaStaging::new(replica_retention_ms, config.relay_local_reserve_bytes);
        let router_draining = config.relay_enabled && blockstore.router_draining()?;
        let node_owner = node_links::RouterOwner::load(&blockstore, config.relay_enabled)?;
        if config.relay_enabled {
            replica_staging.set_uploads_paused(blockstore.relay_uploads_paused()?);
            replica_staging.set_controller_paused(blockstore.router_controller_paused()?);
            replica_staging.set_draining(router_draining);
        }

        let overlay = OverlayNode::bind(OverlayConfig {
            listen_addr: config.listen_addr,
            tcp_interface: config.overlay_interface.clone(),
            relay_advertise_addr: config.relay_advertise_addr,
            enable_quic: false,
            quic_listen_addr: None,
            relay_enabled: config.relay_enabled,
            allow_mailbox_checks: config.allow_mailbox_checks,
            allow_mailbox_copies: config.allow_mailbox_copies,
            router_draining,
            private_router_directory: config.private_router_directory,
            mesh_access: policy.access.clone().with_excluded(controls.keys()),
            relay_forward_bytes_per_sec: config
                .relay_enabled
                .then_some(config.relay_forward_kib_s as usize * 1024),
            relay_serve_bytes_per_sec: config
                .relay_enabled
                .then_some(config.relay_serve_kib_s as usize * 1024),
            allow_routed_rpc_replies: false,
            loopback_only: !config.allows_remote_overlay(),
            hop_keypair: Some(hop_keypair),
            mailbox_dir,
            ..OverlayConfig::default()
        })
        .await?;

        let (events_tx, _) = broadcast::channel(512);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let core = Arc::new(Self {
            handle_publish_lock: Mutex::new(()),
            handle_changes: watch::channel(()).0,
            router_controls: StdRwLock::new(controls),
            node_owner: StdMutex::new(node_owner),
            node_link_operation: Mutex::new(()),
            members: Arc::new(StdRwLock::new(policy.members.clone())),
            mobile_media: config
                .mobile_media_controls
                .then(|| mobile_media::MobileMedia::new(config.media_relay_limit.unwrap_or(1))),
            #[cfg(feature = "android-inbox-lab")]
            linked_mail: std::sync::OnceLock::new(),
            config,
            overlay,
            dht,
            blockstore,
            local_large_body_slots: Semaphore::new(crate::ipc::LARGE_BODY_SLOTS),
            local_buffered_responses: crate::ipc::BufferedResponses::new(),
            video_stream_slots: Semaphore::new(8),
            commons_requests: Semaphore::new(2),
            commons_acquisition: Mutex::new(()),
            replica_staging: StdMutex::new(replica_staging),
            media_limit_reload: StdMutex::new(()),
            attachment_transfer_slot: Semaphore::new(1),
            relay_repair_notify: Notify::new(),
            offline_saves: offline_saves::SaveWorker::default(),
            history_search_slot: Arc::new(Semaphore::new(1)),
            relay_dht,
            account_transition: Arc::new(Mutex::new(())),
            existing_vault_seen: AtomicBool::new(existing_vault_seen),
            unlocked: Mutex::new(None),
            vault_lock_generation: watch::channel(0).0,
            unlocked_vault_mirror: StdRwLock::new(None),
            home_domain: Mutex::new(initial_home_domain),
            primary_relay_addr: Mutex::new(None),
            relay_pins: RwLock::new(()),
            locked_inbound_buffer: Mutex::new(VecDeque::new()),
            inbound_replay_notify: Notify::new(),
            #[cfg(all(test, feature = "android-app"))]
            test_inbound_dm_disk_full: AtomicBool::new(false),
            automatic_retries: Mutex::new(RelayRetries::default()),
            mesh_retries: Mutex::new(RelayRetries::default()),
            network,
            events_tx,
            sync_notify: Notify::new(),
            directory_publish_notify: Notify::new(),
            replicate_dht_on_publish: AtomicBool::new(false),
            outbox_notify: Notify::new(),
            retry_outbox_after_rebind: AtomicBool::new(false),
            last_manual_dm_retry: Mutex::new(None),
            lan_replies: watch::channel(LanReplyStatus::Disabled).0,
            shutdown_tx,
            _data_dir_lock: data_dir_lock,
        });

        core.install_overlay_call_handler().await;
        if core.config.relay_enabled && !core.config.private_router_directory {
            core.overlay
                .set_inbound_router_pins(
                    crate::config::read_inbound_routers(&core.config.data_dir).unwrap_or_default(),
                )
                .await;
        }

        let mut tasks = vec![
            Self::spawn_inbound_message_worker(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_tunnel_bind_watcher(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_directory_publish_worker(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_metadata_sync_worker(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_outbox_worker(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_relay_repair_worker(Arc::clone(&core), shutdown_rx.clone()),
            Self::spawn_offline_save_worker(Arc::clone(&core), shutdown_rx.clone()),
        ];
        // Enabling a private profile requires a restart, so every listener
        // and discovery worker starts under the same admission policy.
        if policy.access.is_restricted() {
            let core = Arc::clone(&core);
            let mut stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = stop.changed() => break,
                        () = tokio::time::sleep(Duration::from_secs(2)) => {}
                    }
                    if crate::mesh_access::refresh(
                        &core.config.data_dir,
                        &core.overlay,
                        &mut policy,
                        &core.members,
                    )
                    .await
                    {
                        core.check_local_enrollment().await;
                        core.network.wake.notify_one();
                        core.outbox_notify.notify_one();
                    }
                }
            }));
        }
        if core.config.managed_router && core.config.advertise_on_lan {
            core.lan_replies.send_replace(LanReplyStatus::Starting);
            let listen = core.config.listen_addr;
            let router = Arc::clone(&core);
            let mut stop = shutdown_rx.clone();
            tasks.push(tokio::spawn(async move {
                tokio::select! {
                    _ = stop.changed() => {},
                    () = crate::lan_discovery::respond(listen, &router.overlay, &router.lan_replies) => {},
                }
            }));
        }
        if core.discovery_allowed() || core.config.private_router_directory {
            tasks.push(Self::spawn_network_worker(
                Arc::clone(&core),
                shutdown_rx.clone(),
            ));
            if core.config.private_router_directory {
                core.network.wake.notify_one();
            }
        }
        if !core.config.relay_enabled {
            tasks.push(Self::spawn_dm_expiry_worker(
                Arc::clone(&core),
                shutdown_rx.clone(),
            ));
            if core.relay_forwarding_allowed() {
                tasks.push(Self::spawn_path_watcher(
                    Arc::clone(&core),
                    shutdown_rx.clone(),
                ));
            }
            tasks.push(Self::spawn_relay_maintenance_worker(
                Arc::clone(&core),
                shutdown_rx,
            ));
        }

        Ok((core, tasks))
    }

    // Keep account activation and replica admission excluded all the way to
    // the shutdown signal. Never change the operator's persisted drain setting.
    #[cfg(target_os = "linux")]
    pub(crate) fn begin_idle_restart(&self) -> bool {
        let (Ok(_transition), Ok(_link), Ok(runtime), Ok(buffer), Ok(mut staging)) = (
            self.account_transition.try_lock(),
            self.node_link_operation.try_lock(),
            self.unlocked.try_lock(),
            self.locked_inbound_buffer.try_lock(),
            self.replica_staging.try_lock(),
        ) else {
            return false;
        };
        staging.expire(Instant::now());
        if *self.shutdown_tx.borrow()
            || runtime.is_some()
            || !buffer.is_empty()
            || staging.pending_uploads() != 0
            || self.local_large_body_slots.available_permits() != crate::ipc::LARGE_BODY_SLOTS
            || self.attachment_transfer_slot.available_permits() == 0
            || !self.overlay.shutdown_if_idle()
        {
            return false;
        }
        staging.set_draining(true);
        self.shutdown_tx.send_replace(true);
        true
    }

    /// Signals background workers and the `OverlayNode` to stop and locks/zeroizes memory.
    pub(crate) async fn shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        self.sync_notify.notify_waiters();
        let _ = self.lock_account().await;
        self.overlay.shutdown();
        if self.config.relay_enabled {
            self.checkpoint_router_traffic(true);
        }
    }

    async fn install_overlay_call_handler(self: &Arc<Self>) {
        let weak_core = Arc::downgrade(self);
        let handler: CallHandler = Arc::new(move |call: AppCall| {
            let weak_core = weak_core.clone();
            Box::pin(async move {
                let Some(core) = weak_core.upgrade() else {
                    return AppReply::Error {
                        message: "node stopped".to_string(),
                    };
                };
                handle_overlay_rpc_call(call, &core)
            })
        });
        self.overlay.set_call_handler(handler).await;
    }

    fn spawn_inbound_message_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = core.inbound_replay_notify.notified() => {
                        core.replay_locked_inbound_messages().await;
                    }
                    inbound = core.overlay.recv_message() => {
                        core.dispatch_inbound_message(inbound).await;
                    }
                }
            }
        })
    }

    fn spawn_tunnel_bind_watcher(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let mut bind_rx = core.overlay.subscribe_tunnel_binds();
        let mut loss_rx = core.overlay.subscribe_tunnel_losses();
        let mut last_seen_epoch = *bind_rx.borrow_and_update();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    res = bind_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let epoch = *bind_rx.borrow_and_update();
                        if epoch > 0 && epoch != last_seen_epoch {
                            last_seen_epoch = epoch;
                            core.handle_tunnel_rebind(epoch).await;
                        }
                    }
                    res = loss_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        core.handle_tunnel_loss().await;
                    }
                }
            }
        })
    }

    async fn handle_tunnel_loss(&self) {
        let changed = self
            .reconcile_primary_relay(None, false)
            .await
            .unwrap_or(false);
        self.emit_peer_status().await;
        self.outbox_notify.notify_one();
        // A lost standby also changes the set of signed return paths.
        if (changed || self.dm_alternates_allowed())
            && self.primary_relay_addr.lock().await.is_some()
        {
            self.schedule_directory_publication(false);
        }
        self.sync_notify.notify_one();
    }

    async fn handle_tunnel_rebind(&self, epoch: u64) {
        let _ = self.reconcile_primary_relay(None, true).await;
        self.emit_peer_status().await;
        let is_unlocked = self.unlocked.lock().await.is_some();
        if is_unlocked {
            if epoch >= 2 {
                self.retry_outbox_after_rebind
                    .store(true, Ordering::Relaxed);
            }
            self.outbox_notify.notify_one();
            self.schedule_directory_publication(true);
        }
        self.sync_notify.notify_one();
    }

    fn schedule_directory_publication(&self, replicate_dht: bool) {
        if replicate_dht {
            self.replicate_dht_on_publish.store(true, Ordering::Relaxed);
        }
        self.directory_publish_notify.notify_one();
    }

    fn spawn_directory_publish_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    () = async {
                        tokio::select! {
                            () = core.directory_publish_notify.notified() => {}
                            // Renew contact announcements before their 24-hour expiry.
                            () = tokio::time::sleep(Duration::from_secs(12 * 3600)) => {
                                let _ = core.publish_verified_dm_routes(None).await;
                                let _ = core.publish_local_handle_claims().await;
                                return;
                            }
                        }
                        let replicate_dht = core.replicate_dht_on_publish.swap(false, Ordering::Relaxed);
                        if core.unlocked.lock().await.is_some() {
                            let _ = core.publish_local_directory_record().await;
                            let _ = core.publish_local_handle_claims().await;
                            if replicate_dht {
                                let _ = core.replicate_all_local_dht_to_peers().await;
                            }
                        }
                    } => {}
                }
            }
        })
    }

    fn spawn_relay_maintenance_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let interval = core.config.sync_interval.max(Duration::from_millis(100));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    () = async {
                        ticker.tick().await;
                        core.ensure_configured_relays_connected(true).await;
                        core.discover_and_connect_mesh_relays(false).await;
                    } => {}
                }
            }
        })
    }

    fn spawn_dm_expiry_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(15));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = ticker.tick() => {}
                }
                // Release the account lock between batches. A failed transaction
                // leaves every deadline in that batch available on the next tick.
                while !*shutdown_rx.borrow() {
                    if !matches!(core.expire_dm_batch().await, Ok(true)) {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            }
        })
    }

    async fn expire_dm_batch(&self) -> Result<bool> {
        let mut guard = self.unlocked.lock().await;
        let Some(rt) = guard.as_mut() else {
            return Ok(false);
        };
        let removed = rt.vault.expire_local_dms(unix_ms(), saved_media_handle)?;
        if removed.is_empty() {
            return Ok(false);
        }
        for (id, contact_id) in removed {
            rt.media_chunks.cancel_video_for_message(&id);
            self.emit_event(
                "message_deleted",
                json!({
                    "message_id": id, "scope_kind": "dm", "scope_id": contact_id,
                }),
            );
        }
        self.offline_message_removed();
        Ok(true)
    }

    fn spawn_metadata_sync_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let interval = core.config.sync_interval.max(Duration::from_millis(100));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    () = async {
                        tokio::select! {
                            () = core.sync_notify.notified() => {}
                            _ = ticker.tick() => {}
                        }
                        core.run_metadata_tick().await;
                    } => {}
                }
            }
        })
    }

    async fn run_metadata_tick(&self) {
        self.refresh_group_calls().await;
        if self.config.relay_enabled {
            self.overlay.mailbox_counts().await;
            self.checkpoint_router_traffic(false);
        }
        if let Some(rt) = self.unlocked.lock().await.as_mut() {
            for peer in rt.expire_direct_calls() {
                self.emit_event(
                    "call_state",
                    json!({
                        "room_id": format!("dm-{peer}"), "participants": [],
                    }),
                );
            }
        }
        // A transient database error is retried on the next tick. RPC reads
        // independently require successful cleanup before exposing records.
        if self.expire_relay_directory().is_err() {
            return;
        }
        if self.config.relay_enabled
            && let Ok(mut staging) = self.replica_staging.lock()
        {
            staging.expire(Instant::now());
        }
        let _ = self.blockstore.prune_expired_opaque_replicas(unix_ms());
        let is_unlocked = self.unlocked.lock().await.is_some();
        if !is_unlocked {
            return;
        }
        let _ = self.poll_pending_invites_and_contacts_dht().await;
        let _ = self.sync_spaces_from_dht().await;
    }

    fn spawn_outbox_worker(
        core: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let interval = core.config.sync_interval.max(Duration::from_millis(100));
        tokio::spawn(async move {
            // A verified bind can precede unlock. Consume this one-time wake
            // in the same worker that reads the journal, in either order.
            let mut first_tunnel_pending = true;
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    () = async {
                        tokio::select! {
                            () = core.outbox_notify.notified() => {}
                            _ = ticker.tick() => {}
                        }
                        // Rebinds and ordinary ticks share this worker and cannot flush the same snapshot concurrently.
                        let pass = if core.retry_outbox_after_rebind.swap(false, Ordering::Relaxed) {
                            OutboxPass::Rebind
                        } else if first_tunnel_pending && core.first_tunnel_ready().await {
                            OutboxPass::FirstTunnel
                        } else {
                            OutboxPass::Due
                        };
                        if pass != OutboxPass::Due {
                            first_tunnel_pending = false;
                        }
                        let _ = core.flush_outbox(pass).await;
                    } => {}
                }
            }
        })
    }

    pub(crate) fn emit_event(&self, event: &str, data: serde_json::Value) {
        let _ = self.events_tx.send(DaemonEvent {
            event: event.to_string(),
            data,
        });
    }

    pub(crate) fn subscribe_events(&self) -> broadcast::Receiver<DaemonEvent> {
        self.events_tx.subscribe()
    }

    pub(crate) fn subscribe_vault_locks(&self) -> watch::Receiver<u64> {
        self.vault_lock_generation.subscribe()
    }

    async fn vault_session(&self) -> Result<watch::Receiver<()>> {
        let guard = self.unlocked.lock().await;
        let runtime = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        Ok(runtime.session_lifetime.subscribe())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn desktop_video_allowed(&self) -> bool {
        // The helper makes direct web requests outside the overlay.
        self.config.reconnect_saved_relays
            && !self.network.relay_only()
            && !self.managed_mesh()
            && self.config.overlay_interface.is_none()
            && !self.config.relay_enabled
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn open_browser_link(
        &self,
        generation: u64,
        url: &str,
    ) -> Result<serde_json::Value> {
        use std::process::{Command, Stdio};
        let vault = self.unlocked.lock().await;
        if vault.is_none() || *self.vault_lock_generation.borrow() != generation {
            return Err(DaemonError::VaultLocked);
        }
        if !crate::unfurl::browser_destination(url) {
            return Err(DaemonError::InvalidInput("Invalid browser link.".into()));
        }
        // A stuck desktop handler must not accumulate unbounded child processes.
        static OPENERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
        let Ok(permit) = OPENERS.try_acquire() else {
            return Ok(json!({"opened": false}));
        };
        // The desktop is a dedicated app window, not necessarily the user's
        // default browser. No shell, BROWSER override, inherited tokens or logs.
        let mut command = Command::new("/usr/bin/xdg-open");
        command
            .arg(url)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for name in [
            "HOME",
            "USER",
            "LANG",
            "DISPLAY",
            "XAUTHORITY",
            "WAYLAND_DISPLAY",
            "DBUS_SESSION_BUS_ADDRESS",
            "XDG_RUNTIME_DIR",
            "XDG_CURRENT_DESKTOP",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_DATA_DIRS",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let Ok(mut opener) = command.spawn() else {
            return Ok(json!({"opened": false}));
        };
        drop(vault);
        // Some handlers stay open for the lifetime of the browser. Reap them
        // independently. A successful handoff does not prove the page loaded.
        let (tx, rx) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let _permit = permit;
            let _ = tx.send(opener.wait().is_ok_and(|status| status.success()));
        });
        let opened = tokio::time::timeout(std::time::Duration::from_millis(600), rx)
            .await
            .map_or(true, |value| value.unwrap_or(false));
        Ok(json!({"opened": opened}))
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn open_update_terminal(&self, generation: u64) -> Result<serde_json::Value> {
        let vault = self.unlocked.lock().await;
        if vault.is_none() || *self.vault_lock_generation.borrow() != generation {
            return Err(DaemonError::VaultLocked);
        }
        Ok(json!({"opened": crate::linux_updates::open_terminal(generation)}))
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn check_linux_update(
        &self,
        paired_generation: Option<u64>,
        allow_terminal_review: bool,
    ) -> Result<serde_json::Value> {
        let mut session = self.vault_session().await?;
        if paired_generation.is_some_and(|g| g != *self.vault_lock_generation.borrow()) {
            return Err(DaemonError::VaultLocked);
        }
        let desktop = paired_generation.filter(|_| allow_terminal_review);
        let report =
            during_vault_session(&mut session, crate::linux_updates::check(desktop)).await?;
        require_vault_session(&session)?;
        Ok(report)
    }

    pub(crate) async fn preview_in_vault<T>(
        &self,
        user_consented: bool,
        preview: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        if !user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let mut session = self.vault_session().await?;
        let result = during_vault_session(&mut session, preview).await;
        require_vault_session(&session)?;
        result
    }

    pub(crate) async fn initial_peer_status_event(&self) -> DaemonEvent {
        let peers = self.overlay.available_peers().await;
        let peer_addrs: Vec<String> = peers.iter().map(|p| p.addr.clone()).collect();
        let (home_domain, relay_addr) = self.home_and_relay_from(&peers).await;
        let relay_connections = self.relay_connections(&peers, relay_addr.as_deref()).await;
        let mut event = DaemonEvent {
            event: "peer_status".to_string(),
            data: json!({
                "peer_count": peer_addrs.len(),
                "peers": peer_addrs,
                "listen_addr": self.overlay.listen_addr_string(),
                "home_domain": home_domain,
                "relay_addr": relay_addr,
                "relay_connections": relay_connections,
            }),
        };
        // An offline replay can finish before the phone attaches its event stream.
        if self.config.mobile_media_controls
            && self
                .unlocked
                .lock()
                .await
                .as_ref()
                .is_some_and(|rt| rt.mobile_mail_disk_full)
        {
            event.data["mobile_mail_disk_full"] = json!(true);
        }
        event
    }

    async fn emit_peer_status(&self) {
        let DaemonEvent { event, data } = self.initial_peer_status_event().await;
        self.emit_event(&event, data);
    }

    pub(crate) async fn primary_relay_from(&self, peers: &[PeerEntry]) -> Option<String> {
        let preferred_relay = self.primary_relay_addr.lock().await.clone();
        if let Some(ref pref) = preferred_relay
            && peers.iter().any(|p| p.relay_capable && p.addr == *pref)
        {
            Some(pref.clone())
        } else {
            peers
                .iter()
                .find(|p| p.relay_capable)
                .map(|p| p.addr.clone())
        }
    }

    // Keep the transport label available to older clients. A suggested
    // endpoint must never supply an address for public discovery.
    async fn home_and_relay_from(&self, peers: &[PeerEntry]) -> (Option<String>, Option<String>) {
        let relay_addr = self.primary_relay_from(peers).await;
        let explicit_home = self.home_domain.lock().await.clone();
        let home_domain = if let Some(saved) = explicit_home {
            Some(saved)
        } else if let Some(ref r_addr) = relay_addr
            && let Ok((_, disp)) = normalize_relay_endpoint(r_addr)
        {
            Some(disp)
        } else {
            self.config
                .bootstrap_relays
                .iter()
                .find_map(|raw| normalize_relay_endpoint(raw.trim()).ok().map(|(_, d)| d))
        };

        (home_domain, relay_addr)
    }

    async fn relay_connections(
        &self,
        available: &[PeerEntry],
        primary: Option<&str>,
    ) -> RelayConnectionsStatus {
        use RelayConnectionRole::{Primary, Standby, Unavailable};

        let saved_specs = read_saved_relays(&self.config.data_dir);
        let saved_pins_unavailable = saved_specs.is_err();
        let saved: BTreeMap<_, _> = saved_specs
            .unwrap_or_default()
            .into_iter()
            .filter_map(|spec| {
                let (address, _) = parse_peer_spec(&spec).ok()?;
                Some((relay_pin_address(&address), (address, spec)))
            })
            .collect();
        let configured = self
            .candidate_bootstrap_relays()
            .into_iter()
            .filter_map(|raw| {
                let (spec, _) = normalize_relay_endpoint(&raw).ok()?;
                parse_peer_spec(&spec).ok().map(|(address, _)| address)
            });
        let known = self.overlay.peers().await;
        let mut roles: BTreeMap<_, _> = known
            .into_iter()
            .filter(|peer| peer.relay_capable)
            .map(|peer| peer.addr)
            .chain(configured)
            .chain(saved.values().map(|(address, _)| address.clone()))
            .map(|address| (relay_pin_address(&address), (address, Unavailable, None)))
            .collect();
        for peer in available.iter().filter(|peer| peer.relay_capable) {
            let endpoint = relay_pin_address(&peer.addr);
            let role = if primary == Some(peer.addr.as_str()) {
                Primary
            } else {
                Standby
            };
            let live_spec = if self.config.relay_enabled {
                None
            } else {
                let hop = peer.to_route_hop();
                self.overlay
                    .live_relay_recommendation(&hop)
                    .await
                    .map(|temporary| (hop.to_peer_spec(), temporary))
            };
            let row = roles
                .entry(endpoint)
                .or_insert_with(|| (peer.addr.clone(), Unavailable, None));
            if row.1 != Primary {
                *row = (peer.addr.clone(), role, live_spec);
            }
        }
        let mut entries: Vec<_> = roles
            .into_iter()
            .map(|(endpoint, (address, role, live_spec))| {
                let saved_spec = saved.get(&endpoint).map(|(_, spec)| spec.clone());
                let temporary_recommendation = live_spec.as_ref().is_some_and(|(_, temp)| *temp);
                let live_spec = live_spec.map(|(spec, _)| spec);
                let save_spec = live_spec
                    .as_ref()
                    .filter(|_| !saved_pins_unavailable && saved_spec.is_none())
                    .cloned();
                RelayConnectionStatus {
                    saved: saved_spec.is_some(),
                    temporary_recommendation,
                    #[cfg(feature = "android-inbox-lab")]
                    android_lab_pin: saved_spec
                        .as_deref()
                        .is_some_and(|spec| network::android_lab_router() == Some(spec)),
                    saved_spec,
                    address,
                    role,
                    save_spec,
                    prefer_spec: live_spec.filter(|_| role == Standby),
                }
            })
            .collect();
        entries.sort_by_key(|entry| entry.role);
        let mut restore_targets: Vec<_> = available
            .iter()
            .filter(|peer| peer.relay_capable)
            .map(|peer| peer.to_route_hop().to_peer_spec())
            .collect();
        restore_targets.sort_unstable();
        let controls = self
            .router_controls
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        RelayConnectionsStatus {
            reconnect_saved_after_unlock: self.config.reconnect_saved_relays
                && !self.config.relay_enabled
                && !saved_pins_unavailable,
            discovery_enabled: self.config.automatic_relay_discovery,
            saved_pins_unavailable,
            entries,
            restore_targets,
            disconnected_specs: controls.paused.values().cloned().collect(),
            blocked_specs: controls.blocked.values().cloned().collect(),
            media_denied_specs: controls.media_denied.values().cloned().collect(),
        }
    }

    fn vault_status(&self) -> VaultStatus {
        let status = self.config.vault_status();
        if status == VaultStatus::Found {
            self.existing_vault_seen.store(true, Ordering::Relaxed);
        } else if status == VaultStatus::Missing && self.existing_vault_seen.load(Ordering::Relaxed)
        {
            return VaultStatus::Invalid;
        }
        status
    }

    /// Returns `GET /api/v1/status` (succeeds both before and after vault creation/unlock).
    pub(crate) async fn status(&self) -> StatusResponse {
        let peers_entries = self.overlay.available_peers().await;
        let (home_domain, relay_addr) = self.home_and_relay_from(&peers_entries).await;
        let selected_home = self.home_domain.lock().await.clone();
        let relay_connections = self
            .relay_connections(&peers_entries, relay_addr.as_deref())
            .await;
        let (account, vault_lock_generation, require_verified_contacts, publishing) = {
            let guard = self.unlocked.lock().await;
            let publishing = self.config.publish_public_handles
                && guard
                    .as_ref()
                    .is_some_and(|rt| !rt.vault.handles_withdrawn().unwrap_or(true));
            let account = guard.as_ref().and_then(|rt| {
                rt.account_summary(selected_home.as_deref(), publishing)
                    .ok()
            });
            let required = guard
                .as_ref()
                .is_some_and(|rt| rt.vault.require_verified_contacts().unwrap_or(true));
            (
                account,
                *self.vault_lock_generation.borrow(),
                required,
                publishing,
            )
        };
        let peers: Vec<String> = peers_entries.into_iter().map(|p| p.addr).collect();
        let vault_status = self.vault_status();
        let (mailbox_pending, mailbox_evicted_since_start, mailbox_expired_since_start) =
            self.overlay.mailbox_counts().await;
        let mailbox_directory_detached =
            self.config.relay_enabled && self.overlay.mailbox_directory_detached().await;
        let draining = self.overlay.router_draining();
        #[cfg(target_os = "linux")]
        let installation = crate::linux_updates::installation();
        StatusResponse {
            require_verified_contacts,
            dm_calls_enabled: true,
            offline_launch: !self.config.reconnect_saved_relays
                && !self.config.automatic_relay_discovery
                && self.config.bootstrap_relays.is_empty()
                && !self.config.relay_enabled,
            relay_preview_enabled: self.config.allow_pinned_remote_relays
                && !self.config.relay_enabled
                && self.config.overlay_interface.is_none(),
            build_version: Some(crate::BUILD_VERSION.to_owned()),
            #[cfg(target_os = "linux")]
            linux_update_installation: Some(installation.to_owned()),
            #[cfg(target_os = "linux")]
            linux_update_mode: Some(
                if installation == "package" {
                    crate::linux_updates::package_update_mode()
                } else {
                    "ask"
                }
                .to_owned(),
            ),
            build_source_commit: crate::BUILD_SOURCE_COMMIT.map(str::to_owned),
            public_handle_publication_enabled: publishing,
            unlocked: account.is_some(),
            vault_lock_generation,
            vault_exists: vault_status == VaultStatus::Found,
            vault_status: Some(vault_status),
            listen_addr: self.overlay.listen_addr_string(),
            relay_peer_spec: self.overlay.relay_peer_spec(),
            peer_count: peers.len(),
            peers,
            home_domain,
            relay_addr,
            relay_connections: Some(relay_connections),
            router: self.config.relay_enabled.then(|| RouterStatus {
                mailbox_background_mode: Some(self.config.mailbox_background_mode()),
                mailbox_background_eligible: Some(self.config.mailbox_background_eligible()),
                forward_kib_s: Some(self.config.relay_forward_kib_s),
                serve_kib_s: Some(self.config.relay_serve_kib_s),
                draining,
                lan_replies: Some(match *self.lan_replies.borrow() {
                    LanReplyStatus::Listening if draining => LanReplyStatus::Draining,
                    state => state,
                }),
                mailbox_pending,
                mailbox_directory_detached,
                media_store_detached: self.blockstore.router_store_detached(),
                mailbox_evicted_since_start,
                mailbox_expired_since_start,
                mailbox_incomplete_queues_at_startup: self
                    .overlay
                    .mailbox_incomplete_queues_at_startup(),
                name: format!(
                    "router-{}",
                    hex::encode(&self.overlay.hop_public_key()[..4])
                ),
                accepted_for_forwarding_since_start: self.overlay.relayed_envelopes(),
            }),
            account,
            dm_send_deduplication: true,
            dm_share_deduplication: true,
            media_storage: self.media_storage_status(),
        }
    }

    fn media_storage_status(&self) -> Option<MediaStorageStatus> {
        let space = HostSpace::measure(&self.config, &self.blockstore);
        // Observe reservations and committed bytes under the same lock order as staging.
        let mut staging = self
            .config
            .relay_enabled
            .then(|| self.replica_staging.lock())
            .transpose()
            .ok()?;
        let relay_reserved_bytes = staging.as_mut().map(|staging| {
            staging.expire(Instant::now());
            staging.reserved_bytes()
        });
        let relay_usage = self
            .config
            .relay_enabled
            .then(|| self.blockstore.relay_storage_usage(unix_ms()))
            .transpose()
            .ok()?;
        let (quota_bytes, used_bytes, reserved_bytes) = match &relay_usage {
            Some(usage) => (usage.quota_bytes, usage.used_bytes, usage.reserved_bytes),
            None => self.blockstore.quota_usage().ok()?,
        };
        let relay_uploads_paused = staging.as_ref().map(|staging| staging.uploads_paused());
        let attachment_reserved =
            reserved_bytes.saturating_sub(relay_reserved_bytes.unwrap_or(0) as u64);
        let over_quota_bytes = used_bytes.saturating_sub(quota_bytes);
        let available_bytes = quota_bytes
            .saturating_sub(used_bytes)
            .saturating_sub(reserved_bytes);
        let local_reserve = self.config.relay_local_reserve_bytes;
        let available_quota = available_bytes.saturating_sub(local_reserve);
        let host_budget = space.capacity(reserved_bytes);
        let relay_available_bytes = available_quota.min(host_budget);
        let relay_disk_space_limited =
            matches!(space, HostSpace::Available(_)) && host_budget < available_quota;
        let relay_free_upload_slots = staging.as_ref().map(|staging| staging.free_upload_slots());
        let relay_new_copy_limit_bytes = staging.as_ref().map(|staging| {
            relay_available_bytes
                .min(staging.new_copy_limit_bytes(relay_reserved_bytes.unwrap_or(0)) as u64)
        });
        drop(staging);
        let configured = self.configured_media_limit();
        let configured_relay_limit = read_saved_media_relay_limit(&self.config.data_dir)
            .map(|limit| limit.or_else(|| self.mobile_media.as_ref().map(|_| 1)));
        Some(MediaStorageStatus {
            used_bytes,
            quota_bytes,
            configured_quota_unavailable: configured.is_err(),
            configured_quota_bytes: configured.ok(),
            available_bytes: Some(available_bytes),
            over_quota_bytes: (over_quota_bytes > 0).then_some(over_quota_bytes),
            relay_local_reserve_bytes: (local_reserve > 0).then_some(local_reserve),
            relay_available_bytes: (local_reserve > 0 || space != HostSpace::Unmanaged)
                .then_some(relay_available_bytes),
            relay_disk_space_limited,
            relay_disk_space_unknown: space == HostSpace::Unknown,
            relay_reserved_bytes: relay_reserved_bytes.map(|bytes| bytes as u64),
            relay_free_upload_slots,
            relay_new_copy_limit_bytes,
            attachment_reserved_bytes: (attachment_reserved > 0).then_some(attachment_reserved),
            relay_copy_limit: self.attachment_relay_limit(),
            configured_relay_copy_limit_unavailable: configured_relay_limit.is_err(),
            configured_relay_copy_limit: configured_relay_limit.ok().flatten(),
            relay_retention_hours: self.config.relay_retention_hours.map(|hours| hours.get()),
            relay_uploads_paused,
            relay_active_copies: relay_usage.as_ref().map(|usage| usage.active_copies),
            relay_active_bytes: relay_usage.as_ref().map(|usage| usage.active_bytes),
            relay_expired_bytes: relay_usage.as_ref().map(|usage| usage.expired_bytes),
            relay_next_expiry_ms: relay_usage.and_then(|usage| usage.next_expiry_ms),
        })
    }

    fn configured_media_limit(&self) -> Result<u64> {
        if self.config.managed_router {
            return Ok(u64::from(crate::config::RouterLimits::configured_media_mib(
                &self.config.data_dir,
            )?) * BYTES_PER_MIB);
        }
        Ok(read_saved_media_limit(&self.config.data_dir)?
            .map_or(DEFAULT_BLOCKSTORE_QUOTA_BYTES, |mib| {
                u64::from(mib.get()) * BYTES_PER_MIB
            }))
    }

    pub(crate) async fn apply_media_limit(self: &Arc<Self>) -> Result<u64> {
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let _reload = core
                .media_limit_reload
                .lock()
                .map_err(|_| DaemonError::Io)?;
            let quota = core.configured_media_limit()?;
            if quota < core.config.relay_local_reserve_bytes {
                return Err(DaemonError::InvalidInput(
                    "the relay local reserve exceeds the media quota".into(),
                ));
            }
            core.blockstore
                .set_max_total_bytes_with_reserve(quota, core.config.relay_local_reserve_bytes)?;
            Ok(quota)
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }

    // Doctor may inspect live writers but must not reapply a directory,
    // attempt an upstream connection or ask peers about return paths.
    async fn router_upstream_state(
        &self,
        directory: Option<&crate::router_directory::Directory>,
    ) -> &'static str {
        if let Some(list) = directory {
            return match list.status {
                "withdrawn" => "directory_withdrawn",
                "expired" => "directory_expired",
                "absent" => "awaiting_directory",
                "excluded" => "directory_excluded",
                "ready" => {
                    let report = self.directory_connections(list).await;
                    if report["connected"].as_u64().unwrap_or(0) > 0 {
                        "connected"
                    } else if report["eligible"] != 0 {
                        "awaiting_directory"
                    } else if report["excluded"] != 0 {
                        "directory_excluded"
                    } else {
                        "directory_self_only"
                    }
                }
                _ => "directory_invalid",
            };
        }
        if self.config.managed_router
            && let Some(pin) = self.config.bootstrap_relays.first()
        {
            let Ok(hop) = RouteHop::from_peer_spec(pin) else {
                return "awaiting_upstream";
            };
            return if !self.overlay.mesh_router_allowed(&hop.hop_pk) {
                "policy_blocked"
            } else if self.overlay.has_live_relay_tunnel(&hop).await {
                "connected"
            } else {
                "awaiting_upstream"
            };
        }
        for hop in self.overlay.relay_peers().await {
            if self.overlay.has_live_relay_tunnel(&hop).await {
                return "connected";
            }
        }
        if !self.config.bootstrap_relays.is_empty()
            || self.overlay.router_activity().await.reconnecting_tunnels > 0
        {
            return "awaiting_upstream";
        }
        "standalone"
    }

    pub(crate) async fn router_health(&self) -> Result<serde_json::Value> {
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden("router mode required".into()));
        }
        let _guard = self.relay_pins.read().await;
        let directory = self
            .config
            .private_router_directory
            .then(|| self.recommendations());
        let saved = crate::config::read_inbound_routers(&self.config.data_dir);
        let mut unreadable = saved.is_err();
        let (mut ready, mut pending, mut excluded) = (0usize, 0usize, 0usize);
        for hop in self.overlay.inbound_router_links().await {
            if directory
                .as_ref()
                .is_some_and(|list| !list.pins.contains(&hop.to_peer_spec()))
                || !self.overlay.mesh_router_allowed(&hop.hop_pk)
            {
                excluded += 1;
                continue;
            }
            if let Ok(pins) = &saved {
                let approved = pins.contains(&hop);
                if approved != self.overlay.inbound_router_approved(&hop).await {
                    // A file restored during this session may differ from
                    // the policy in memory. Do not pass either off as live.
                    unreadable = true;
                } else if approved {
                    ready += 1;
                } else {
                    pending += 1;
                }
            }
        }
        let legacy = self.overlay.legacy_router_links().await.len();
        drop(_guard);
        let upstream = self.router_upstream_state(directory.as_ref()).await;
        Ok(json!({
            "upstream_state": upstream,
            "incoming_ready": ready,
            "incoming_needs_approval": pending,
            "incoming_update_required": legacy,
            "incoming_excluded": excluded,
            "approval_state_unreadable": unreadable,
        }))
    }

    pub(crate) async fn router_links(
        &self,
        change: Option<(String, bool)>,
    ) -> Result<serde_json::Value> {
        use crate::config::{INBOUND_ROUTERS, read_inbound_routers, write_atomic_0600};
        use crate::relay_trust::fingerprint;
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden("router mode required".into()));
        }
        let _guard = self.relay_pins.write().await;
        let mut pins = read_inbound_routers(&self.config.data_dir)?;
        let directory = self
            .config
            .private_router_directory
            .then(|| self.recommendations());
        let listed = |hop: &RouteHop| {
            directory
                .as_ref()
                .is_none_or(|d| d.pins.contains(&hop.to_peer_spec()))
        };
        let allowed = |hop: &RouteHop| listed(hop) && self.overlay.mesh_router_allowed(&hop.hop_pk);
        let live = self.overlay.inbound_router_links().await;
        if let Some((identity, approved)) = change {
            if approved {
                let hop = live
                    .iter()
                    .find(|h| fingerprint(&h.hop_pk) == identity)
                    .ok_or_else(|| DaemonError::NotFound("connected router".into()))?;
                crate::mesh_access::check(&self.overlay, Some(&hop.hop_pk))?;
                if !listed(hop) {
                    return Err(DaemonError::Forbidden(
                        "the router must be in the current signed directory".into(),
                    ));
                }
                if !pins.contains(hop) {
                    if pins
                        .iter()
                        .any(|h| h.addr == hop.addr || h.hop_pk == hop.hop_pk)
                    {
                        return Err(DaemonError::RelayKeyMismatch);
                    }
                    let specs: Vec<_> = pins.iter().map(RouteHop::to_peer_spec).collect();
                    require_saved_relay_slot(&specs, &hop.addr)?;
                    pins.push(hop.clone());
                }
            } else {
                pins.retain(|h| fingerprint(&h.hop_pk) != identity);
            }
            let specs: Vec<_> = pins.iter().map(RouteHop::to_peer_spec).collect();
            write_atomic_0600(
                &self.config.data_dir.join(INBOUND_ROUTERS),
                &serde_json::to_vec(&specs)?,
            )?;
        }
        // Keep the operator's saved approvals independent of temporary
        // membership changes. The overlay enforces both rules on live links.
        let permitted = pins.iter().filter(|hop| listed(hop)).cloned().collect();
        self.overlay.set_inbound_router_pins(permitted).await;
        let legacy = self.overlay.legacy_router_links().await;
        let mut links: Vec<_> = live
            .iter()
            .chain(legacy.iter())
            .chain(pins.iter().filter(|h| !live.contains(h) && !legacy.contains(h)))
            .map(|hop| {
                json!({
                    "address": hop.addr, "fingerprint": fingerprint(&hop.hop_pk),
                    "connected": live.contains(hop) || legacy.contains(hop), "approved": pins.contains(hop),
                    "update_required": legacy.contains(hop), "direction": "incoming",
                    "directory_allowed": allowed(hop),
                    "can_forward_back": live.contains(hop) && pins.contains(hop) && allowed(hop),
                })
            })
            .collect();
        drop(_guard);
        // An upstream may be reachable before it has granted us a return
        // path. Only query each live upstream about our own identity.
        let own = RouteHop::new(
            self.overlay.listen_addr_string(),
            self.overlay.hop_public_key(),
        )
        .router_session();
        let upstreams = self.overlay.relay_peers().await;
        let outgoing_connected = !upstreams.is_empty();
        // The managed worker can be retrying the very first connection,
        // before the overlay has a tunnel of its own to reconnect.
        let upstream_retry = if let Some(directory) = &directory {
            if directory.pins.iter().any(|spec| {
                RouteHop::from_peer_spec(spec)
                    .is_ok_and(|hop| hop.hop_pk != self.overlay.hop_public_key())
            }) {
                "directory"
            } else {
                "awaiting_directory"
            }
        } else if self.config.managed_router
            && let Some(pin) = self.config.bootstrap_relays.first()
            && let Ok(hop) = RouteHop::from_peer_spec(pin)
        {
            if !self.overlay.mesh_router_allowed(&hop.hop_pk) {
                "policy_blocked"
            } else if upstreams.iter().any(|peer| peer.hop_pk == hop.hop_pk) {
                "connected"
            } else {
                "awaiting_upstream"
            }
        } else {
            "none"
        };
        let mut probes = stream::iter(upstreams)
            .map(|hop| {
                let own = &own;
                async move {
                    let status = self.overlay.relay_forward_status(&hop, own, false).await;
                    json!({"address": hop.addr, "fingerprint": fingerprint(&hop.hop_pk),
                        "connected": true, "direction": "outgoing", "return_status": status})
                }
            })
            .buffered(MAX_SAFETY_RELAY_CHECKS);
        while let Some(link) = probes.next().await {
            links.push(link);
        }
        let directory_connections = match &directory {
            Some(list) => self.directory_connections(list).await,
            None => serde_json::Value::Null,
        };
        Ok(json!({
            "links": links,
            "activity": self.overlay.router_activity().await,
            "upstream_retry": upstream_retry,
            "directory_status": directory.map(|d| d.status),
            "directory_connections": directory_connections,
            "outgoing_connected": outgoing_connected,
            "incoming_observed": !live.is_empty(),
        }))
    }

    pub(crate) async fn router_drain(
        self: &Arc<Self>,
        update: Option<bool>,
    ) -> Result<serde_json::Value> {
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden("draining requires a router".into()));
        }
        let core = Arc::clone(self);
        let (draining, paused, pending, usage) = tokio::task::spawn_blocking(move || {
            // Do not let a replica slip between the persisted decision and
            // the gate used by new uploads. Existing stages can still finish.
            let mut staging = core.replica_staging.lock().map_err(|_| DaemonError::Io)?;
            if let Some(enabled) = update
                && enabled != core.overlay.router_draining()
            {
                core.blockstore.set_router_draining(enabled)?;
                staging.set_draining(enabled);
                core.overlay.set_router_draining(enabled);
            }
            staging.expire(Instant::now());
            Ok::<_, DaemonError>((
                core.overlay.router_draining(),
                staging.uploads_paused(),
                staging.pending_uploads(),
                core.blockstore.relay_storage_usage(unix_ms())?,
            ))
        })
        .await
        .map_err(|_| DaemonError::Io)??;
        let forwards = self.overlay.active_forwards();
        let (mail, _, _) = self.overlay.mailbox_counts().await;
        Ok(json!({
            "draining": draining,
            "active_forwards": forwards,
            "pending_uploads": pending,
            "mailbox_pending": mail,
            "uploads_paused": paused,
            "drained": draining && pending == 0 && forwards == 0 && mail == 0,
            "hosted_media_copies": usage.active_copies + usage.expired_copies,
            "hosted_media_bytes": usage.active_bytes + usage.expired_bytes,
        }))
    }

    pub(crate) async fn withdraw_router_media(
        self: &Arc<Self>,
        consent: bool,
    ) -> Result<serde_json::Value> {
        if !consent {
            return Err(DaemonError::ConsentRequired);
        }
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "withdrawal requires a router".into(),
            ));
        }
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut staging = core.replica_staging.lock().map_err(|_| DaemonError::Io)?;
            staging.expire(Instant::now());
            if !core.overlay.router_draining() || staging.pending_uploads() != 0 {
                return Err(DaemonError::Conflict(
                    "start draining and wait for pending uploads to finish".into(),
                ));
            }
            let removed = core.blockstore.withdraw_router_replicas()?;
            let usage = core.blockstore.relay_storage_usage(unix_ms())?;
            Ok(json!({
                "replicas_removed": removed.replicas_removed,
                "ciphertext_bytes_freed": removed.ciphertext_bytes_freed,
                "remaining_copies": usage.active_copies + usage.expired_copies,
            }))
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }

    pub(crate) async fn relay_upload_policy(
        self: &Arc<Self>,
        update: Option<bool>,
    ) -> Result<bool> {
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "upload control requires relay mode".into(),
            ));
        }
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            // Serialize the durable policy and in-memory policy with upload admission.
            let mut staging = core.replica_staging.lock().map_err(|_| DaemonError::Io)?;
            if update.is_some() && core.overlay.router_draining() {
                return Err(DaemonError::Conflict(
                    "cancel the router drain first".into(),
                ));
            }
            if let Some(paused) = update
                && paused != staging.local_pause()
            {
                core.blockstore.set_relay_uploads_paused(paused)?;
                staging.set_uploads_paused(paused);
            }
            Ok(staging.uploads_paused())
        })
        .await
        .map_err(|_| DaemonError::Io)?
    }

    pub(crate) async fn reclaim_expired_relay(
        self: &Arc<Self>,
        consent: bool,
    ) -> Result<ReclaimedRelayStorage> {
        if !consent {
            return Err(DaemonError::ConsentRequired);
        }
        if !self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "relay cleanup requires relay mode".into(),
            ));
        }
        let core = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            core.blockstore.prune_expired_opaque_replicas(unix_ms())
        })
        .await
        .map_err(|_| DaemonError::Io)?
        .map_err(DaemonError::from)
    }

    // -------------------------------------------------------------------------
    // Account and Vault
    // -------------------------------------------------------------------------

    #[allow(clippy::too_many_lines)]
    pub(crate) async fn create_account(
        &self,
        req: CreateAccountRequest,
    ) -> Result<AccountActivationResponse> {
        let alias = sanitize_alias(&req.alias)?;
        if req.passphrase.is_empty() {
            return Err(DaemonError::InvalidInput(
                "passphrase must not be empty".to_string(),
            ));
        }
        let requested_home = match req.home_domain.as_deref().map(str::trim) {
            Some(raw) if !raw.is_empty() => Some(normalize_relay_endpoint(raw)?),
            _ => None,
        };
        if requested_home
            .as_ref()
            .is_some_and(|(addr, _)| !self.config.peer_spec_allowed(addr))
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let transition = self.start_vault_activation().await?;
        if self.unlocked.lock().await.is_some() {
            return Err(DaemonError::VaultAlreadyExists);
        }
        match self.vault_status() {
            VaultStatus::Found => return Err(DaemonError::VaultAlreadyExists),
            VaultStatus::Invalid => return Err(DaemonError::InvalidVault),
            VaultStatus::SelectionRequired | VaultStatus::RememberedUnavailable => {
                return Err(DaemonError::VaultSelectionRequired);
            }
            VaultStatus::Missing => {}
        }

        // Finish async preparation before exposing the new vault files.
        let private_route = self.initial_account_route(None).await?;
        if let Some((_, ref display_domain)) = requested_home {
            let mut home_domain = self.home_domain.lock().await;
            save_home_domain(&self.config.data_dir, display_domain)?;
            *home_domain = Some(display_domain.clone());
        }

        let media_draft_session = new_media_draft_session()?;
        let identity = IdentityKeyPair::generate()?;
        let descriptor = identity.descriptor();
        let account_id = descriptor.account_id();
        let account_id_str = account_id.to_wbg0_string();
        let identity_pk = descriptor.to_wbg0_string()?;

        let directory_cap =
            create_contact_directory(descriptor.ed25519_pk, DEFAULT_DIRECTORY_SUBKEY_COUNT)?;
        let vault = {
            let signed_prekey = SignedPreKeyPair::generate(&identity, 1)?;
            let mut initial_prekeys = vec![PreKeyRecord {
                prekey_id: signed_prekey.prekey_id(),
                kind: PreKeyKind::Signed,
                secret_bytes: signed_prekey.secret_bytes().to_vec(),
                public_bytes: signed_prekey.public_bytes().to_vec(),
                sig_bytes: signed_prekey.signature_bytes().to_vec(),
                consumed: false,
            }];
            for opk_id in 1..=INITIAL_ONE_TIME_PREKEYS {
                let opk = OneTimePreKeyPair::generate(opk_id)?;
                initial_prekeys.push(PreKeyRecord {
                    prekey_id: opk.prekey_id(),
                    kind: PreKeyKind::OneTime,
                    secret_bytes: opk.secret_bytes().to_vec(),
                    public_bytes: opk.public_bytes().to_vec(),
                    sig_bytes: Vec::new(),
                    consumed: false,
                });
            }
            let id_bundle = PersistedIdentityBundle {
                version: 1,
                identity_secret: identity.to_secret_bytes().to_vec(),
                directory_cap_token: directory_cap.encode_token()?,
                pending_invite_tokens: Vec::new(),
                active_contact_invites: Vec::new(),
                known_endpoints: BTreeMap::new(),
            };
            let account = LocalAccountRecord {
                account_id: account_id_str.clone(),
                alias: alias.clone(),
                identity_seed_or_keys_blob: encode_cbor_vec(&id_bundle)?,
                route_secret_blob: private_route.to_bytes()?,
                local_seq_floor: 1,
                created_at_ms: unix_ms(),
            };
            let vault = VaultDb::create_initialized_with_device(
                &self.config.data_dir,
                req.passphrase.as_bytes(),
                &account,
                &initial_prekeys,
                Some(&identity),
            )?;
            Arc::new(vault)
        };
        self.existing_vault_seen.store(true, Ordering::Relaxed);
        let local_device_id = vault.local_device_id(&identity)?;

        // A missing local preference disables automatic saving. It must
        // never prevent the user from opening the vault.
        let media_preference_scope = vault.media_preference_scope().ok();
        let device_privacy = crate::types::DevicePrivacy::load(&vault);
        let runtime = UnlockedRuntime {
            members: Arc::clone(&self.members),
            local_device_id,
            media_preference_scope,
            vault,
            session_lifetime: watch::channel(()).0,
            discord_archives_changed: watch::channel(()).0,
            account_id,
            account_id_str: account_id_str.clone(),
            alias: alias.clone(),
            identity,
            descriptor,
            directory_cap,
            private_route,
            pending_invites: HashMap::new(),
            initial_dm_sends: HashMap::new(),
            delivery_paths: DeliveryPaths::default(),
            relay_read_groups: BTreeMap::new(),
            mobile_mail_disk_full: false,
            dm_alerts_revision: 0,
            dm_blocks_revision: 0,
            relay_copy_goals_revision: 0,
            relay_placements_revision: 0,
            upload_policy_revision: 0,
            draft_audiences: HashMap::new(),
            known_endpoints: BTreeMap::new(),
            active_calls: BTreeMap::new(),
            joined_calls: BTreeSet::new(),
            call_tx_seq: HashMap::new(),
            call_rx_seq: HashMap::new(),
            local_room_keys: HashMap::new(),
            direct_calls: HashMap::new(),
            group_calls: HashMap::new(),
            channel_watches: Default::default(),
            last_synced_history_cid: HashMap::new(),
            media_chunks: MediaChunkCache::default(),
            media_sources: media_fetch::SourceHealth::default(),
            media_seeds: MediaSeeds::default(),
            media_draft_session,
            recent_commons_copies: VecDeque::new(),
        };

        self.install_unlocked_runtime(runtime).await;
        let vault_lock_generation = *self.vault_lock_generation.borrow();
        drop(transition);
        self.inbound_replay_notify.notify_one();
        self.relay_repair_notify.notify_one();

        // Relay setup may outlast a local Lock request. It cannot install vault state.
        if let Some((dial_addr, _)) = requested_home {
            let _ = tokio::time::timeout(
                Duration::from_secs(4),
                self.connect_peer_inner(&dial_addr, Some(true), RelayChoice::Primary),
            )
            .await;
        }
        self.ensure_configured_relays_connected(false).await;
        let _ = self.publish_local_directory_record().await;
        let _ = self.publish_local_handle_claims().await;

        let home_domain = self.home_domain.lock().await.clone();
        let address = home_domain
            .as_deref()
            .filter(|_| self.config.publish_public_handles)
            .map(|dom| format_canonical_handle(&alias, dom));

        Ok(AccountActivationResponse {
            account: AccountSummary {
                account_id: account_id_str,
                local_device_id: Some(hex::encode(local_device_id)),
                alias,
                identity_pk,
                media_preference_scope: media_preference_scope.map(hex::encode),
                device_privacy: Some(device_privacy),
                address,
            },
            vault_lock_generation,
        })
    }

    /// Verify only the current session. Never activate a vault, pair a new
    /// browser, refresh routes or replace an in-progress call.
    pub(crate) async fn check_open_passphrase(
        &self,
        req: PassphraseRequest,
        paired_generation: Option<u64>,
    ) -> Result<()> {
        // Serialize memory-intensive derivations with unlock. Do not queue
        // a second passphrase or let a cancelled request outlive Lock.
        let transition = Arc::clone(&self.account_transition)
            .try_lock_owned()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        let (vault, session) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if paired_generation.is_some_and(|g| g != *self.vault_lock_generation.borrow()) {
                return Err(DaemonError::VaultLocked);
            }
            if req.passphrase.is_empty() {
                return Err(DaemonError::InvalidPassphrase);
            }
            (Arc::clone(&rt.vault), rt.session_lifetime.subscribe())
        };
        let checked = tokio::task::spawn_blocking(move || {
            let checked = vault.verify_passphrase(req.passphrase.as_bytes());
            drop(req);
            drop(vault);
            drop(transition);
            checked
        })
        .await
        .map_err(|_| DaemonError::Io)?;
        require_vault_session(&session)?;
        Ok(checked?)
    }

    pub(crate) async fn unlock_account(
        &self,
        req: PassphraseRequest,
    ) -> Result<AccountActivationResponse> {
        if self.config.requires_explicit_vault() {
            return Err(DaemonError::VaultSelectionRequired);
        }
        if req.passphrase.is_empty() {
            return Err(DaemonError::InvalidPassphrase);
        }
        let transition = self.start_vault_activation().await?;
        let active_vault = self
            .unlocked
            .lock()
            .await
            .as_ref()
            .map(|runtime| Arc::clone(&runtime.vault));
        if let Some(vault) = active_vault {
            vault.verify_passphrase(req.passphrase.as_bytes())?;
            let home_domain = self.home_domain.lock().await.clone();
            let runtime = self.unlocked.lock().await;
            let account = runtime
                .as_ref()
                .ok_or(DaemonError::VaultLocked)?
                .account_summary(home_domain.as_deref(), self.config.publish_public_handles)?;
            return Ok(AccountActivationResponse {
                account,
                vault_lock_generation: *self.vault_lock_generation.borrow(),
            });
        }
        let vault = VaultDb::open_existing(&self.config.data_dir, req.passphrase.as_bytes())
            .map_err(|error| match error {
                VaultError::CorruptVault(_) => DaemonError::InvalidVault,
                other => other.into(),
            })?;
        self.existing_vault_seen.store(true, Ordering::Relaxed);
        let vault = Arc::new(vault);
        let account = self.activate_unlocked_vault(vault).await?;
        let vault_lock_generation = *self.vault_lock_generation.borrow();
        drop(transition);
        self.inbound_replay_notify.notify_one();
        self.relay_repair_notify.notify_one();
        self.outbox_notify.notify_one();
        self.schedule_directory_publication(true);
        self.sync_notify.notify_one();
        Ok(AccountActivationResponse {
            account,
            vault_lock_generation,
        })
    }

    pub(crate) async fn lock_account(&self) -> LockAccountResponse {
        let _transition = self.account_transition.lock().await;
        self.lock_active_vault().await
    }

    pub(crate) async fn lock_account_for_browser(
        &self,
        generation: u64,
    ) -> Result<LockAccountResponse> {
        let _transition = self.account_transition.lock().await;
        if generation != *self.vault_lock_generation.borrow() {
            return Err(DaemonError::VaultLocked);
        }
        Ok(self.lock_active_vault().await)
    }

    async fn lock_active_vault(&self) -> LockAccountResponse {
        let mut guard = self.unlocked.lock().await;
        self.set_unlocked_vault_mirror(None);
        if guard.take().is_some() {
            self.clear_forwarding_history().await;
            self.vault_lock_generation
                .send_modify(|generation| *generation = generation.saturating_add(1));
        }
        LockAccountResponse {
            locked: true,
            vault_lock_generation: *self.vault_lock_generation.borrow(),
        }
    }

    async fn start_vault_activation(&self) -> Result<MutexGuard<'_, ()>> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "chat accounts belong in the desktop or headless client".into(),
            ));
        }
        let guard = self.account_transition.lock().await;
        if *self.shutdown_tx.borrow() {
            return Err(DaemonError::VaultLocked);
        }
        Ok(guard)
    }

    async fn activate_unlocked_vault(&self, vault: Arc<VaultDb>) -> Result<AccountSummary> {
        let media_draft_session = new_media_draft_session()?;
        let local = vault
            .get_local_account()?
            .ok_or(DaemonError::VaultNotInitialized)?;

        let (parsed_bundle, identity) =
            checked_identity(&local.account_id, &local.identity_seed_or_keys_blob)?;
        let local_device_id = vault.local_device_id(&identity).map_err(|err| match err {
            VaultError::CorruptVault(_) => DaemonError::InvalidVault,
            other => other.into(),
        })?;
        let descriptor = identity.descriptor();
        let account_id = descriptor.account_id();
        let account_id_str = account_id.to_wbg0_string();
        let identity_pk = descriptor.to_wbg0_string()?;

        // Finish overdue local removals before exposing history or waking
        // delivery workers. Backup inspection alone must never run this sweep.
        let now_ms = unix_ms();
        while !vault
            .expire_local_dms(now_ms, saved_media_handle)?
            .is_empty()
        {
            tokio::task::yield_now().await;
        }

        let directory_cap = if parsed_bundle.directory_cap_token.is_empty() {
            create_contact_directory(descriptor.ed25519_pk, DEFAULT_DIRECTORY_SUBKEY_COUNT)?
        } else {
            RecordCapability::decode_token(&parsed_bundle.directory_cap_token)?
        };

        let mut pending_invites = HashMap::new();
        for pending in &parsed_bundle.active_contact_invites {
            if let Ok(cap) = RecordCapability::decode_token(&pending.capability_token)
                && vault
                    .get_prekey(PreKeyKind::OneTime, pending.one_time_prekey_id)?
                    .is_some_and(|key| !key.consumed)
            {
                pending_invites.insert(cap.record_id.to_bytes(), pending.clone());
            }
        }

        // A relay already restored its bounded store at startup. Importing a
        // personal cache here would resurrect expired or unmetered records.
        if self.relay_dht.is_none() {
            let mut private_records = BTreeSet::new();
            for rec in vault.list_dht_records()? {
                if let Ok(schema) = DhtSchema::from_canonical_cbor(&rec.schema_cbor) {
                    // Handle checkpoints belong only to the local vault.
                    if matches!(schema, DhtSchema::FirstClaimant { .. }) {
                        continue;
                    }
                    private_records.insert(rec.record_id_hex);
                    let _ = self.dht.register_record(rec.owner_pk, schema);
                }
            }
            for sub in vault.list_all_dht_subkeys()? {
                if private_records.contains(&sub.record_id_hex)
                    && let Ok(entry) = SignedSubkey::from_cbor_bytes(&sub.signed_subkey_cbor)
                {
                    let _ = self.dht.put_subkey(entry);
                }
            }
        }

        let mut private_route = self
            .initial_account_route(Some(&local.route_secret_blob))
            .await?;
        // An offline restart must not advertise the direct listener to a
        // private group. Keep the last approved return route for queued DMs.
        if self.managed_mesh()
            && !self.network.relay_only()
            && !self.mesh_route_allowed(&account_id_str, &private_route)
            && let Ok(saved) = PrivateRoute::from_bytes(&local.route_secret_blob)
            && saved.target_pk == self.overlay.hop_public_key()
            && self.mesh_route_allowed(&account_id_str, &saved)
        {
            private_route = saved;
        }
        let _ = vault.update_local_route_secret(&private_route.to_bytes()?);
        let publish_address = self.config.publish_public_handles && !vault.handles_withdrawn()?;

        let media_preference_scope = vault.media_preference_scope().ok();
        let device_privacy = crate::types::DevicePrivacy::load(&vault);
        let runtime = UnlockedRuntime {
            members: Arc::clone(&self.members),
            local_device_id,
            media_preference_scope,
            // An unreadable preference must not block recovery. Settings
            // and automatic uploads still check the saved table directly.
            relay_read_groups: vault.relay_storage_groups().unwrap_or_default(),
            vault,
            session_lifetime: watch::channel(()).0,
            discord_archives_changed: watch::channel(()).0,
            account_id,
            account_id_str: account_id_str.clone(),
            alias: local.alias.clone(),
            identity,
            descriptor,
            directory_cap,
            private_route,
            pending_invites,
            initial_dm_sends: HashMap::new(),
            delivery_paths: DeliveryPaths::default(),
            mobile_mail_disk_full: false,
            dm_alerts_revision: 0,
            dm_blocks_revision: 0,
            relay_copy_goals_revision: 0,
            relay_placements_revision: 0,
            upload_policy_revision: 0,
            draft_audiences: HashMap::new(),
            known_endpoints: parsed_bundle.known_endpoints.clone(),
            active_calls: BTreeMap::new(),
            joined_calls: BTreeSet::new(),
            call_tx_seq: HashMap::new(),
            call_rx_seq: HashMap::new(),
            local_room_keys: HashMap::new(),
            direct_calls: HashMap::new(),
            group_calls: HashMap::new(),
            channel_watches: Default::default(),
            last_synced_history_cid: HashMap::new(),
            media_chunks: MediaChunkCache::default(),
            media_sources: media_fetch::SourceHealth::default(),
            media_seeds: MediaSeeds::default(),
            media_draft_session,
            recent_commons_copies: VecDeque::new(),
        };

        self.install_unlocked_runtime(runtime).await;

        let home_domain = self.home_domain.lock().await.clone();
        let address = home_domain
            .as_deref()
            .filter(|_| publish_address)
            .map(|dom| format_canonical_handle(&local.alias, dom));

        Ok(AccountSummary {
            account_id: account_id_str,
            local_device_id: Some(hex::encode(local_device_id)),
            alias: local.alias.clone(),
            identity_pk,
            media_preference_scope: media_preference_scope.map(hex::encode),
            device_privacy: Some(device_privacy),
            address,
        })
    }

    async fn install_unlocked_runtime(&self, runtime: UnlockedRuntime) {
        let mut guard = self.unlocked.lock().await;
        self.set_unlocked_vault_mirror(Some(Arc::clone(&runtime.vault)));
        *guard = Some(runtime);
        drop(guard);
        self.offline_saves.wake.notify_one();
        self.check_local_enrollment().await;
        self.network.wake.notify_one();
    }

    pub(crate) fn save_runtime_bundle(rt: &UnlockedRuntime) -> Result<()> {
        let bundle = PersistedIdentityBundle {
            version: 1,
            identity_secret: rt.identity.to_secret_bytes().to_vec(),
            directory_cap_token: rt.directory_cap.encode_token()?,
            pending_invite_tokens: Vec::new(),
            active_contact_invites: rt.pending_invites.values().cloned().collect(),
            known_endpoints: rt.known_endpoints.clone(),
        };
        let id_bytes = encode_cbor_vec(&bundle)?;
        let route_bytes = rt.private_route.to_bytes()?;
        let seq_floor = rt.vault.local_seq_floor().unwrap_or(1);
        let created_at_ms = rt
            .vault
            .get_local_account()?
            .map_or_else(unix_ms, |a| a.created_at_ms);

        rt.vault.put_local_account(&LocalAccountRecord {
            account_id: rt.account_id_str.clone(),
            alias: rt.alias.clone(),
            identity_seed_or_keys_blob: id_bytes,
            route_secret_blob: route_bytes,
            local_seq_floor: seq_floor,
            created_at_ms,
        })?;
        Ok(())
    }

    fn set_unlocked_vault_mirror(&self, vault: Option<Arc<VaultDb>>) {
        let mut guard = self
            .unlocked_vault_mirror
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = vault;
    }

    fn expire_relay_directory(&self) -> Result<()> {
        if let Some(store) = &self.relay_dht {
            store.expire_records(&self.dht)?;
        }
        Ok(())
    }

    // Hold the engine write lock through commit so a failed write is never
    // published to readers or watchers. A relay owns its directory separately
    // from any personal vault. Locked endpoints cannot promise persistence.
    fn store_dht_record(
        &self,
        record_id: OpaqueRecordId,
        owner_pk: [u8; 32],
        schema: DhtSchema,
    ) -> Result<OpaqueRecordId> {
        // Also covers descriptors returned by a peer during an unrelated fetch.
        // Clients keep handle history in their vault, outside the served DHT.
        if (self.managed_mesh() || !self.config.relay_enabled)
            && matches!(schema, DhtSchema::FirstClaimant { .. })
        {
            return Err(membership::denied());
        }
        self.expire_relay_directory()?;
        if self.overlay.router_draining() {
            // Clients re-register before withdrawing a handle or revoking an
            // invite. Confirm only an exact existing record, without creating
            // one or refreshing its expiry.
            return if self.dht.get_record_descriptor(record_id) == Some((owner_pk, schema)) {
                Ok(record_id)
            } else {
                Err(DaemonError::Conflict("router is draining".into()))
            };
        }
        let bytes = schema.to_canonical_cbor()?;
        self.dht
            .register_record_persisted(record_id, owner_pk, schema, || {
                if let Some(store) = &self.relay_dht {
                    store.put_record(record_id.as_bytes(), &owner_pk, &bytes)?;
                } else {
                    let mirror = self
                        .unlocked_vault_mirror
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let vault = mirror.as_ref().ok_or(DaemonError::VaultLocked)?;
                    vault.put_dht_record(&hex::encode(record_id.as_bytes()), &owner_pk, &bytes)?;
                }
                Ok(())
            })
    }

    fn store_dht_subkey(&self, entry: SignedSubkey) -> Result<()> {
        self.expire_relay_directory()?;
        let retry = self.dht.get_subkey(entry.record_id, entry.subkey).as_ref() == Some(&entry);
        self.dht
            .put_subkey_persisted(entry, |signed| -> Result<()> {
                let bytes = signed.to_cbor_bytes()?;
                let id = signed.record_id.as_bytes();
                if let Some(store) = &self.relay_dht {
                    store.put_subkey(id, signed.subkey, signed.seq, &bytes)?;
                } else {
                    let mirror = self
                        .unlocked_vault_mirror
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let vault = mirror.as_ref().ok_or(DaemonError::VaultLocked)?;
                    let key = hex::encode(id);
                    // Invitation revocation can have committed the same signed
                    // entry inside the vault transaction that retired its prekey.
                    if let Err(error) =
                        vault.put_dht_subkey(&key, signed.subkey, signed.seq, &bytes)
                    {
                        if !matches!(error, VaultError::StaleDhtSubkey { .. })
                            || !vault
                                .get_dht_subkey(&key, signed.subkey)?
                                .is_some_and(|row| {
                                    row.seq == signed.seq && row.signed_subkey_cbor == bytes
                                })
                        {
                            return Err(error.into());
                        }
                    }
                }
                Ok(())
            })?;
        if !retry {
            self.sync_notify.notify_one();
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Peers, Blind Relays & Multi-Hop Onion Routes
    // -------------------------------------------------------------------------

    pub(crate) fn candidate_bootstrap_relays(&self) -> Vec<String> {
        let mut out = Vec::new();
        for item in &self.config.bootstrap_relays {
            let trimmed = item.trim();
            if !trimmed.is_empty() && !trimmed.contains('?') && !out.iter().any(|x| x == trimmed) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    async fn ensure_configured_relays_connected(&self, restore_standbys: bool) {
        if self.config.relay_enabled || self.network.offline() {
            return;
        }
        let relay_available = !self.client_routers().await.is_empty();
        if relay_available && !restore_standbys {
            return;
        }
        let Ok(mut retries) = self.automatic_retries.try_lock() else {
            return;
        };
        let configured = self.candidate_bootstrap_relays();
        let saved_session = self.saved_relay_reconnect_session().await;
        let can_use_saved = saved_session.is_some();
        if configured.is_empty() && !can_use_saved {
            return;
        }
        let Ok(saved) = read_saved_relays(&self.config.data_dir) else {
            return;
        };
        let mut candidates = Vec::new();
        for spec in configured {
            let Ok((normalized, _)) = normalize_relay_endpoint(&spec) else {
                continue;
            };
            let Ok((addr, key)) = parse_peer_spec(&normalized) else {
                continue;
            };
            if saved_relay_at(&saved, &addr).is_some() {
                if can_use_saved && let Ok(spec) = relay_spec_with_saved_key(&addr, &saved) {
                    candidates.push((spec.into_owned(), true));
                }
            } else if !relay_available || key.is_some() {
                // A late pinned standby is still wanted after the first route
                // comes up. Bare bootstrap hosts are only for cold starts.
                candidates.push((normalized, false));
            }
        }
        if can_use_saved {
            candidates.extend(saved.into_iter().map(|spec| (spec, true)));
        }
        retries.retain(candidates.iter().map(|(spec, _)| spec.as_str()));
        let mut attempted = BTreeSet::new();
        let known = self.overlay.peers().await;
        let mut candidates: Vec<_> = candidates
            .into_iter()
            .filter_map(|(spec, from_saved)| {
                if !self.config.peer_spec_allowed(&spec) || !retries.ready(&spec) {
                    return None;
                }
                let (addr, key) = parse_peer_spec(&spec).ok()?;
                // The original tunnel owns reconnection and keeps its pinned relay key.
                if known.iter().any(|peer| {
                    peer.relay_capable && (peer.addr == addr || key == Some(peer.hop_x25519_pk))
                }) || !attempted.insert(spec.clone())
                {
                    return None;
                }
                Some((addr, key, spec, from_saved))
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        // Stop starting new dials once a cold start has a usable route. A later
        // maintenance round can fill in pinned standbys while that route is live.
        let mut attempts = FuturesUnordered::new();
        let mut pending = BTreeMap::new();
        let mut connected = false;
        loop {
            while (relay_available || !connected) && attempts.len() < MAX_STARTUP_RELAY_ATTEMPTS {
                // Alternate specs for the same endpoint or key must negotiate in order.
                let Some(index) = candidates.iter().position(|(addr, key, _, _)| {
                    !pending.contains_key(addr)
                        && (key.is_none() || !pending.values().any(|active_key| active_key == key))
                }) else {
                    break;
                };
                let (addr, key, spec, from_saved) = candidates.remove(index);
                pending.insert(addr.clone(), key);
                let session = saved_session.as_ref();
                attempts.push(async move {
                    let result = self.dial_automatic_relay(&spec, from_saved, session).await;
                    (addr, spec, result.is_ok())
                });
            }
            let Some((addr, spec, succeeded)) = attempts.next().await else {
                break;
            };
            retries.record(spec, succeeded);
            let key = pending.remove(&addr).flatten();
            if succeeded {
                connected = true;
                candidates.retain(|(other_addr, other_key, _, _)| {
                    *other_addr != addr && (key.is_none() || *other_key != key)
                });
            }
        }
    }

    async fn dial_automatic_relay(
        &self,
        spec: &str,
        from_saved: bool,
        session: Option<&watch::Receiver<()>>,
    ) -> Result<PeerEntry> {
        // Recheck the operator's current pin immediately before each handshake.
        let _pins = self.relay_pins.read().await;
        let saved = read_saved_relays(&self.config.data_dir)?;
        self.dial_automatic_relay_with_pins(spec, &saved, from_saved, session)
            .await
    }

    async fn dial_automatic_relay_with_pins(
        &self,
        spec: &str,
        saved: &[String],
        from_saved: bool,
        session: Option<&watch::Receiver<()>>,
    ) -> Result<PeerEntry> {
        if self.network.offline() || !self.config.peer_spec_allowed(spec) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let (addr, _) = parse_peer_spec(spec)?;
        let pinned = saved_relay_at(saved, &addr).is_some();
        if from_saved && !pinned {
            return Err(DaemonError::RelayKeyMismatch);
        }
        let spec = relay_spec_with_saved_key(spec, saved)?;
        if self.network.relay_only() && !self.is_explicitly_pinned_remote_relay(&spec, saved) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        crate::mesh_access::check(&self.overlay, parse_peer_spec(&spec)?.1.as_ref())?;
        if pinned {
            let session = session.ok_or(DaemonError::VaultLocked)?;
            require_vault_session(session)?;
            return self
                .overlay
                .connect_saved_relay_checked(&spec, |_| require_vault_session(session))
                .await;
        }
        // The operator may also have supplied the exact key and endpoint at
        // launch. Preserve that pin on the client tunnel. A bare hostname or
        // a key learned through a different peer cannot enter this branch.
        if !self.config.relay_enabled && self.is_explicitly_pinned_remote_relay(&spec, &[]) {
            return self
                .overlay
                .connect_saved_relay_checked(&spec, |_| Ok(()))
                .await;
        }
        // Recheck hints under the pin lock. A concurrent Forget must not
        // turn a saved-key reconnect into admission by gossip or invitation.
        if self.config.allow_pinned_remote_relays
            && !cfg!(feature = "experimental-remote")
            && !self.is_explicitly_pinned_remote_relay(&spec, saved)
            && !self.candidate_bootstrap_relays().iter().any(|raw| {
                normalize_relay_endpoint(raw).is_ok_and(|(configured, _)| configured == spec)
            })
        {
            return Err(DaemonError::RelayKeyMismatch);
        }
        Ok(if spec.contains('#') {
            self.overlay.connect_discovered_relay(&spec).await?
        } else {
            self.overlay.connect_relay(&spec).await?
        })
    }

    async fn saved_relay_reconnect_session(&self) -> Option<watch::Receiver<()>> {
        if self.config.reconnect_saved_relays {
            self.vault_session().await.ok()
        } else {
            None
        }
    }

    pub(crate) async fn active_relay_hints(&self) -> Vec<String> {
        let preferred_addr = self.primary_relay_addr.lock().await.clone();
        let mut peers = self.client_routers().await;
        if let Some(ref pref) = preferred_addr {
            peers.sort_by_key(|p| usize::from(p.addr != *pref));
        }
        peers.iter().map(RouteHop::to_peer_spec).collect()
    }

    pub(crate) async fn connect_relay_hints(&self, hints: &[String]) {
        if self.managed_mesh() {
            return;
        }
        if hints.is_empty() || self.config.relay_enabled || !self.config.automatic_relay_discovery {
            return;
        }
        let connected = self.overlay.available_peers().await;
        let known = self.overlay.peers().await;
        let session = self.saved_relay_reconnect_session().await;
        for hint in hints.iter().take(MAX_NEW_RELAYS_PER_DISCOVERY) {
            let Ok((spec, _)) = normalize_relay_endpoint(hint) else {
                continue;
            };
            let Ok((hint_addr, Some(hint_pk))) = parse_peer_spec(&spec) else {
                continue;
            };
            if connected
                .iter()
                .any(|peer| peer.relay_capable && peer.hop_x25519_pk == hint_pk)
            {
                return;
            }
            if known
                .iter()
                .any(|peer| peer.addr == hint_addr || peer.hop_x25519_pk == hint_pk)
            {
                continue;
            }
            if let Ok(peer) = self
                .dial_automatic_relay(&spec, false, session.as_ref())
                .await
                && self
                    .finish_peer_connection(peer, Some(true), false)
                    .await
                    .is_ok()
            {
                return;
            }
        }
    }

    pub(crate) async fn connect_verified_route_relay(&self, hop: &RouteHop) -> bool {
        if self.managed_mesh()
            || !self.config.reconnect_saved_relays
            || !self.config.automatic_relay_discovery
            || self.config.relay_enabled
        {
            return false;
        }
        // Only a signed numeric relay endpoint is eligible for a route-sourced dial.
        let Ok(address) = hop.addr.parse() else {
            return false;
        };
        if !wbg_overlay::node::is_relay_advertise_addr(address)
            || (!self.config.allows_remote_overlay() && !is_loopback_peer_spec(&hop.addr))
            || hop.hop_pk == self.overlay.hop_public_key()
            || hop.addr == self.overlay.listen_addr_string()
        {
            return false;
        }
        let session = self.saved_relay_reconnect_session().await;
        let Ok(_pins) = self.relay_pins.try_read() else {
            return false;
        };
        if self.overlay.relay_peers().await.contains(hop) {
            return true;
        }
        // A known peer already has a tunnel owner or an explicitly negotiated key.
        if self
            .overlay
            .peers()
            .await
            .iter()
            .any(|peer| peer.addr == hop.addr || peer.hop_x25519_pk == hop.hop_pk)
        {
            return false;
        }
        let advertised = NodePublicDescriptor {
            hop_x25519_pk: hop.hop_pk,
            relay_capable: true,
        }
        .format_peer_spec(&hop.addr);
        let Ok(saved) = read_saved_relays(&self.config.data_dir) else {
            return false;
        };
        if !cfg!(feature = "experimental-remote")
            && (self.config.allow_pinned_remote_relays || !is_loopback_peer_spec(&hop.addr))
            && !self.is_explicitly_pinned_remote_relay(&advertised, &saved)
        {
            return false;
        }
        self.dial_automatic_relay_with_pins(&advertised, &saved, false, session.as_ref())
            .await
            .is_ok_and(|peer| peer.to_route_hop() == *hop)
    }

    pub(crate) async fn discover_and_connect_mesh_relays(&self, force: bool) -> usize {
        if self.overlay.mesh_restricted() {
            return 0;
        }
        if !self.config.automatic_relay_discovery || (self.config.relay_enabled && !force) {
            return 0;
        }
        let mut discovery = if force {
            self.mesh_retries.lock().await
        } else if let Ok(guard) = self.mesh_retries.try_lock() {
            guard
        } else {
            return 0;
        };
        let now = Instant::now();
        if !force
            && let Some(prev) = discovery.last_scan
            && now.duration_since(prev) < Duration::from_secs(2)
        {
            return 0;
        }
        if self.overlay.available_peers().await.is_empty() {
            return 0;
        }
        discovery.last_scan = Some(now);

        let specs = self.overlay.discover_mesh_relays().await;
        discovery.retain(specs.iter().map(String::as_str));
        if specs.is_empty() {
            return 0;
        }

        let existing = self.overlay.peers().await;
        let self_pk = self.overlay.hop_public_key();
        let self_addr = self.overlay.listen_addr_string();
        let session = self.saved_relay_reconnect_session().await;
        let pins_guard = self.relay_pins.read().await;
        let Ok(saved) = read_saved_relays(&self.config.data_dir) else {
            return 0;
        };
        let candidates = specs.into_iter().filter(|spec| {
            (force || discovery.ready(spec))
                && (cfg!(feature = "experimental-remote")
                    || (!self.config.allow_pinned_remote_relays && is_loopback_peer_spec(spec))
                    || (self.config.allow_pinned_remote_relays
                        && self.is_explicitly_pinned_remote_relay(spec, &saved)))
                && parse_peer_spec(spec).is_ok_and(|(addr, pin)| {
                    pin.is_some_and(|pk| {
                        addr != self_addr
                            && pk != self_pk
                            && (session.is_some() || saved_relay_at(&saved, &addr).is_none())
                            && !existing
                                .iter()
                                .any(|p| p.addr == addr || p.hop_x25519_pk == pk)
                    })
                })
        });
        let mut candidates = candidates.collect::<Vec<_>>().into_iter();
        let mut attempts = FuturesUnordered::new();
        let mut newly_connected = 0;
        loop {
            while newly_connected + attempts.len() < MAX_NEW_RELAYS_PER_DISCOVERY {
                let Some(spec) = candidates.next() else {
                    break;
                };
                let saved = &saved;
                let session = session.as_ref();
                attempts.push(async move {
                    let result = self
                        .dial_automatic_relay_with_pins(&spec, saved, false, session)
                        .await;
                    (spec, result.is_ok())
                });
            }
            let Some((spec, succeeded)) = attempts.next().await else {
                break;
            };
            discovery.record(spec, succeeded);
            if succeeded {
                newly_connected += 1;
            }
        }
        drop(pins_guard);
        drop(discovery);

        if newly_connected > 0 {
            let _ = self.replicate_all_local_dht_to_peers().await;
            self.emit_peer_status().await;
        }

        newly_connected
    }

    async fn reconcile_primary_relay(&self, preferred: Option<&str>, rebind: bool) -> Result<bool> {
        let mut primary = self.primary_relay_addr.lock().await;
        let available = self.client_routers().await;
        let next = preferred
            .and_then(|addr| available.iter().find(|hop| hop.addr == addr))
            .or_else(|| {
                primary
                    .as_deref()
                    .and_then(|addr| available.iter().find(|hop| hop.addr == addr))
            })
            .or_else(|| available.first());
        // A standby rebind must not rotate a working primary's route ID.
        if rebind
            && preferred.is_none()
            && let Some(hop) = next
            && primary.as_ref() == Some(&hop.addr)
        {
            let registered = self.unlocked.lock().await.as_ref().and_then(|rt| {
                let route = &rt.private_route;
                (route.hops.first() == Some(hop)
                    && route.target_pk == self.overlay.hop_public_key()
                    && crate::dm_route::is_relay_tunnel_route(
                        route,
                        self.config.allows_remote_overlay(),
                    ))
                .then_some(route.route_id)
            });
            if let Some(id) = registered
                && self.overlay.has_local_route_id(&id).await
            {
                return Ok(false);
            }
        }
        self.update_primary_relay(&mut primary, next, rebind).await
    }

    async fn update_primary_relay(
        &self,
        primary: &mut Option<String>,
        next: Option<&RouteHop>,
        rebind: bool,
    ) -> Result<bool> {
        let next_addr = next.map(|hop| hop.addr.as_str());
        let changed = primary.as_deref() != next_addr;
        if changed || rebind {
            let safety = if let Some(hop) = next {
                let route = self
                    .overlay
                    .allocate_private_route(vec![hop.clone()])
                    .await?;
                self.require_private_tunnel(&route)?;
                let mut runtime = self.unlocked.lock().await;
                if let Some(rt) = runtime.as_mut() {
                    rt.private_route = route;
                    let _ = Self::save_runtime_bundle(rt);
                }
                Some(SafetyRoute::new(vec![hop.clone()]))
            } else {
                // An existing route can still be useful to contacts with an offline relay
                // mailbox. Do not publish the direct listener as automatic fallback.
                None
            };
            self.overlay.set_default_safety_route(safety).await;
            *primary = next_addr.map(str::to_owned);
        }
        Ok(changed)
    }

    /// Prefer two linked routers. For DM traffic a signed transit list may
    /// authorize an intermediate router between the safety and entry relays.
    /// Only use a single entry relay when the sender's privacy policy permits it.
    pub(crate) async fn send_route_message(
        &self,
        dest: &PrivateRoute,
        message: AppMessage,
    ) -> Result<()> {
        self.send_route_message_report(dest, message)
            .await
            .map(|_| ())
    }

    /// A successful send can include an optional mailbox confirmation.
    pub(crate) async fn send_route_message_report(
        &self,
        dest: &PrivateRoute,
        message: AppMessage,
    ) -> Result<bool> {
        self.send_route_message_report_for(dest, message, None)
            .await
    }

    fn space_push(message: &AppMessage) -> bool {
        matches!(
            message,
            AppMessage::SpaceInviteFrame { .. }
                | AppMessage::ChannelSenderKeyFrame { .. }
                | AppMessage::ChannelWatch { .. }
        ) || matches!(message,
                AppMessage::ReactionFrame { scope_kind, .. }
                | AppMessage::DeleteTombstoneFrame { scope_kind, .. } if scope_kind == "channel")
    }

    async fn check_route_recipient(
        &self,
        recipient: Option<(&VaultDb, &str)>,
        message: &AppMessage,
        entry_id: Option<&str>,
    ) -> Result<()> {
        if Self::space_push(message) {
            if let Some((vault, peer)) = recipient
                && self
                    .space_push_is_current(vault, Some(peer), message)
                    .await?
            {
                return Ok(());
            }
            return Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized));
        }
        if let Some((vault, peer)) = recipient {
            if vault.dm_blocked(peer)? {
                return Err(DaemonError::DmContactBlocked);
            }
            if let AppMessage::DmRatchetFrame { msg_id, .. }
            | AppMessage::ReactionFrame { msg_id, .. } = message
                && vault.dm_handoff_cancelled(msg_id, entry_id, peer, unix_ms())?
            {
                return Err(DaemonError::Conflict("Message removed or expired.".into()));
            }
        }
        Ok(())
    }

    // Route selection may wait for other routers. Recheck the owner's
    // decision immediately before every handoff, including fallbacks.
    pub(crate) async fn send_route_message_report_for(
        &self,
        dest: &PrivateRoute,
        message: AppMessage,
        recipient: Option<(&VaultDb, &str)>,
    ) -> Result<bool> {
        self.send_route_with_journal(dest, message, recipient, None)
            .await
    }

    async fn send_route_with_journal(
        &self,
        dest: &PrivateRoute,
        message: AppMessage,
        recipient: Option<(&VaultDb, &str)>,
        entry_id: Option<&str>,
    ) -> Result<bool> {
        self.send_route_attempt(dest, message, recipient, entry_id, 0)
            .await
    }

    pub(crate) fn dm_alternates_allowed(&self) -> bool {
        !self.network.offline() && !self.network.strict() && !self.managed_mesh()
    }

    // Reuse the recipient's terminal and route ID. Only a signed announcement
    // and an independently pinned, live session can authorize a second entry.
    async fn send_route_attempt(
        &self,
        dest: &PrivateRoute,
        message: AppMessage,
        recipient: Option<(&VaultDb, &str)>,
        entry_id: Option<&str>,
        attempt: u32,
    ) -> Result<bool> {
        let send_original = || {
            self.send_via_entry(
                dest,
                &message,
                recipient,
                entry_id,
                attempt,
                Ingress::Normal,
            )
        };
        let dm = match (&message, recipient) {
            (AppMessage::DmRatchetFrame { msg_id, .. }, Some((vault, peer))) => {
                Some((vault, peer, Some(msg_id)))
            }
            (AppMessage::DmReceiptAck { .. }, Some((vault, peer))) => Some((vault, peer, None)),
            _ => None,
        };
        let Some((vault, peer, msg_id)) = dm.filter(|_| {
            self.dm_alternates_allowed()
                && crate::dm_route::is_relay_tunnel_route(dest, self.config.allows_remote_overlay())
        }) else {
            return send_original().await;
        };
        let approved = self.verified_dm_alternates(vault, peer, dest).await;
        if approved.is_empty() {
            return send_original().await;
        }
        let routers = self.client_routers().await;
        let live = self.live_dm_relay_keys(&routers).await;
        let mut paths = vec![dest.clone()];
        for key in approved {
            if !live.contains(&key) || key == dest.target_pk || key == self.overlay.hop_public_key()
            {
                continue;
            }
            if let Some(hop) = routers.iter().find(|h| h.hop_pk == key) {
                let mut path = dest.clone();
                path.hops[0] = hop.clone();
                paths.push(path);
            }
        }
        if paths.len() == 1 {
            return send_original().await;
        }
        let preferred = self
            .unlocked
            .lock()
            .await
            .as_ref()
            .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
            .and_then(|rt| rt.delivery_paths.preferred(peer, Instant::now()));
        if let Some(key) = preferred {
            paths.sort_by_key(|path| path.hops[0].hop_pk != key);
        }
        let entries = [paths[0].hops[0].hop_pk, paths[1].hops[0].hop_pk];
        let separate = self.network.separate_ingress(&live, entries).await;
        let offset = attempt as usize % paths.len();
        paths.rotate_left(offset);
        let mut result = None;
        // Check both entries before a direct fallback. After an unconfirmed
        // send the retry must be able to bypass a silent forwarding path.
        let prefer_forwarding = live.len() > 2 && attempt == 0;
        let mut sent_to = [false; 2];
        for round in 0..if prefer_forwarding { 4 } else { 2 } {
            let index = round % 2;
            if sent_to[index] {
                continue;
            }
            let path = &paths[index];
            let key = path.hops[0].hop_pk;
            let ingress = if live.len() <= 2 || round >= 2 {
                Ingress::Independent
            } else {
                Ingress::Forward {
                    preferred: separate.and_then(|mut pair| {
                        pair.swap(0, entries.iter().position(|k| *k == key)?);
                        Some(pair)
                    }),
                    required: prefer_forwarding,
                }
            };
            if let Some(id) = msg_id {
                // A mailbox proof only suppresses repeated stores briefly.
                // It cannot complete the outbox or suppress another entry.
                if attempt > 0
                    && vault.has_recent_dm_router_storage_ack(
                        id,
                        &key,
                        unix_ms().saturating_sub(MAILBOX_COPY_COOLDOWN_MS),
                    )?
                {
                    result = Some(Ok(true));
                    continue;
                }
                let mut guard = self.unlocked.lock().await;
                let rt = guard
                    .as_mut()
                    .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
                    .ok_or(DaemonError::VaultLocked)?;
                if let Some(entry) = entry_id.filter(|e| e.starts_with("dm:"))
                    && !vault.has_outbox_entry(entry)?
                {
                    break;
                }
                rt.delivery_paths.attempted(id, key, Instant::now());
            }
            let sent = self
                .send_via_entry(path, &message, recipient, entry_id, attempt, ingress)
                .await;
            sent_to[index] = sent.is_ok();
            match sent {
                Ok(true) => {
                    if let Some(id) = msg_id {
                        if let Some(rt) = self
                            .unlocked
                            .lock()
                            .await
                            .as_mut()
                            .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
                        {
                            rt.delivery_paths.stored(id);
                        }
                        vault.record_dm_router_storage_ack(id, &key, unix_ms())?;
                    }
                    result = Some(Ok(true));
                }
                Ok(false) if msg_id.is_some() => return Ok(matches!(result, Some(Ok(true)))),
                Ok(false) => result = Some(Ok(false)),
                Err(
                    error @ (DaemonError::DmContactBlocked
                    | DaemonError::VaultLocked
                    | DaemonError::Conflict(_)),
                ) => return Err(error),
                Err(error) if result.is_none() => result = Some(Err(error)),
                Err(_) => {}
            }
        }
        result.unwrap_or(Err(DaemonError::RemoteTransportDisabled))
    }

    async fn send_via_entry(
        &self,
        dest: &PrivateRoute,
        message: &AppMessage,
        recipient: Option<(&VaultDb, &str)>,
        entry_id: Option<&str>,
        attempt: u32,
        ingress: Ingress,
    ) -> Result<bool> {
        self.check_route_recipient(recipient, message, entry_id)
            .await?;
        if self.network.offline() || self.require_private_tunnel(dest).is_err() {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        self.check_managed_send(dest, message).await?;
        for hop in &dest.hops {
            crate::mesh_access::check(&self.overlay, Some(&hop.hop_pk))?;
        }
        let relay_hops = self.client_routers().await;
        let preferred_addr = self.primary_relay_addr.lock().await.clone();
        let self_pk = self.overlay.hop_public_key();
        let first_hop = dest.hops.first();
        let connected_entry = first_hop.is_some_and(|hop| relay_hops.contains(hop));
        let session_route = self.relay_forwarding_allowed()
            && crate::dm_route::is_relay_tunnel_route(dest, self.config.allows_remote_overlay());
        let entry = first_hop.filter(|h| {
            session_route
                || h.addr
                    .parse::<SocketAddr>()
                    .is_ok_and(wbg_overlay::node::is_relay_advertise_addr)
        });
        let target_pk = dest.target_pk;
        if self.network.saved_only() && !connected_entry {
            return Err(DaemonError::RemoteTransportDisabled);
        }

        let mut distinct_safety_hops: Vec<RouteHop> = relay_hops
            .iter()
            .filter(|r| {
                r.hop_pk != self_pk
                    && r.hop_pk != target_pk
                    && entry.is_some_and(|entry| {
                        network::forwarding_target(r, entry, session_route).is_some()
                    })
            })
            .cloned()
            .collect();

        if matches!(ingress, Ingress::Independent)
            && self.dm_alternates_allowed()
            && connected_entry
        {
            distinct_safety_hops.clear();
        } else if let Some(ref pref) = preferred_addr {
            distinct_safety_hops.sort_by_key(|h| usize::from(h.addr != *pref));
        }

        if attempt > 0 && distinct_safety_hops.len() > 1 {
            let offset = attempt as usize % distinct_safety_hops.len();
            distinct_safety_hops.rotate_left(offset);
        }
        let mut checks = MAX_SAFETY_RELAY_CHECKS;
        if let Ingress::Forward {
            preferred: Some(pair),
            required,
        } = ingress
        {
            // One ingress cannot speak for the other. Keep the ordinary fallback
            // candidate too, in case only the two recipient routers are linked.
            checks += usize::from(required);
            let ranked = if required { &pair[..] } else { &pair[..1] };
            distinct_safety_hops.sort_by_key(|hop| {
                ranked
                    .iter()
                    .position(|key| *key == hop.hop_pk)
                    .unwrap_or(ranked.len())
            });
        }
        distinct_safety_hops.truncate(checks);
        for safety_hop in &distinct_safety_hops {
            let Some(entry) = entry else { break };
            if entry.hop_pk == target_pk {
                break;
            }
            let Some(next) = self.forwarding_hop(safety_hop, entry, session_route).await else {
                continue;
            };
            // Keep the signed contact address intact. Only the safety
            // router sees the selector for its authenticated live session.
            let mut outbound = dest.clone();
            outbound.hops[0] = next;
            let safety = SafetyRoute::new(vec![safety_hop.clone()]);
            self.check_route_recipient(recipient, message, entry_id)
                .await?;
            if let Ok(stored) = self
                .overlay
                .send_message_route_report(Some(&safety), &outbound, message.clone())
                .await
            {
                self.network.degraded.store(false, Ordering::Relaxed);
                return Ok(stored);
            }
        }

        // Direct audio must be able to follow the same approved route as the call offer.
        let direct_audio = recipient.is_some()
            && matches!(message, AppMessage::VoiceCallFrame { room_id, kind, .. }
                if room_id.starts_with("dmpair:") && kind == "audio");
        if session_route
            && (direct_audio
                || matches!(
                    message,
                    AppMessage::DmRatchetFrame { .. }
                        | AppMessage::DmReceiptAck { .. }
                        | AppMessage::DmRouteUpdate { .. }
                        | AppMessage::InviteHandshake { .. }
                ))
            && let Some(safety) = self.approved_dm_transit(&distinct_safety_hops, dest).await
        {
            let mut outbound = dest.clone();
            outbound.hops[0] = dest.hops[0].router_session();
            self.check_route_recipient(recipient, message, entry_id)
                .await?;
            let stored = self
                .overlay
                .send_message_route_report(Some(&safety), &outbound, message.clone())
                .await?;
            self.network.degraded.store(false, Ordering::Relaxed);
            return Ok(stored);
        }

        if matches!(ingress, Ingress::Forward { required: true, .. })
            || matches!(message, AppMessage::DmRouteUpdate { .. })
        {
            // Never contact a new endpoint or fall back to a direct route
            // just to advertise contact metadata.
            return Err(DaemonError::RemoteTransportDisabled);
        }
        self.network.degraded.store(true, Ordering::Relaxed);
        if self.network.strict() {
            if connected_entry
                && distinct_safety_hops.is_empty()
                && let Some((vault, _)) = recipient
                && let AppMessage::DmRatchetFrame { msg_id, .. } = message
                && crate::dm_route::is_relay_tunnel_route(dest, self.config.allows_remote_overlay())
            {
                self.record_shared_router_hold(vault, msg_id).await;
            }
            return Err(OverlayError::Transport("a second forwarding relay is required").into());
        }
        // A cached route may outlive its router's authorization. Do not dial
        // a withdrawn recommendation as the direct fallback for a message.
        if (self.managed_mesh()
            || self.network.relay_only()
            || self.discovery_allowed()
            || self.config.allow_pinned_remote_relays)
            && !connected_entry
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let empty_safety = SafetyRoute::empty();
        self.check_route_recipient(recipient, message, entry_id)
            .await?;
        Ok(self
            .overlay
            .send_message_route_report(Some(&empty_safety), dest, message.clone())
            .await?)
    }

    pub(crate) fn require_private_tunnel(&self, route: &PrivateRoute) -> Result<()> {
        if self.network.relay_only()
            && !crate::dm_route::is_relay_tunnel_route(route, self.config.allows_remote_overlay())
        {
            return Err(DaemonError::RelayTunnelRequired);
        }
        Ok(())
    }

    pub(crate) async fn client_routers(&self) -> Vec<RouteHop> {
        if self.network.offline() {
            return Vec::new();
        }
        let saved = self
            .network
            .relay_only()
            .then(|| read_saved_relays(&self.config.data_dir));
        let Ok(saved) = saved.transpose() else {
            return Vec::new();
        };
        let mut permitted = Vec::new();
        let mut identities = BTreeSet::new();
        for peer in self.overlay.relay_peers().await {
            // A relay advertisement alone does not establish a return path.
            if saved.as_ref().is_none_or(|pins| {
                self.is_explicitly_pinned_remote_relay(&peer.to_peer_spec(), pins)
            }) && self.overlay.has_live_relay_tunnel(&peer).await
                && identities.insert(peer.hop_pk)
            {
                permitted.push(peer);
            }
        }
        permitted
    }

    // Opening a vault must work before the first network connection. Keep
    // a previously approved tunnel for offline queues. Otherwise use a
    // non-dialable local placeholder that cannot pass require_private_tunnel.
    async fn initial_account_route(&self, prior: Option<&[u8]>) -> Result<PrivateRoute> {
        match self.allocate_active_private_route().await {
            Err(DaemonError::RelayTunnelRequired) => {}
            result => return result,
        }
        let key = self.overlay.hop_public_key();
        if let Some(bytes) = prior
            && let Ok(saved) = PrivateRoute::from_bytes(bytes)
            && saved.target_pk == key
            && self.require_private_tunnel(&saved).is_ok()
            && self.overlay.mesh_router_allowed(&saved.hops[0].hop_pk)
            && let Ok(pins) = read_saved_relays(&self.config.data_dir)
            && self.is_explicitly_pinned_remote_relay(&saved.hops[0].to_peer_spec(), &pins)
        {
            return Ok(saved);
        }
        Ok(PrivateRoute::direct(
            wbg_overlay::format_tunnel_addr(&key),
            key,
        )?)
    }

    pub(crate) async fn allocate_active_private_route(&self) -> Result<PrivateRoute> {
        let relay_hops = self.client_routers().await;
        let preferred_addr = self.primary_relay_addr.lock().await.clone();
        let chosen = preferred_addr
            .as_deref()
            .and_then(|pref| relay_hops.iter().find(|h| h.addr == pref))
            .or_else(|| relay_hops.first())
            .cloned();
        if self.network.relay_only() && chosen.is_none() {
            return Err(DaemonError::RelayTunnelRequired);
        }
        let route = self
            .overlay
            .allocate_private_route(chosen.into_iter().collect())
            .await?;
        self.require_private_tunnel(&route)?;
        Ok(route)
    }

    pub(crate) async fn connect_peer(
        &self,
        req: ConnectPeerRequest,
    ) -> Result<ConnectPeerResponse> {
        self.connect_peer_inner(&req.addr, req.relay, RelayChoice::Primary)
            .await
    }

    pub(crate) async fn add_relay(&self, req: RelayPinRequest) -> Result<ConnectPeerResponse> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "adding a backup relay requires client mode".into(),
            ));
        }
        let session = self.vault_session().await?;
        self.connect_peer_inner(&req.peer_spec, Some(true), RelayChoice::Backup(&session))
            .await
    }

    pub(crate) async fn select_server(&self, req: SelectServerRequest) -> Result<StatusResponse> {
        let (dial_addr, display_domain) = normalize_relay_endpoint(req.domain.trim())?;
        let _ = self
            .connect_peer_inner(&dial_addr, Some(true), RelayChoice::Primary)
            .await?;
        save_home_domain(&self.config.data_dir, &display_domain)?;
        *self.home_domain.lock().await = Some(display_domain);
        self.handle_changes.send_replace(());
        let _ = self.publish_local_handle_claims().await;
        let _ = self.discover_and_connect_mesh_relays(true).await;
        Ok(self.status().await)
    }

    pub(crate) async fn save_live_relay(&self, req: RelayPinRequest) -> Result<StatusResponse> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "saving for reconnect requires client mode".into(),
            ));
        }
        let (spec, _) = normalize_relay_endpoint(req.peer_spec.trim())?;
        let (address, Some(key)) = parse_peer_spec(&spec).map_err(|_| {
            DaemonError::InvalidInput("expected the relay address and public key".into())
        })?
        else {
            return Err(DaemonError::InvalidInput(
                "expected the relay address and public key".into(),
            ));
        };
        if !self.config.peer_spec_allowed(&spec) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let session = self.vault_session().await?;
        {
            let _pins = self.relay_pins.write().await;
            let endpoint = relay_pin_address(&address);
            let peer = self
                .overlay
                .available_peers()
                .await
                .into_iter()
                .find(|peer| peer.relay_capable && relay_pin_address(&peer.addr) == endpoint)
                .ok_or_else(|| DaemonError::Conflict("relay is no longer connected".into()))?;
            if peer.hop_x25519_pk != key {
                return Err(DaemonError::RelayKeyMismatch);
            }
            let hop = peer.to_route_hop();
            let live_spec = hop.to_peer_spec();
            let _vault = self.unlocked.lock().await;
            let saved = self
                .overlay
                .keep_live_relay_checked(&hop, req.confirm_recommendation, || {
                    require_vault_session(&session)?;
                    // Recheck the signed list at promotion, even if the network
                    // worker has not yet retired a withdrawn or expired tunnel.
                    if req.confirm_recommendation
                        && (spec != live_spec || !self.recommendations().pins.contains(&live_spec))
                    {
                        return Err(DaemonError::Conflict(
                            "router recommendation changed".into(),
                        ));
                    }
                    append_saved_relay(&self.config.data_dir, &live_spec)
                })
                .await?;
            if !saved {
                return Err(DaemonError::Conflict(
                    "review the live router before saving".into(),
                ));
            }
        }
        self.emit_peer_status().await;
        Ok(self.status().await)
    }

    pub(crate) async fn forget_relay(&self, req: RelayPinRequest) -> Result<StatusResponse> {
        let session = self.vault_session().await?;
        let removed = {
            let _pins = self.relay_pins.write().await;
            let _vault = self.unlocked.lock().await;
            require_vault_session(&session)?;
            forget_saved_relay(&self.config.data_dir, &req.peer_spec)?
        };
        if removed {
            self.emit_peer_status().await;
        }
        Ok(self.status().await)
    }

    pub(crate) async fn reconnect_saved_relay(
        &self,
        req: RelayPinRequest,
    ) -> Result<StatusResponse> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "reconnecting a saved relay requires client mode".into(),
            ));
        }
        let session = self.vault_session().await?;
        let (spec, _) = normalize_relay_endpoint(req.peer_spec.trim())?;
        let (address, Some(key)) = parse_peer_spec(&spec)? else {
            return Err(DaemonError::InvalidInput(
                "expected the saved relay address and public key".into(),
            ));
        };
        if !self.config.peer_spec_allowed(&spec) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        {
            let _pins = self.relay_pins.write().await;
            require_vault_session(&session)?;
            let saved = read_saved_relays(&self.config.data_dir)?;
            let pin = saved_relay_at(&saved, &address).ok_or(DaemonError::RelayKeyMismatch)?;
            let (pinned_addr, pinned_key) = parse_peer_spec(pin)?;
            if pinned_key != Some(key) {
                return Err(DaemonError::RelayKeyMismatch);
            }
            let live = self
                .overlay
                .available_peers()
                .await
                .into_iter()
                .any(|peer| {
                    peer.relay_capable && peer.addr == pinned_addr && peer.hop_x25519_pk == key
                });
            if !live {
                self.dial_automatic_relay_with_pins(pin, &saved, true, Some(&session))
                    .await
                    .map_err(DaemonError::during_relay_setup)?;
            }
        }
        if self.reconcile_primary_relay(None, false).await? {
            self.schedule_directory_publication(false);
        }
        self.outbox_notify.notify_one();
        self.sync_notify.notify_one();
        self.emit_peer_status().await;
        Ok(self.status().await)
    }

    pub(crate) async fn prefer_connected_relay(
        &self,
        req: RelayPinRequest,
    ) -> Result<StatusResponse> {
        if self.config.relay_enabled {
            return Err(DaemonError::Forbidden(
                "selecting a primary relay requires client mode".into(),
            ));
        }
        let session = self.vault_session().await?;
        let (spec, _) = normalize_relay_endpoint(req.peer_spec.trim())?;
        let (address, Some(key)) = parse_peer_spec(&spec)? else {
            return Err(DaemonError::InvalidInput(
                "expected the connected relay address and public key".into(),
            ));
        };
        let endpoint = relay_pin_address(&address);
        let changed = {
            let _transition = self.account_transition.lock().await;
            require_vault_session(&session)?;
            // Keep the reviewed key stable against explicit tunnel replacement.
            let _pins = self.relay_pins.read().await;
            let mut primary = self.primary_relay_addr.lock().await;
            let available = self.overlay.relay_peers().await;
            let selected = available
                .iter()
                .find(|hop| hop.hop_pk == key && relay_pin_address(&hop.addr) == endpoint)
                .ok_or_else(|| DaemonError::Conflict("selected relay connection changed".into()))?;
            self.update_primary_relay(&mut primary, Some(selected), false)
                .await?
        };
        if changed {
            self.retry_outbox_after_rebind
                .store(true, Ordering::Relaxed);
            self.outbox_notify.notify_one();
            self.schedule_directory_publication(false);
            self.sync_notify.notify_one();
            self.emit_peer_status().await;
        }
        Ok(self.status().await)
    }

    pub(crate) fn is_explicitly_pinned_remote_relay(&self, spec: &str, saved: &[String]) -> bool {
        let Ok((dial_addr, _)) = normalize_relay_endpoint(spec) else {
            return false;
        };
        let Ok((addr, Some(key))) = parse_peer_spec(&dial_addr) else {
            return false;
        };
        let endpoint = relay_pin_address(&addr);
        self.config
            .bootstrap_relays
            .iter()
            .chain(saved.iter())
            .any(|pinned| {
                normalize_relay_endpoint(pinned)
                    .ok()
                    .and_then(|(norm, _)| parse_peer_spec(&norm).ok())
                    .is_some_and(|(pinned_addr, pinned_key)| {
                        pinned_key == Some(key) && relay_pin_address(&pinned_addr) == endpoint
                    })
            })
    }

    async fn connect_peer_inner(
        &self,
        raw_addr: &str,
        relay_override: Option<bool>,
        choice: RelayChoice<'_>,
    ) -> Result<ConnectPeerResponse> {
        let (dial_addr, _display_domain) = normalize_relay_endpoint(raw_addr.trim())?;
        if self.config.private_router_directory
            || self.network.offline()
            || !self.config.peer_spec_allowed(&dial_addr)
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }

        // Keep pin selection and persistence together. Release the guard
        // before publishing or running another discovery round.
        let peer_entry = {
            let _pins = self.relay_pins.write().await;
            if let RelayChoice::Backup(session) = choice {
                require_vault_session(session)?;
                if parse_peer_spec(&dial_addr)?.1.is_none() {
                    return Err(DaemonError::InvalidInput(
                        "confirm the relay fingerprint first".into(),
                    ));
                }
            }
            self.connect_with_saved_relay_key(&dial_addr, relay_override, choice)
                .await?
        };
        self.finish_peer_connection(
            peer_entry,
            relay_override,
            matches!(choice, RelayChoice::Primary),
        )
        .await
    }

    async fn finish_peer_connection(
        &self,
        peer_entry: PeerEntry,
        relay_override: Option<bool>,
        make_primary: bool,
    ) -> Result<ConnectPeerResponse> {
        if relay_override.unwrap_or(peer_entry.relay_capable) {
            self.reconcile_primary_relay(
                make_primary.then_some(peer_entry.addr.as_str()),
                make_primary,
            )
            .await?;
        }

        self.outbox_notify.notify_one();
        let _ = self.discover_and_connect_mesh_relays(true).await;
        let _ = self.publish_local_directory_record().await;
        let _ = self.publish_local_handle_claims().await;
        let _ = self.replicate_all_local_dht_to_peers().await;
        self.sync_notify.notify_one();

        let peers = self.overlay.available_peers().await;
        let peer_addrs: Vec<String> = peers.iter().map(|p| p.addr.clone()).collect();
        self.emit_peer_status().await;

        Ok(ConnectPeerResponse {
            connected: true,
            peers: peer_addrs,
        })
    }

    async fn connect_with_saved_relay_key(
        &self,
        dial_addr: &str,
        relay_override: Option<bool>,
        choice: RelayChoice<'_>,
    ) -> Result<PeerEntry> {
        let saved = read_saved_relays(&self.config.data_dir)?;
        let remember_selection = !matches!(choice, RelayChoice::Lookup);
        if self.network.saved_only()
            && !remember_selection
            && saved_relay_at(&saved, &parse_peer_spec(dial_addr)?.0).is_none()
            && !self.is_explicitly_pinned_remote_relay(dial_addr, &saved)
        {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        let select_relay = remember_selection && relay_override != Some(false);
        // Re-check under the pin lock. A second window may have saved a
        // different key since the user opened the first-use prompt.
        let spec = relay_spec_with_saved_key(dial_addr, &saved)?;
        let (addr, expected_key) = parse_peer_spec(&spec)?;
        if self.network.relay_only() && (relay_override != Some(true) || expected_key.is_none()) {
            return Err(DaemonError::RemoteTransportDisabled);
        }
        crate::mesh_access::check(&self.overlay, expected_key.as_ref())?;
        if select_relay && relay_override == Some(true) {
            require_saved_relay_slot(&saved, &addr)?;
        }
        let endpoint = relay_pin_address(&addr);
        let save_selection = |entry: &PeerEntry| -> Result<()> {
            crate::mesh_access::check(&self.overlay, Some(&entry.hop_x25519_pk))?;
            if select_relay && entry.relay_capable {
                let pin = entry.to_route_hop().to_peer_spec();
                // An additional storage or standby connection must not
                // silently move the return route now or after restart.
                if let RelayChoice::Backup(session) = choice {
                    require_vault_session(session)?;
                    append_saved_relay(&self.config.data_dir, &pin)?;
                } else {
                    save_connected_relay(&self.config.data_dir, &pin)?;
                }
            }
            Ok(())
        };
        let existing = if select_relay {
            self.overlay
                .available_peers()
                .await
                .into_iter()
                .find(|peer| {
                    peer.relay_capable
                        && relay_pin_address(&peer.addr) == endpoint
                        && expected_key.is_none_or(|key| key == peer.hop_x25519_pk)
                })
        } else {
            None
        };
        if let Some(existing) = existing {
            save_selection(&existing)?;
            self.overlay
                .retire_replaced_relay_tunnels(&addr, existing.hop_x25519_pk)
                .await;
            return Ok(existing);
        }
        let require_relay = relay_override == Some(true) || saved_relay_at(&saved, &addr).is_some();
        let connected = if select_relay {
            self.overlay
                .select_peer_checked(&spec, require_relay, save_selection)
                .await
        } else {
            self.overlay
                .connect_peer_checked(&spec, require_relay, save_selection)
                .await
        };
        connected.map_err(|err| match err {
            DaemonError::Overlay(
                OverlayError::BootstrapVerificationFailed | OverlayError::AuthenticationFailed,
            ) if expected_key.is_some() => DaemonError::RelayKeyMismatch,
            _ if require_relay => err.during_relay_setup(),
            _ => err,
        })
    }

    async fn publish_local_directory_record(&self) -> Result<()> {
        if self.managed_mesh() {
            return Ok(());
        }
        let (owner_pk, schema, entry) = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            self.require_private_tunnel(&rt.private_route)?;
            let seq = rt.vault.next_local_seq()?;
            let payload = ContactDirectoryPayload {
                alias: rt.alias.clone(),
                descriptor_bytes: rt.descriptor.to_bytes()?,
                route_bytes: rt.private_route.to_bytes()?,
                updated_at_ms: unix_ms(),
            };
            let plain = encode_cbor_vec(&payload)?;
            let secret = rt.identity.to_secret_bytes();
            let mut ed_bytes = [0u8; 32];
            ed_bytes.copy_from_slice(&secret[..32]);
            let owner_sk = SigningKey::from_bytes(&ed_bytes);
            ed_bytes.zeroize();
            let entry = rt.directory_cap.seal_subkey(
                DIRECTORY_DESCRIPTOR_SUBKEY,
                seq,
                &owner_sk,
                &plain,
            )?;
            (
                rt.directory_cap.owner_pk,
                rt.directory_cap.schema.clone(),
                entry,
            )
        };
        let _ = self.publish_dht_subkey(owner_pk, &schema, &entry).await?;
        let _ = self.publish_verified_dm_routes(None).await;
        Ok(())
    }

    pub(crate) async fn publish_dht_subkey(
        &self,
        owner_pk: [u8; 32],
        schema: &DhtSchema,
        entry: &SignedSubkey,
    ) -> Result<usize> {
        let schema_cbor = schema.to_canonical_cbor()?;
        let subkey_cbor = entry.to_cbor_bytes()?;

        let record_id = self.store_dht_record(entry.record_id, owner_pk, schema.clone())?;
        self.store_dht_subkey(entry.clone())?;

        let peers = self.client_routers().await;
        let mut accepted_peers = 0usize;
        for hop in peers {
            let registration = self
                .overlay
                .call_direct(
                    &hop,
                    AppCall::DhtRegister {
                        owner_pk,
                        schema_cbor: schema_cbor.clone(),
                    },
                )
                .await;
            if !matches!(registration, Ok(AppReply::DhtRegistered { record_id: id, error: None }) if id == record_id.to_bytes())
            {
                continue;
            }
            if let Ok(AppReply::DhtPutAck {
                accepted: true,
                error: None,
            }) = self
                .overlay
                .call_direct(
                    &hop,
                    AppCall::DhtPut {
                        record_id: record_id.to_bytes(),
                        subkey: entry.subkey,
                        seq: entry.seq,
                        signed_subkey_cbor: subkey_cbor.clone(),
                    },
                )
                .await
            {
                accepted_peers += 1;
            }
        }
        Ok(accepted_peers)
    }

    async fn replicate_all_local_dht_to_peers(&self) -> Result<()> {
        if self.managed_mesh() {
            return Ok(());
        }
        if self.relay_dht.is_some() {
            return Ok(());
        }
        let peers = self.client_routers().await;
        if peers.is_empty() {
            return Ok(());
        }
        let records = {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_ref() else {
                return Ok(());
            };
            let (mut hdrs, mut subs) = if self.network.relay_only() {
                // Old offers and cards can contain a direct address. Only retry
                // exact, locally issued withdrawals while the offer is valid.
                rt.vault
                    .contact_invite_revocations(unix_ms())?
                    .into_iter()
                    .filter(|(header, _)| header.owner_pk == rt.descriptor.ed25519_pk)
                    .unzip()
            } else {
                (
                    rt.vault.list_dht_records()?,
                    rt.vault.list_all_dht_subkeys()?,
                )
            };
            // Never fan out public cards or lookup checkpoints. A separate
            // publisher checks consent, the vault session and the live pin.
            hdrs.retain(|rec| {
                DhtSchema::from_canonical_cbor(&rec.schema_cbor)
                    .is_ok_and(|schema| !matches!(schema, DhtSchema::FirstClaimant { .. }))
            });
            let permitted: BTreeSet<_> = hdrs.iter().map(|rec| &rec.record_id_hex).collect();
            subs.retain(|sub| permitted.contains(&sub.record_id_hex));
            (hdrs, subs)
        };
        for hop in peers {
            for rec in &records.0 {
                let _ = self
                    .overlay
                    .call_direct(
                        &hop,
                        AppCall::DhtRegister {
                            owner_pk: rec.owner_pk,
                            schema_cbor: rec.schema_cbor.clone(),
                        },
                    )
                    .await;
            }
            for sub in &records.1 {
                if let Ok(raw_id) = hex::decode(&sub.record_id_hex)
                    && let Ok(record_id) = <[u8; 32]>::try_from(raw_id.as_slice())
                {
                    let _ = self
                        .overlay
                        .call_direct(
                            &hop,
                            AppCall::DhtPut {
                                record_id,
                                subkey: sub.subkey,
                                seq: sub.seq,
                                signed_subkey_cbor: sub.signed_subkey_cbor.clone(),
                            },
                        )
                        .await;
                }
            }
        }
        Ok(())
    }

    pub(crate) async fn fetch_dht_subkey_from_peers(
        &self,
        record_id: OpaqueRecordId,
        subkey: u16,
    ) -> Result<Option<SignedSubkey>> {
        Ok(self.poll_dht_subkey(record_id, subkey).await?.0)
    }

    /// The best verified value and whether every connected router answered.
    /// Only the latter distinguishes an observed empty slot from a failed read.
    pub(crate) async fn poll_dht_subkey(
        &self,
        record_id: OpaqueRecordId,
        subkey: u16,
    ) -> Result<(Option<SignedSubkey>, bool)> {
        self.expire_relay_directory()?;
        let peers = self.client_routers().await;
        let mut complete = !peers.is_empty();
        for hop in peers {
            let Ok(AppReply::DhtGetResult {
                record_id: returned_id,
                subkey: returned_slot,
                signed_subkey_cbor,
                descriptor_cbor,
            }) = self
                .overlay
                .call_direct(
                    &hop,
                    AppCall::DhtGet {
                        record_id: record_id.to_bytes(),
                        subkey,
                    },
                )
                .await
            else {
                complete = false;
                continue;
            };
            if returned_id != record_id.to_bytes() || returned_slot != subkey {
                complete = false;
                continue;
            }
            let Some(cbor) = signed_subkey_cbor else {
                continue;
            };
            let Ok(entry) = SignedSubkey::from_cbor_bytes(&cbor) else {
                complete = false;
                continue;
            };
            if entry.record_id != record_id || entry.subkey != subkey {
                complete = false;
                continue;
            }
            if let Some(known) = self.dht.get_subkey(record_id, subkey)
                && known.seq >= entry.seq
            {
                // Two writers can race at the same sequence. Do not build a
                // history successor over a fork we have not resolved.
                complete &= known.seq > entry.seq || known == entry;
                continue;
            }
            if !self.dht.has_record(record_id)
                && let Some(desc_bytes) = descriptor_cbor
                && let Ok((owner_pk, schema)) =
                    decode_cbor_slice::<([u8; 32], DhtSchema)>(&desc_bytes)
                && let Err(error) = self.store_dht_record(record_id, owner_pk, schema)
            {
                if matches!(error, DaemonError::Dht(_)) {
                    complete = false;
                    continue;
                }
                return Err(error);
            }
            // A malformed answer must not displace a valid local value.
            if let Err(error) = self.store_dht_subkey(entry) {
                if !matches!(error, DaemonError::Dht(_)) {
                    return Err(error);
                }
                complete = false;
            }
        }
        Ok((self.dht.get_subkey(record_id, subkey), complete))
    }

    // -------------------------------------------------------------------------
    // 1-Shot Cryptographic Contact Invites (`SlotRoster` DHT + `X3DH` + `SafetyCode`)
    // -------------------------------------------------------------------------

    pub(crate) async fn create_invite(&self) -> Result<CreateInviteResponse> {
        let mut session = self.vault_session().await?;
        let (fresh_route, relay_hints) = during_vault_session(&mut session, async {
            self.ensure_configured_relays_connected(false).await;
            let route = self.allocate_active_private_route().await?;
            let hints = if self.managed_mesh() {
                Vec::new()
            } else {
                self.active_relay_hints().await
            };
            Ok((route, hints))
        })
        .await?;

        // Describe the route sealed into this code, even if the client connects
        // to another router before the owner copies it.
        let has_router_route = crate::dm_route::is_relay_tunnel_route(&fresh_route, true);
        let (owner_pk, schema, slot0_subkey, invite_code, preview_safety, expires_at_ms) = {
            let mut guard = self.unlocked.lock().await;
            require_vault_session(&session)?;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            rt.check_mesh_route(&rt.account_id_str, &fresh_route)?;
            let issued_at_ms = unix_ms();
            Self::prune_expired_contact_invites(rt, issued_at_ms)?;
            if rt.pending_invites.len() >= MAX_ACTIVE_CONTACT_INVITES {
                return Err(DaemonError::Conflict(
                    "the active contact invite limit has been reached".into(),
                ));
            }
            let expires_at_ms = issued_at_ms.saturating_add(CONTACT_INVITE_LIFETIME_MS);
            rt.private_route = fresh_route;

            let spk_rec = rt
                .vault
                .latest_signed_prekey()?
                .ok_or_else(|| DaemonError::InvalidInput("missing signed prekey".to_string()))?;
            let spk = reconstruct_signed_prekey(&spk_rec)?;

            let chosen_opk = choose_contact_invite_prekey(rt)?;
            let prekey_bundle = PreKeyBundle::new(rt.descriptor.clone(), &spk, Some(&chosen_opk));
            let invite_bundle = create_contact_invite(rt.descriptor.ed25519_pk)?;
            let seq = rt.vault.next_local_seq()?;

            let offer = InviteOfferPayload {
                mesh: rt.roster().mesh().map(str::to_owned),
                inviter_alias: rt.alias.clone(),
                prekey_bundle_bytes: prekey_bundle.to_bytes()?,
                inviter_route_bytes: rt.private_route.to_bytes()?,
                issued_at_ms,
                expires_at_ms,
            };
            let offer_cbor = encode_cbor_vec(&offer)?;

            let secret = rt.identity.to_secret_bytes();
            let mut ed_sk_bytes = [0u8; 32];
            ed_sk_bytes.copy_from_slice(&secret[..32]);
            let owner_sk = SigningKey::from_bytes(&ed_sk_bytes);
            ed_sk_bytes.zeroize();

            let slot0_subkey = invite_bundle.seal_offer(&owner_sk, seq, &offer_cbor)?;
            let slot0_cbor = slot0_subkey.to_cbor_bytes()?;
            let schema_cbor = invite_bundle.schema.to_canonical_cbor()?;

            let wire_token = InviteWireToken {
                managed_mesh: rt.roster().managed(),
                invitee_cap_token: invite_bundle.invitee_capability.encode_token()?,
                schema_cbor,
                fallback_slot0_cbor: slot0_cbor,
                relay_hints,
            };
            let invite_code = encode_wbg0_cbor_string(&wire_token)?;
            let preview_safety = safety_code(&rt.descriptor, &rt.descriptor);

            rt.pending_invites.insert(
                invite_bundle.record_id.to_bytes(),
                PendingContactInvite {
                    capability_token: invite_bundle.inviter_capability.encode_token()?,
                    expires_at_ms,
                    signed_prekey_id: spk.prekey_id(),
                    one_time_prekey_id: chosen_opk.prekey_id(),
                },
            );
            Self::save_runtime_bundle(rt)?;

            (
                rt.descriptor.ed25519_pk,
                invite_bundle.schema,
                slot0_subkey,
                invite_code,
                preview_safety,
                expires_at_ms,
            )
        };

        let _ = self
            .publish_dht_subkey(owner_pk, &schema, &slot0_subkey)
            .await?;

        let _guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        Ok(CreateInviteResponse {
            invite_code,
            has_router_route,
            invite_id: hex::encode(slot0_subkey.record_id.to_bytes()),
            safety_code: preview_safety,
            expires_at_ms,
        })
    }

    pub(crate) async fn list_active_invites(&self) -> Result<Vec<ActiveContactInvite>> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        Self::prune_expired_contact_invites(rt, unix_ms())?;
        let mut invites: Vec<_> = rt
            .pending_invites
            .iter()
            .map(|(id, pending)| ActiveContactInvite {
                invite_id: hex::encode(id),
                expires_at_ms: pending.expires_at_ms,
            })
            .collect();
        invites.sort_unstable_by(|a, b| {
            (&a.expires_at_ms, &a.invite_id).cmp(&(&b.expires_at_ms, &b.invite_id))
        });
        Ok(invites)
    }

    pub(crate) async fn revoke_contact_invite(&self, invite_id: &str) -> Result<()> {
        let mut record_id = [0u8; 32];
        hex::decode_to_slice(invite_id, &mut record_id)
            .map_err(|_| DaemonError::InvalidInput("invalid contact invite identifier".into()))?;
        let (cap, notice) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            Self::prune_expired_contact_invites(rt, unix_ms())?;
            let pending = rt
                .pending_invites
                .get(&record_id)
                .ok_or_else(|| DaemonError::NotFound("active contact invite".into()))?;
            let cap = RecordCapability::decode_token(&pending.capability_token)?;
            let secret = rt.identity.to_secret_bytes();
            let mut ed_sk_bytes = Zeroizing::new([0u8; 32]);
            ed_sk_bytes.copy_from_slice(&secret[..32]);
            let signer = SigningKey::from_bytes(&ed_sk_bytes);
            let seq = rt.vault.next_local_seq()?;
            let notice = seal_invite_offer(&cap, &signer, seq, CONTACT_INVITE_REVOCATION)?;
            let stored = DhtSubkeyEntry {
                record_id_hex: hex::encode(record_id),
                subkey: notice.subkey,
                seq,
                signed_subkey_cbor: notice.to_cbor_bytes()?,
            };
            let revoked = rt.vault.revoke_contact_invite(
                pending.one_time_prekey_id,
                &cap.owner_pk,
                &cap.schema.to_canonical_cbor()?,
                &stored,
                pending.expires_at_ms,
            )?;
            rt.pending_invites.remove(&record_id);
            // If this save fails, unlock still excludes the retired prekey.
            let _ = Self::save_runtime_bundle(rt);
            if !revoked {
                return Err(DaemonError::NotFound("active contact invite".into()));
            }
            (cap, notice)
        };
        // Reconnection also republishes the persisted notice.
        let _ = tokio::time::timeout(
            INVITE_REVOCATION_RELAY_TIMEOUT,
            self.publish_dht_subkey(cap.owner_pk, &cap.schema, &notice),
        )
        .await;
        Ok(())
    }

    async fn ensure_contact_invite_not_revoked(
        &self,
        cap: &RecordCapability,
        offer_seq: u64,
    ) -> Result<()> {
        let record_id = cap.record_id;
        let verifies_revocation = |notice: &SignedSubkey| {
            notice.record_id == record_id
                && notice.seq > offer_seq
                && open_invite_offer(cap, notice)
                    .is_ok_and(|plain| plain == CONTACT_INVITE_REVOCATION)
        };
        if self
            .dht
            .get_subkey(record_id, INVITE_OFFER_SUBKEY)
            .as_ref()
            .is_some_and(verifies_revocation)
        {
            return Err(DaemonError::InviteRevoked);
        }
        // Continue across stale or invalid replies until a signed owner notice is found.
        let peers = self.client_routers().await;
        tokio::time::timeout(INVITE_REVOCATION_RELAY_TIMEOUT, async {
            let mut replies = stream::iter(peers)
                .map(|peer| async move {
                    self.overlay
                        .call_direct(
                            &peer,
                            AppCall::DhtGet {
                                record_id: record_id.to_bytes(),
                                subkey: INVITE_OFFER_SUBKEY,
                            },
                        )
                        .await
                })
                .buffer_unordered(MAX_STARTUP_RELAY_ATTEMPTS);
            while let Some(reply) = replies.next().await {
                if let Ok(AppReply::DhtGetResult {
                    signed_subkey_cbor: Some(cbor),
                    ..
                }) = reply
                    && let Ok(entry) = SignedSubkey::from_cbor_bytes(&cbor)
                    && verifies_revocation(&entry)
                {
                    self.store_dht_record(record_id, cap.owner_pk, cap.schema.clone())?;
                    self.store_dht_subkey(entry)?;
                    return Err(DaemonError::InviteRevoked);
                }
            }
            Ok(())
        })
        .await
        .unwrap_or(Ok(()))
    }

    fn prune_expired_contact_invites(rt: &mut UnlockedRuntime, now_ms: u64) -> Result<()> {
        let original_count = rt.pending_invites.len();
        for pending in rt.pending_invites.values() {
            if pending.expires_at_ms <= now_ms {
                let _ = rt
                    .vault
                    .consume_one_time_prekey(pending.one_time_prekey_id)?;
            }
        }
        rt.pending_invites
            .retain(|_, pending| pending.expires_at_ms > now_ms);
        if rt.pending_invites.len() != original_count {
            Self::save_runtime_bundle(rt)?;
        }
        Ok(())
    }

    async fn ensure_invite_unconsumed(&self, invitee_cap: &RecordCapability) -> Result<()> {
        let record_id = invitee_cap.record_id;
        let record_id_bytes = record_id.to_bytes();
        {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if rt.vault.has_accepted_contact_invite(&record_id_bytes)? {
                return Err(DaemonError::Conflict(
                    "one-shot invite already consumed".to_string(),
                ));
            }
        }
        if self
            .dht
            .get_subkey(record_id, INVITE_RESPONSE_SUBKEY)
            .is_some()
        {
            return Err(DaemonError::Conflict(
                "one-shot invite slot 1 already occupied".to_string(),
            ));
        }
        if let Some(existing_resp) = self
            .fetch_dht_subkey_from_peers(record_id, INVITE_RESPONSE_SUBKEY)
            .await?
            && invitee_cap
                .schema
                .verify_writer(
                    &invitee_cap.owner_pk,
                    INVITE_RESPONSE_SUBKEY,
                    &existing_resp.writer_pk,
                )
                .is_ok()
        {
            return Err(DaemonError::Conflict(
                "one-shot invite already consumed on DHT".to_string(),
            ));
        }
        Ok(())
    }

    fn complete_invite_acceptance_locked(
        rt: &mut UnlockedRuntime,
        invitee_cap: &RecordCapability,
        offer: &InviteOfferPayload,
        prekey_bundle: &PreKeyBundle,
        my_fresh_route: PrivateRoute,
        alias_override: Option<&str>,
    ) -> Result<(SignedSubkey, Vec<u8>, ContactView, Arc<VaultDb>)> {
        let record_id_bytes = invitee_cap.record_id.to_bytes();
        let inviter_id = prekey_bundle.identity.account_id();
        let inviter_id_str = inviter_id.to_wbg0_string();
        rt.ensure_dm_allowed(&inviter_id_str)?;
        rt.check_mesh_route(
            &inviter_id_str,
            &PrivateRoute::from_bytes(&offer.inviter_route_bytes)?,
        )?;
        rt.check_mesh_route(&rt.account_id_str, &my_fresh_route)?;
        if inviter_id == rt.account_id {
            return Err(DaemonError::InvalidInput(
                "cannot accept own contact invite".to_string(),
            ));
        }
        validate_contact_invite_window(offer.issued_at_ms, offer.expires_at_ms, unix_ms())?;
        rt.private_route = my_fresh_route;

        let (shared_root, x3dh_header) = x3dh_initiate(&rt.identity, prekey_bundle)?;
        let mut session = DoubleRatchetSession::new_initiator_for_pair(
            &shared_root,
            prekey_bundle.signed_prekey_x25519,
            rt.account_id,
            inviter_id,
        )?;

        let my_route_bytes = rt.private_route.to_bytes()?;
        let prime_payload = encode_cbor_vec(&DmWirePayload::SessionPrime {
            sender_alias: rt.alias.clone(),
            sender_route_bytes: my_route_bytes.clone(),
        })?;
        let prime_ratchet = session.encrypt(&prime_payload)?;

        let resp_payload = InviteResponsePayload {
            mesh: rt.roster().mesh().map(str::to_owned),
            responder_alias: rt.alias.clone(),
            responder_descriptor_bytes: rt.descriptor.to_bytes()?,
            responder_route_bytes: my_route_bytes,
            x3dh_header,
            prime_ratchet_bytes: prime_ratchet.to_bytes()?,
        };
        let resp_cbor = encode_cbor_vec(&resp_payload)?;
        let slot1_entry = seal_invite_response(invitee_cap, 1, &resp_cbor)?;
        let slot1_cbor = slot1_entry.to_cbor_bytes()?;

        let chosen_alias = alias_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or_else(|| offer.inviter_alias.clone(), ToOwned::to_owned);
        let pair_safety = safety_code(&rt.descriptor, &prekey_bundle.identity);
        let now_ms = unix_ms();

        let contact_rec = ContactRecord {
            contact_id: inviter_id_str.clone(),
            alias: chosen_alias.clone(),
            descriptor_cbor: prekey_bundle.identity.to_bytes()?,
            safety_code: pair_safety.clone(),
            verified: false,
            route_blob: offer.inviter_route_bytes.clone(),
            dht_record_cap_opt: None,
            updated_at_ms: now_ms,
        };
        let session_record = DmSessionRecord {
            contact_id: inviter_id_str.clone(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: now_ms,
        };
        rt.vault.commit_accepted_contact_invite(
            &record_id_bytes,
            offer.expires_at_ms,
            &contact_rec,
            &session_record,
        )?;

        let view = ContactView {
            contact_id: inviter_id_str,
            alias: chosen_alias,
            display_name: None,
            safety_code: pair_safety,
            verified: false,
            identity_pk: prekey_bundle.identity.to_wbg0_string()?,
        };
        Ok((slot1_entry, slot1_cbor, view, Arc::clone(&rt.vault)))
    }

    pub(crate) async fn accept_invite(&self, req: AcceptInviteRequest) -> Result<ContactView> {
        let trimmed_code = req.invite_code.trim();
        if trimmed_code.contains('@') && !trimmed_code.starts_with("WBG0:") {
            return self
                .resolve_contact(ResolveContactRequest {
                    address: trimmed_code.to_string(),
                    alias: req.alias.clone(),
                })
                .await;
        }
        let mut session = self.vault_session().await?;
        let wire: InviteWireToken = decode_wbg0_cbor_string(trimmed_code)
            .map_err(|_| DaemonError::InvalidInput("malformed WBG0 invite_code".to_string()))?;
        if wire.managed_mesh != self.managed_mesh() {
            return Err(membership::denied());
        }
        let invitee_cap =
            RecordCapability::decode_token(&wire.invitee_cap_token).map_err(|_| {
                DaemonError::InvalidInput("invalid invite capability token".to_string())
            })?;
        if invitee_cap.writer_secret.is_none() {
            return Err(DaemonError::InvalidInput(
                "invite capability lacks response writer secret".to_string(),
            ));
        }
        // The code already carries the signed offer. Check it before using any relay hints.
        let slot0_entry = SignedSubkey::from_cbor_bytes(&wire.fallback_slot0_cbor)?;
        let offer_plain = Zeroizing::new(open_invite_offer(&invitee_cap, &slot0_entry)?);
        let offer: InviteOfferPayload = decode_cbor_slice(&offer_plain)?;
        validate_contact_invite_window(offer.issued_at_ms, offer.expires_at_ms, unix_ms())?;
        let record_id = invitee_cap.record_id;
        let record_id_bytes = record_id.to_bytes();

        let prekey_bundle = PreKeyBundle::from_bytes(&offer.prekey_bundle_bytes)?;
        if prekey_bundle.identity.ed25519_pk != invitee_cap.owner_pk {
            return Err(DaemonError::InvalidInput(
                "invite bundle owner mismatch".to_string(),
            ));
        }
        let inviter_route = PrivateRoute::from_bytes(&offer.inviter_route_bytes)?;
        // A new local connection cannot change the route in the signed offer.
        self.require_private_tunnel(&inviter_route)
            .map_err(|err| match err {
                DaemonError::RelayTunnelRequired => DaemonError::InviteRouteIncompatible,
                other => other,
            })?;
        let inviter_id_str = prekey_bundle.identity.account_id().to_wbg0_string();
        self.check_new_contact(&inviter_id_str, &session).await?;
        if offer.mesh.as_deref() != self.roster().mesh()
            || !self.mesh_route_allowed(&inviter_id_str, &inviter_route)
        {
            return Err(membership::denied());
        }
        let my_fresh_route = during_vault_session(&mut session, async {
            self.connect_relay_hints(&wire.relay_hints).await;
            self.ensure_contact_invite_not_revoked(&invitee_cap, slot0_entry.seq)
                .await?;
            self.ensure_invite_unconsumed(&invitee_cap).await?;
            self.allocate_active_private_route().await
        })
        .await?;

        let (slot1_entry, slot1_cbor, contact_view, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            require_vault_session(&session)?;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            Self::complete_invite_acceptance_locked(
                rt,
                &invitee_cap,
                &offer,
                &prekey_bundle,
                my_fresh_route,
                req.alias.as_deref(),
            )?
        };

        let _ = self
            .publish_dht_subkey(invitee_cap.owner_pk, &invitee_cap.schema, &slot1_entry)
            .await?;

        let handshake_msg = AppMessage::InviteHandshake {
            record_id: record_id_bytes,
            payload: slot1_cbor,
        };
        self.deliver_or_queue_route_push(
            &vault_arc,
            format!("inv-hs:{}", hex::encode(record_id_bytes)),
            Some(inviter_id_str),
            &inviter_route,
            handshake_msg,
        )
        .await;

        let _guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        self.emit_event("contact_updated", json!({ "contact": contact_view }));
        Ok(contact_view)
    }

    /// Resolves a self-certifying `user@domain` handle via DHT, verifies First-Claimant
    /// `Ed25519` pinning + `PreKeyBundle` + `wbg.v0.handle-claim-v1` signature, and establishes
    /// a 3-DH `X3DH` + `DoubleRatchetSession` without manual invite codes.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn resolve_contact(&self, req: ResolveContactRequest) -> Result<ContactView> {
        if self.managed_mesh() {
            return Err(membership::denied());
        }
        let mut session = self.vault_session().await?;
        let (canonical_address, dial_addr, _display_domain) =
            parse_handle_address(req.address.trim())?;

        let (card, peer_desc, prekey_bundle, peer_route) = self
            .lookup_handle_card(&canonical_address, &dial_addr, &mut session)
            .await?;
        self.require_private_tunnel(&peer_route)?;
        self.check_new_contact(&peer_desc.account_id().to_wbg0_string(), &session)
            .await?;
        let (my_fresh_route, my_relay_hints) = during_vault_session(&mut session, async {
            self.connect_relay_hints(&card.relay_hints).await;
            let route = self.allocate_active_private_route().await?;
            Ok((route, self.active_relay_hints().await))
        })
        .await?;

        let (contact_view, maybe_prime_push) = {
            let mut guard = self.unlocked.lock().await;
            require_vault_session(&session)?;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            let peer_id = peer_desc.account_id();
            if peer_id == rt.account_id {
                return Err(DaemonError::InvalidInput(
                    "cannot add your own account handle as a contact".to_string(),
                ));
            }
            let peer_id_str = peer_id.to_wbg0_string();
            rt.check_request_sender(&peer_id_str)?;
            let now_ms = unix_ms();

            let explicit_alias = req
                .alias
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if let Some(mut existing) = rt.vault.get_contact(&peer_id_str)?
                && rt.vault.get_dm_session(&peer_id_str)?.is_some()
            {
                existing.route_blob.clone_from(&card.route_bytes);
                if let Some(ov) = explicit_alias {
                    existing.alias = sanitize_alias(ov)?;
                }
                existing.updated_at_ms = now_ms;
                rt.vault.upsert_contact(&existing)?;
                rt.known_endpoints.insert(
                    peer_id_str.clone(),
                    KnownPeerEndpoint {
                        account_id: peer_id_str,
                        alias: existing.alias.clone(),
                        descriptor_bytes: card.descriptor_bytes,
                        route_bytes: card.route_bytes,
                    },
                );
                let _ = Self::save_runtime_bundle(rt);
                let mut view = contact_record_to_view(&existing)?;
                view.display_name = rt.vault.contact_display_name(&existing.contact_id)?;
                (view, None)
            } else {
                rt.private_route = my_fresh_route;
                let (shared_root, x3dh_header) = x3dh_initiate(&rt.identity, &prekey_bundle)?;
                let mut session = DoubleRatchetSession::new_initiator_for_pair(
                    &shared_root,
                    prekey_bundle.signed_prekey_x25519,
                    rt.account_id,
                    peer_id,
                )?;

                let my_route_bytes = rt.private_route.to_bytes()?;
                let bootstrap = DirectX3dhBootstrap {
                    x3dh_header,
                    initiator_alias: rt.alias.clone(),
                    initiator_descriptor_bytes: rt.descriptor.to_bytes()?,
                    initiator_route_bytes: my_route_bytes.clone(),
                    relay_hints: my_relay_hints,
                };
                let boot_marker = encode_direct_x3dh_marker(&bootstrap)?;

                let prime_plain = encode_cbor_vec(&DmWirePayload::SessionPrime {
                    sender_alias: rt.alias.clone(),
                    sender_route_bytes: my_route_bytes,
                })?;
                let prime_ratchet = session.encrypt(&prime_plain)?;
                let wrapped_prime =
                    encode_direct_x3dh_envelope(&bootstrap, &prime_ratchet.to_bytes()?)?;

                let chosen_alias = match explicit_alias {
                    Some(ov) => sanitize_alias(ov)?,
                    None => sanitize_alias(&card.alias)?,
                };
                let pair_safety = safety_code(&rt.descriptor, &peer_desc);

                let contact_rec = ContactRecord {
                    contact_id: peer_id_str.clone(),
                    alias: chosen_alias,
                    descriptor_cbor: card.descriptor_bytes.clone(),
                    safety_code: pair_safety,
                    verified: false,
                    route_blob: card.route_bytes.clone(),
                    dht_record_cap_opt: Some(boot_marker),
                    updated_at_ms: now_ms,
                };
                rt.vault.upsert_contact(&contact_rec)?;
                rt.vault.put_dm_session(&DmSessionRecord {
                    contact_id: peer_id_str.clone(),
                    ratchet_state_bytes: session.to_bytes()?,
                    updated_at_ms: now_ms,
                })?;
                rt.known_endpoints.insert(
                    peer_id_str.clone(),
                    KnownPeerEndpoint {
                        account_id: peer_id_str.clone(),
                        alias: contact_rec.alias.clone(),
                        descriptor_bytes: card.descriptor_bytes,
                        route_bytes: card.route_bytes,
                    },
                );
                Self::save_runtime_bundle(rt)?;

                let seq = rt.vault.next_local_seq()?;
                let prime_msg_id = format!("x3dh-prime-{seq}-{}", random_hex_8()?);
                let prime_frame = AppMessage::DmRatchetFrame {
                    sender_id: rt.account_id.to_bytes(),
                    recipient_id: peer_id.to_bytes(),
                    msg_id: prime_msg_id.clone(),
                    payload: wrapped_prime,
                };
                let view = contact_record_to_view(&contact_rec)?;
                (
                    view,
                    Some((
                        Arc::clone(&rt.vault),
                        prime_msg_id,
                        peer_id_str,
                        peer_route,
                        prime_frame,
                    )),
                )
            }
        };

        if let Some((vault_arc, prime_msg_id, peer_id_str, peer_route, prime_frame)) =
            maybe_prime_push
        {
            self.deliver_or_queue_route_push(
                &vault_arc,
                format!("x3dh-prime:{prime_msg_id}"),
                Some(peer_id_str),
                &peer_route,
                prime_frame,
            )
            .await;
        }

        let _guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        self.emit_event("contact_updated", json!({ "contact": contact_view }));
        Ok(contact_view)
    }

    async fn process_invite_response_subkey(
        &self,
        record_id_bytes: [u8; 32],
        slot1_entry: &SignedSubkey,
    ) -> Result<()> {
        let mut guard = self.unlocked.lock().await;
        let Some(rt) = guard.as_mut() else {
            return Ok(());
        };
        let Some(pending) = rt.pending_invites.get(&record_id_bytes) else {
            return Ok(());
        };
        if pending.expires_at_ms <= unix_ms() {
            return Err(DaemonError::InviteExpired);
        }
        let inviter_cap = RecordCapability::decode_token(&pending.capability_token)?;

        let plain = Zeroizing::new(open_invite_response(&inviter_cap, slot1_entry)?);
        let resp: InviteResponsePayload = decode_cbor_slice(&plain)?;
        if resp.mesh.as_deref() != rt.roster().mesh() {
            return Err(membership::denied());
        }
        let responder_desc = IdentityDescriptor::from_bytes(&resp.responder_descriptor_bytes)?;
        if resp.x3dh_header.sender_identity != responder_desc {
            return Err(DaemonError::InvalidInput(
                "X3DH header identity mismatch".to_string(),
            ));
        }
        let responder_id = responder_desc.account_id();
        let responder_id_str = responder_id.to_wbg0_string();
        rt.check_request_sender(&responder_id_str)?;
        if responder_id == rt.account_id {
            return Err(DaemonError::InvalidInput(
                "self handshake rejected".to_string(),
            ));
        }
        let responder_route = PrivateRoute::from_bytes(&resp.responder_route_bytes)?;
        rt.check_mesh_route(&responder_id_str, &responder_route)?;
        if resp.x3dh_header.signed_prekey_id != pending.signed_prekey_id
            || resp.x3dh_header.one_time_prekey_id != Some(pending.one_time_prekey_id)
        {
            return Err(DaemonError::InvalidInput(
                "response does not match the invite prekeys".into(),
            ));
        }

        let spk_rec = rt
            .vault
            .get_prekey(PreKeyKind::Signed, resp.x3dh_header.signed_prekey_id)?
            .ok_or_else(|| DaemonError::NotFound("signed prekey".to_string()))?;
        let spk = reconstruct_signed_prekey(&spk_rec)?;

        let opk_record = rt
            .vault
            .get_prekey(PreKeyKind::OneTime, pending.one_time_prekey_id)?
            .filter(|key| !key.consumed)
            .ok_or_else(|| DaemonError::Conflict("invite one-time prekey already used".into()))?;
        let opk = reconstruct_one_time_prekey(&opk_record)?;

        let shared_root = x3dh_respond(
            &X3dhRecipientKeys {
                identity: &rt.identity,
                signed_prekey: &spk,
                one_time_prekey: Some(&opk),
            },
            &responder_desc,
            &resp.x3dh_header,
        )?;

        let mut session = DoubleRatchetSession::new_responder_for_pair(
            &shared_root,
            &spk,
            rt.account_id,
            responder_id,
        );
        let prime_msg = RatchetMessage::from_bytes(&resp.prime_ratchet_bytes)?;
        let prime_plain = Zeroizing::new(session.decrypt(&prime_msg)?);
        let prime_wire: DmWirePayload = decode_cbor_slice(&prime_plain)?;
        if rt.roster().managed()
            && !matches!(&prime_wire,
            DmWirePayload::SessionPrime { sender_route_bytes, .. }
                if *sender_route_bytes == resp.responder_route_bytes)
        {
            return Err(membership::denied());
        }
        if !matches!(prime_wire, DmWirePayload::SessionPrime { .. }) {
            return Err(DaemonError::InvalidInput(
                "invalid invitation session confirmation".into(),
            ));
        }

        let pair_safety = safety_code(&rt.descriptor, &responder_desc);
        let alias = if resp.responder_alias.trim().is_empty() {
            "peer".to_string()
        } else {
            resp.responder_alias.trim().to_string()
        };
        let now_ms = unix_ms();
        if pending.expires_at_ms <= now_ms {
            return Err(DaemonError::InviteExpired);
        }

        let contact_record = ContactRecord {
            contact_id: responder_id_str.clone(),
            alias: alias.clone(),
            descriptor_cbor: resp.responder_descriptor_bytes,
            safety_code: pair_safety.clone(),
            verified: false,
            route_blob: resp.responder_route_bytes,
            dht_record_cap_opt: None,
            updated_at_ms: now_ms,
        };
        let session_record = DmSessionRecord {
            contact_id: responder_id_str.clone(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: now_ms,
        };
        self.store_dht_record(
            inviter_cap.record_id,
            inviter_cap.owner_pk,
            inviter_cap.schema.clone(),
        )?;
        self.store_dht_subkey(slot1_entry.clone())?;
        rt.vault.commit_contact_invite_response(
            pending.one_time_prekey_id,
            &contact_record,
            &session_record,
        )?;

        rt.pending_invites.remove(&record_id_bytes);
        Self::save_runtime_bundle(rt)?;

        let view = ContactView {
            contact_id: responder_id_str,
            alias,
            display_name: None,
            safety_code: pair_safety,
            verified: false,
            identity_pk: responder_desc.to_wbg0_string()?,
        };
        drop(guard);

        self.emit_event("contact_updated", json!({ "contact": view }));
        self.sync_notify.notify_one();
        Ok(())
    }

    async fn poll_pending_invites_and_contacts_dht(&self) -> Result<()> {
        let pending_ids: Vec<[u8; 32]> = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            Self::prune_expired_contact_invites(rt, unix_ms())?;
            rt.pending_invites.keys().copied().collect()
        };

        for record_id_bytes in pending_ids {
            let oid = OpaqueRecordId::from_bytes(record_id_bytes);
            if let Some(slot1) = self
                .fetch_dht_subkey_from_peers(oid, INVITE_RESPONSE_SUBKEY)
                .await?
            {
                let _ = self
                    .process_invite_response_subkey(record_id_bytes, &slot1)
                    .await;
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Contacts & Out-of-Band 60-Digit Safety Code Verification
    // -------------------------------------------------------------------------

    pub(crate) async fn list_contacts(&self) -> Result<ContactsListResponse> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let rows = rt.vault.list_contacts()?;
        let removed_contacts = rt.vault.removed_dm_contacts()?;
        let mut names = rt.vault.contact_display_names()?;
        let mut contacts = Vec::with_capacity(rows.len());
        for row in rows {
            if !removed_contacts.contains_key(&row.contact_id) {
                let mut view = contact_record_to_view(&row)?;
                view.display_name = names.remove(&row.contact_id);
                contacts.push(view);
            }
        }
        Ok(ContactsListResponse {
            contacts,
            dm_alerts: DmAlertsSnapshot {
                revision: rt.dm_alerts_revision,
                muted_contacts: rt.vault.muted_dm_alerts()?,
            },
            dm_blocks: DmBlocksSnapshot {
                revision: rt.dm_blocks_revision,
                blocked_contacts: rt.vault.blocked_dm_contacts()?,
                removed_contacts,
            },
            dm_retention: rt.vault.dm_retention()?,
            relay_copy_goals: RelayCopyGoalsSnapshot {
                revision: rt.relay_copy_goals_revision,
                goals: rt.vault.relay_copy_goals()?,
            },
            relay_placements: crate::types::RelayPlacementsSnapshot {
                revision: rt.relay_placements_revision,
                placements: rt.vault.relay_placements()?,
                storage_groups: rt.vault.relay_storage_groups()?,
                separate_contacts: rt.vault.relay_separate_contacts()?,
            },
        })
    }

    pub(crate) async fn set_contact_display_name(
        &self,
        req: crate::types::ContactNameRequest,
    ) -> Result<ContactView> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let changed = || {
            DaemonError::Conflict("The account or contact changed. Reopen the conversation.".into())
        };
        if req.account_id != rt.account_id_str {
            return Err(changed());
        }
        if req.reset != req.name.is_empty() {
            return Err(DaemonError::InvalidInput(
                "Choose a display name or reset it.".into(),
            ));
        }
        let name = (!req.reset).then_some(req.name.as_str());
        if !rt
            .vault
            .set_contact_display_name(&req.contact_id, &req.expected, name)?
        {
            return Err(changed());
        }
        let record = rt.vault.get_contact(&req.contact_id)?.ok_or_else(changed)?;
        let mut view = contact_record_to_view(&record)?;
        view.display_name = rt.vault.contact_display_name(&req.contact_id)?;
        self.emit_event("contact_updated", json!({"contact": &view}));
        Ok(view)
    }

    pub(crate) async fn set_dm_retention(
        &self,
        req: crate::types::DmRetentionRequest,
    ) -> Result<wbg_vault::vault::DmRetention> {
        if !req.confirm || !matches!(req.days, 0 | 1 | 7 | 30) {
            return Err(DaemonError::InvalidInput(
                "Confirm a timer of 1, 7 or 30 days, or confirm turning it off.".into(),
            ));
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let changed = || {
            DaemonError::Conflict(
                "The account or timer changed. Review the current setting again.".into(),
            )
        };
        if req.account_id != rt.account_id_str {
            return Err(changed());
        }
        let snapshot = rt
            .vault
            .set_dm_retention(&req.contact_id, req.days, req.revision)?
            .ok_or_else(changed)?;
        self.emit_event("dm_retention_updated", json!(&snapshot));
        Ok(snapshot)
    }

    pub(crate) async fn set_relay_copy_goal(
        &self,
        req: RelayCopyGoalRequest,
    ) -> Result<RelayCopyGoalsSnapshot> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let goals = rt.vault.set_relay_copy_goal(&req.contact_id, req.copies)?;
        rt.relay_copy_goals_revision += 1;
        let snapshot = RelayCopyGoalsSnapshot {
            revision: rt.relay_copy_goals_revision,
            goals,
        };
        self.emit_event("relay_copy_goals_updated", json!(&snapshot));
        Ok(snapshot)
    }

    pub(crate) async fn set_contact_removed(
        &self,
        req: ContactRemovalRequest,
    ) -> Result<DmBlocksSnapshot> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if !rt.vault.dm_blocked(&req.contact_id)? {
            return Err(DaemonError::Conflict(
                "Block DMs before removing a contact.".into(),
            ));
        }
        rt.vault.set_dm_removed(&req.contact_id, req.removed)?;
        rt.dm_blocks_revision += 1;
        let snapshot = DmBlocksSnapshot {
            revision: rt.dm_blocks_revision,
            blocked_contacts: rt.vault.blocked_dm_contacts()?,
            removed_contacts: rt.vault.removed_dm_contacts()?,
        };
        self.emit_event("dm_blocks_updated", json!(&snapshot));
        Ok(snapshot)
    }

    pub(crate) async fn set_dm_block(&self, req: DmBlockRequest) -> Result<DmBlocksSnapshot> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if rt.vault.get_contact(&req.contact_id)?.is_none() {
            return Err(DaemonError::NotFound("contact".into()));
        }
        let removed_contacts = rt.vault.removed_dm_contacts()?;
        if !req.blocked && removed_contacts.contains_key(&req.contact_id) {
            return Err(DaemonError::Conflict(
                "Restore this contact before unblocking DMs.".into(),
            ));
        }
        let blocked_contacts = rt.vault.set_dm_blocked(&req.contact_id, req.blocked)?;
        rt.dm_blocks_revision += 1;
        let snapshot = DmBlocksSnapshot {
            revision: rt.dm_blocks_revision,
            blocked_contacts,
            removed_contacts,
        };
        if req.blocked {
            rt.media_seeds.revoke_contact(&req.contact_id);
            if let Some(room_id) = rt.stop_blocked_dm_call(&req.contact_id) {
                self.emit_event("call_state", json!({"room_id":room_id, "participants":[]}));
            }
        } else {
            self.outbox_notify.notify_one();
        }
        self.emit_event("dm_blocks_updated", json!(&snapshot));
        Ok(snapshot)
    }

    pub(crate) async fn set_dm_alerts(&self, req: DmAlertsRequest) -> Result<DmAlertsSnapshot> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        if rt.vault.get_contact(&req.contact_id)?.is_none() {
            return Err(DaemonError::NotFound("contact".to_string()));
        }
        let muted_contacts = rt.vault.set_dm_alerts_muted(&req.contact_id, req.muted)?;
        rt.dm_alerts_revision += 1;
        let snapshot = DmAlertsSnapshot {
            revision: rt.dm_alerts_revision,
            muted_contacts,
        };
        self.emit_event("dm_alerts_updated", json!(&snapshot));
        Ok(snapshot)
    }

    pub(crate) async fn verify_contact(
        &self,
        req: VerifyContactRequest,
    ) -> Result<VerifyContactResponse> {
        let view = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if rt.vault.dm_removed(req.contact_id.trim())? {
                return Err(DaemonError::Conflict(
                    "Restore this contact before verifying it.".into(),
                ));
            }
            let safety_code = normalize_contact_safety_code(&req.safety_code)?;
            let matched = rt.vault.verify_contact_safety_code(
                req.contact_id.trim(),
                &safety_code,
                unix_ms(),
            )?;
            if !matched {
                return Err(DaemonError::SafetyCodeMismatch);
            }
            let updated = rt
                .vault
                .get_contact(req.contact_id.trim())?
                .ok_or_else(|| DaemonError::NotFound(req.contact_id.clone()))?;
            let mut view = contact_record_to_view(&updated)?;
            view.display_name = rt.vault.contact_display_name(&updated.contact_id)?;
            view
        };

        self.emit_event("contact_updated", json!({ "contact": view }));
        let _ = self.publish_verified_dm_routes(Some(&req.contact_id)).await;
        Ok(VerifyContactResponse {
            contact_id: req.contact_id,
            verified: true,
        })
    }

    // -------------------------------------------------------------------------
    // 1:1 Double Ratchet DMs, Outbox Journal & Honest 4-Stage Receipts
    // -------------------------------------------------------------------------

    pub(crate) async fn set_device_privacy(
        &self,
        body: &[u8],
        paired_generation: Option<u64>,
    ) -> Result<crate::types::DevicePrivacy> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if paired_generation.is_some_and(|g| g != *self.vault_lock_generation.borrow()) {
            return Err(DaemonError::VaultLocked);
        }
        let profile = crate::types::DevicePrivacy::parse(body)
            .ok_or_else(|| DaemonError::InvalidInput("invalid device privacy settings".into()))?;
        // Serialize only validated fields. The browser keeps its separate
        // site permissions and chat-specific exceptions on its own origin.
        rt.vault
            .set_device_privacy(&serde_json::to_vec(&profile)?)?;
        self.emit_event("device_privacy_changed", json!({}));
        Ok(profile)
    }

    pub(crate) async fn set_verification_policy(
        &self,
        policy: crate::types::VerificationPolicy,
    ) -> Result<crate::types::VerificationPolicy> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        rt.vault
            .set_require_verified_contacts(policy.require_verified_contacts)?;
        for peer in rt.expire_direct_calls() {
            self.emit_event(
                "call_state",
                json!({
                    "room_id": format!("dm-{peer}"), "participants": [],
                }),
            );
        }
        self.emit_event("verification_policy", json!(policy));
        Ok(policy)
    }

    pub(crate) fn prepare_live_dm_locked(
        rt: &UnlockedRuntime,
        contact_id: &str,
        frame_id: String,
        wire: &DmWirePayload,
    ) -> Result<(PrivateRoute, AppMessage)> {
        let contact = rt.authorized_dm_contact(contact_id)?;
        let sess_rec = rt
            .vault
            .get_dm_session(contact_id)?
            .ok_or_else(|| DaemonError::NotFound("DM session".to_string()))?;
        let peer_id = AccountId::from_wbg0_string(contact_id)?;
        let route = PrivateRoute::from_bytes(&contact.route_blob)?;
        let mut session = DoubleRatchetSession::from_bytes(&sess_rec.ratchet_state_bytes)?;
        let plain = Zeroizing::new(encode_cbor_vec(wire)?);
        let ratchet_msg = session.encrypt(&plain)?;
        let raw_ratchet = ratchet_msg.to_bytes()?;
        let payload = if matches!(wire, DmWirePayload::SeedNotice { .. }) {
            // A hint can only use an established session. Never attach a
            // direct bootstrap, return address or suggested relays.
            raw_ratchet
        } else {
            wrap_dm_ratchet_payload_for_contact(
                &contact,
                &rt.private_route.to_bytes()?,
                &raw_ratchet,
            )?
        };
        rt.vault.put_dm_session(&DmSessionRecord {
            contact_id: contact_id.to_string(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: unix_ms(),
        })?;
        Ok((
            route,
            AppMessage::DmRatchetFrame {
                sender_id: rt.account_id.to_bytes(),
                recipient_id: peer_id.to_bytes(),
                msg_id: frame_id,
                payload,
            },
        ))
    }

    pub(crate) async fn send_seed_notice(
        &self,
        seed_id: &str,
        message_id: &str,
        index: usize,
    ) -> Result<()> {
        let (contact_id, route, frame, vault) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let (contact_id, attachment) = dm_attachment(rt, message_id, index)?;
            rt.media_seeds
                .require(seed_id, message_id, index, &contact_id, &attachment)?;
            if !rt.authorized_dm_contact(&contact_id)?.verified {
                return Err(DaemonError::Forbidden(
                    "Verify this DM contact first.".into(),
                ));
            }
            let wire = DmWirePayload::SeedNotice {
                message_id: message_id.to_owned(),
                attachment_index: index,
                sent_at_ms: unix_ms(),
                sender_route_bytes: Vec::new(),
            };
            let frame_id = format!("dm-{}-{}", rt.vault.next_local_seq()?, random_hex_8()?);
            let (route, frame) = Self::prepare_live_dm_locked(rt, &contact_id, frame_id, &wire)?;
            (contact_id, route, frame, Arc::clone(&rt.vault))
        };
        self.send_dm_frame(&contact_id, &route, frame, &vault).await
    }

    pub(crate) async fn send_watch_sync(
        &self,
        contact_id: &str,
        request: WatchSyncRequest,
    ) -> Result<()> {
        let (route, frame, vault) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if !valid_watch_signal(&request) {
                return Err(DaemonError::InvalidInput(
                    "invalid watch playback options".to_string(),
                ));
            }
            if !is_dm_video_target(&rt.vault, contact_id, &request)? {
                return Err(DaemonError::NotFound("DM video".to_string()));
            }
            let wire = DmWirePayload::WatchSync {
                sent_at_ms: unix_ms(),
                sequence: rt.vault.next_local_seq()?,
                request,
                sender_route_bytes: rt.private_route.to_bytes()?,
            };
            let (route, frame) = Self::prepare_live_dm_locked(
                rt,
                contact_id,
                format!("watch-{}", random_hex_8()?),
                &wire,
            )?;
            (route, frame, Arc::clone(&rt.vault))
        };
        self.send_dm_frame(contact_id, &route, frame, &vault).await
    }

    pub(crate) async fn unread_dm_counts(&self) -> Result<BTreeMap<String, u64>> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        Ok(rt.vault.unread_dm_counts()?)
    }

    pub(crate) async fn dm_history_from(
        &self,
        contact_id: &str,
        message_id: Option<&str>,
    ) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let (page, has_older) =
            rt.vault
                .dm_history_from(contact_id, message_id, DM_HISTORY_PAGE_SIZE)?;
        if message_id.is_some() && page.is_empty() {
            return Err(DaemonError::NotFound("direct message".into()));
        }
        let first = page.first();
        let next_before = first
            .filter(|_| has_older)
            .map(|m| format!("{}:{}", m.created_at_ms, m.message_id));
        let messages = page
            .iter()
            .map(|message| self.dm_view(&rt.vault, message))
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({
            "start_message_id": first.map(|m| &m.message_id),
            "messages": messages,
            "next_before": next_before,
        }))
    }

    pub(crate) async fn list_dm_messages(&self, contact_id: &str) -> Result<MessagesListResponse> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let rows = rt.vault.list_dm_messages(contact_id)?;
        let mut messages = Vec::with_capacity(rows.len());
        for row in &rows {
            messages.push(self.dm_view(&rt.vault, row)?);
        }
        Ok(MessagesListResponse { messages })
    }

    pub(crate) async fn list_dm_message_page(
        &self,
        contact_id: &str,
        before: Option<&str>,
        message_id: Option<&str>,
    ) -> Result<serde_json::Value> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let boundary = match (before, message_id) {
            (Some(_), Some(_)) => {
                return Err(DaemonError::InvalidInput(
                    "choose a history cursor or a message".into(),
                ));
            }
            (Some(before), None) => Some(parse_dm_before_cursor(before)?),
            (None, Some(id)) => {
                let message = rt
                    .vault
                    .get_message(id)?
                    .filter(|m| m.scope_kind == MessageScopeKind::Dm && m.scope_id == contact_id)
                    .ok_or_else(|| DaemonError::NotFound("direct message".into()))?;
                Some(DmSearchCursor {
                    created_at_ms: message.created_at_ms,
                    message_id: message.message_id.clone(),
                })
            }
            (None, None) => None,
        };
        let mut page = rt.vault.list_dm_message_page(
            contact_id,
            boundary.as_ref(),
            message_id.is_some(),
            DM_HISTORY_PAGE_SIZE + 1,
        )?;
        let next_before = if page.len() > usize::from(DM_HISTORY_PAGE_SIZE) {
            page.pop();
            page.last()
                .map(|m| format!("{}:{}", m.created_at_ms, m.message_id))
        } else {
            None
        };
        let messages = page
            .iter()
            .rev()
            .map(|message| self.dm_view(&rt.vault, message))
            .collect::<Result<Vec<_>>>()?;
        Ok(json!({ "messages": messages, "next_before": next_before }))
    }

    pub(crate) async fn list_pending_dms(&self, before: Option<&str>) -> Result<serde_json::Value> {
        const PAGE_SIZE: u16 = 32;
        let before = before.map(parse_dm_before_cursor).transpose()?;
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let mut messages =
            rt.vault
                .list_pending_dms(&rt.account_id_str, before.as_ref(), PAGE_SIZE + 1)?;
        let mut next_before = None;
        if messages.len() > usize::from(PAGE_SIZE) {
            messages.truncate(usize::from(PAGE_SIZE));
            next_before = messages
                .last()
                .map(|last| format!("{}:{}", last.created_at_ms, last.message_id));
        }
        let mut response = json!({ "messages": messages, "next_before": next_before });
        for (index, pending) in messages.iter().enumerate() {
            if pending.retry.is_some()
                && let Some(hold) =
                    self.retry_hold(&rt.vault, &format!("dm:{}", pending.message_id))?
            {
                response["messages"][index]["retry_held"] = json!(true);
                if matches!(hold, DaemonError::UnreadableRetry) {
                    response["messages"][index]["retry_unreadable"] = json!(true);
                }
            }
            if pending.receipt_state == ReceiptState::AcceptedByCarrier
                && rt.vault.dm_storage_acknowledged(&pending.message_id)?
            {
                response["messages"][index]["receipt_state"] = json!("stored_remotely");
            }
        }
        Ok(response)
    }

    pub(crate) async fn search_saved_history(
        self: &Arc<Self>,
        query: &str,
        scope: SavedHistorySearch,
        before: Option<&str>,
    ) -> Result<serde_json::Value> {
        let query = query.trim();
        if query.is_empty() || query.chars().count() > 200 {
            return Err(DaemonError::InvalidInput(
                "enter up to 200 characters to search saved messages".into(),
            ));
        }
        let before = before.map(parse_dm_before_cursor).transpose()?;
        let (vault, mut session, space_before, blocks_before) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            (
                Arc::clone(&rt.vault),
                rt.session_lifetime.subscribe(),
                scope.active_space_epoch(rt)?,
                rt.dm_blocks_revision,
            )
        };
        let permit = Arc::clone(&self.history_search_slot)
            .try_acquire_owned()
            .map_err(|_| {
                DaemonError::Conflict("saved history search already in progress".into())
            })?;
        let core = Arc::clone(self);
        let worker_session = session.clone();
        let term = Zeroizing::new(query.to_string());
        #[derive(serde::Serialize)]
        #[serde(untagged)]
        enum SearchMatches {
            Dms(Vec<DmSearchMatch>),
            Channel(Vec<SavedMessageMatch>),
            Space(Vec<SpaceSearchMatch>),
        }
        let worker_scope = scope.clone();
        let (matches, next) = during_vault_session(&mut session, async move {
            tokio::task::spawn_blocking(move || {
                let _permit = permit;
                let _core = core;
                require_vault_session(&worker_session)?;
                let cancelled = || worker_session.has_changed().is_err();
                let (matches, next) = match worker_scope {
                    SavedHistorySearch::Dms(contact_id) => {
                        let page = vault.search_dm_message_page(
                            &term,
                            contact_id.as_deref(),
                            before.as_ref(),
                            cancelled,
                        )?;
                        (SearchMatches::Dms(page.matches), page.next)
                    }
                    SavedHistorySearch::Channel(channel_id) => {
                        let page = vault.search_channel_message_page(
                            &term,
                            &channel_id,
                            before.as_ref(),
                            cancelled,
                        )?;
                        (SearchMatches::Channel(page.matches), page.next)
                    }
                    SavedHistorySearch::Space(space_id) => {
                        let page = vault.search_space_message_page(
                            &term,
                            &space_id,
                            before.as_ref(),
                            cancelled,
                        )?;
                        (SearchMatches::Space(page.matches), page.next)
                    }
                };
                require_vault_session(&worker_session)?;
                Ok((matches, next))
            })
            .await
            .map_err(|_| DaemonError::Io)?
        })
        .await?;
        let guard = self.unlocked.lock().await;
        require_vault_session(&session)?;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        if matches!(scope, SavedHistorySearch::Dms(_)) && blocks_before != rt.dm_blocks_revision {
            return Err(DaemonError::Conflict(
                "DM contacts changed during search.".into(),
            ));
        }
        if scope.active_space_epoch(rt)? != space_before {
            return Err(DaemonError::Conflict(
                "Space membership changed during search".into(),
            ));
        }
        let next = next.map(|cursor| format!("{}:{}", cursor.created_at_ms, cursor.message_id));
        Ok(json!({ "matches": matches, "next": next }))
    }

    fn prepare_outbound_dm_locked(
        rt: &mut UnlockedRuntime,
        contact_id: &str,
        req: SendDmRequest,
        operation: Option<(&[u8; 16], &[u8; 32])>,
    ) -> Result<(Arc<str>, PrivateRoute, AppMessage, Arc<VaultDb>)> {
        let contact = rt.authorized_dm_contact(contact_id)?;
        rt.check_attachment_audience(MessageScopeKind::Dm, contact_id, &req.attachments)?;
        let peer_account_id = AccountId::from_wbg0_string(&contact.contact_id)?;
        let dest_route = PrivateRoute::from_bytes(&contact.route_blob)?;
        let sess_rec = rt
            .vault
            .get_dm_session(contact_id)?
            .ok_or_else(|| DaemonError::NotFound(format!("dm_session {contact_id}")))?;
        let mut session = DoubleRatchetSession::from_bytes(&sess_rec.ratchet_state_bytes)?;

        let seq = rt.vault.next_local_seq()?;
        let msg_id = format!("dm-{seq}-{}", random_hex_8()?);
        let now_ms = unix_ms();
        let mut receipt_key = DmReceiptKey([0u8; 32]);
        getrandom::getrandom(&mut receipt_key.0).map_err(|_| DaemonError::Io)?;

        let wire = DmWirePayload::Chat {
            message_id: msg_id.clone(),
            sender_alias: rt.alias.clone(),
            body: req.body.clone(),
            reply_to_id: req.reply_to_id.clone(),
            attachments: req.attachments.clone(),
            embed: req.embed.clone(),
            created_at_ms: now_ms,
            receipt_key: Some(receipt_key.clone()),
            sender_route_bytes: rt.private_route.to_bytes()?,
        };
        let wire_bytes = Zeroizing::new(encode_cbor_vec(&wire)?);
        let ratchet_msg = session.encrypt(&wire_bytes)?;

        let next_session = DmSessionRecord {
            contact_id: contact_id.to_string(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: now_ms,
        };

        let attachments_json = serde_json::to_string(&req.attachments)?;
        let embed_json = match &req.embed {
            Some(e) => serde_json::to_string(e)?,
            None => String::new(),
        };
        let record = MessageRecord {
            message_id: msg_id.clone(),
            scope_kind: MessageScopeKind::Dm,
            scope_id: contact_id.to_string(),
            thread_root_id: None,
            reply_to_id: req.reply_to_id,
            sender_id: rt.account_id_str.clone(),
            sender_alias: rt.alias.clone(),
            body: req.body,
            attachments_json,
            embed_json,
            receipt_state: ReceiptState::QueuedLocal,
            deleted: false,
            created_at_ms: now_ms,
            edited_at_ms: None,
        };
        let my_route_bytes = rt.private_route.to_bytes()?;
        let wire_payload_bytes = wrap_dm_ratchet_payload_for_contact(
            &contact,
            &my_route_bytes,
            &ratchet_msg.to_bytes()?,
        )?;
        let frame = AppMessage::DmRatchetFrame {
            sender_id: rt.account_id.to_bytes(),
            recipient_id: peer_account_id.to_bytes(),
            msg_id: msg_id.clone(),
            payload: wire_payload_bytes,
        };
        let task_bytes = encode_cbor_vec(&OutboxJournalTask::DmDelivery {
            msg_id: msg_id.clone(),
            contact_id: contact_id.to_string(),
            message: frame.clone(),
            tunnel_only: crate::dm_route::is_relay_tunnel_route(&rt.private_route, true),
        })?;
        let entry = OutboxEntry {
            entry_id: format!("dm:{msg_id}"),
            target_id: contact_id.to_string(),
            packet_bytes: task_bytes,
            attempts: 0,
            next_retry_ms: now_ms,
            created_at_ms: now_ms,
        };
        rt.vault.commit_outbound_dm_with_operation(
            &next_session,
            &record,
            &entry,
            &receipt_key.0,
            operation,
        )?;
        rt.finish_attachment_drafts(&req.attachments);

        let msg_id = Arc::<str>::from(msg_id);
        rt.initial_dm_sends
            .insert(entry.entry_id, Arc::downgrade(&msg_id));
        Ok((msg_id, dest_route, frame, Arc::clone(&rt.vault)))
    }

    pub(crate) async fn send_dm(
        &self,
        contact_id: &str,
        mut req: SendDmRequest,
    ) -> Result<MessageEnvelopeResponse> {
        if req.body.trim().is_empty()
            && req.attachments.is_empty()
            && req.reused_gifs.is_empty()
            && req.reused_videos.is_empty()
            && req.reused_images.is_empty()
            && req.reused_commons.is_empty()
            && req.embed.is_none()
        {
            return Err(DaemonError::InvalidInput(
                "DM message must include body, attachment, or embed".to_string(),
            ));
        }

        let operation = if let Some(value) = &req.operation_id {
            let id = parse_dm_operation_id(value)?;
            let original = (
                contact_id,
                &req.body,
                &req.reply_to_id,
                &req.attachments,
                &req.reused_gifs,
                &req.reused_commons,
                &req.embed,
            );
            // Preserve the original digest inputs for existing operations.
            let original = Zeroizing::new(if !req.reused_images.is_empty() {
                serde_json::to_vec(&(original, &req.reused_videos, &req.reused_images))?
            } else if req.reused_videos.is_empty() {
                serde_json::to_vec(&original)?
            } else {
                serde_json::to_vec(&(original, &req.reused_videos))?
            });
            Some((id, *blake3::hash(&original).as_bytes()))
        } else {
            None
        };

        let operation = operation.as_ref().map(|(id, digest)| (id, digest));
        let (msg_id, dest_route, frame, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            rt.ensure_dm_allowed(contact_id)?;
            if let Some(message) = self.replay_dm_send(rt, contact_id, operation)? {
                return Ok(MessageEnvelopeResponse { message });
            }
            self.require_private_tunnel(&rt.private_route)?;
            let references =
                req.reused_gifs
                    .iter()
                    .map(|reference| (reference, SavedDmMedia::Gif))
                    .chain(req.reused_videos.iter().map(|reference| {
                        (reference, SavedDmMedia::UploadedVideo(&reference.blob_cid))
                    }))
                    .chain(req.reused_images.iter().map(|reference| {
                        (reference, SavedDmMedia::UploadedImage(&reference.blob_cid))
                    }))
                    .chain(req.reused_commons.iter().map(|item| {
                        (
                            &item.reference,
                            SavedDmMedia::Commons {
                                url: &item.url,
                                expected_revision: None,
                            },
                        )
                    }));
            for (reference, selection) in references {
                let (source_contact, mut attachment) = saved_dm_media(
                    rt,
                    &reference.message_id,
                    reference.attachment_index,
                    selection,
                )?;
                if source_contact != contact_id {
                    return Err(DaemonError::Forbidden(
                        "the attachment belongs to another DM".into(),
                    ));
                }
                require_attachment_cid(&attachment, &reference.blob_cid)?;
                // A saved selection reuses this file alone. A pairing belongs
                // only to the original message, even within the same DM.
                attachment.smaller_video_for = None;
                if let Some(text) = reference.alt_text.as_deref().map(str::trim) {
                    attachment.alt_text = (!text.is_empty()).then(|| text.to_owned());
                }
                if !req.attachments.iter().any(|staged| staged == &attachment) {
                    req.attachments.push(attachment);
                }
            }
            Self::prepare_outbound_dm_locked(rt, contact_id, req, operation)?
        };
        self.deliver_outbound_dm(contact_id, msg_id, dest_route, frame, vault_arc)
            .await
    }

    fn replay_dm_send(
        &self,
        rt: &UnlockedRuntime,
        contact_id: &str,
        operation: Option<(&[u8; 16], &[u8; 32])>,
    ) -> Result<Option<MessageView>> {
        let Some((id, digest)) = operation else {
            return Ok(None);
        };
        let Some((message_id, recorded)) = rt.vault.get_dm_send_operation(id)? else {
            return Ok(None);
        };
        if recorded.as_deref() != Some(digest.as_slice()) {
            return Err(DaemonError::Conflict(
                "the direct send operation was already used or deleted".into(),
            ));
        }
        let record = rt
            .vault
            .get_message(&message_id)?
            .filter(|message| {
                !message.deleted
                    && message.scope_kind == MessageScopeKind::Dm
                    && message.scope_id == contact_id
                    && message.sender_id == rt.account_id_str
            })
            .ok_or_else(|| {
                DaemonError::Conflict("the previous direct send is unavailable".into())
            })?;
        Ok(Some(self.dm_view(&rt.vault, &record)?))
    }

    fn retry_hold(&self, vault: &VaultDb, entry_id: &str) -> Result<Option<DaemonError>> {
        let Some(entry) = vault.get_outbox_entry(entry_id)? else {
            return Ok(None);
        };
        Ok(
            match decode_cbor_slice::<OutboxJournalTask>(&entry.packet_bytes) {
                Err(_) => Some(DaemonError::UnreadableRetry),
                Ok(task) if self.network.relay_only() && !task.permits_router_only() => {
                    Some(DaemonError::RouterOnlyHold)
                }
                Ok(_) => None,
            },
        )
    }

    pub(crate) async fn request_dm_retry(&self, message_id: &str) -> Result<bool> {
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
        let record = rt
            .vault
            .get_message(message_id)?
            .filter(|msg| {
                msg.scope_kind == MessageScopeKind::Dm && msg.sender_id == rt.account_id_str
            })
            .ok_or_else(|| DaemonError::NotFound("outgoing direct message".into()))?;
        rt.ensure_dm_allowed(&record.scope_id)?;
        let entry_id = format!("dm:{message_id}");
        if record.deleted
            || record.receipt_state.is_recipient_confirmed()
            || !rt.vault.has_outbox_entry(&entry_id)?
        {
            return Ok(false);
        }

        if let Some(hold) = self.retry_hold(&rt.vault, &entry_id)? {
            return Err(hold);
        }
        if rt
            .initial_dm_sends
            .get(&entry_id)
            .is_some_and(|id| id.strong_count() != 0)
        {
            return Err(DaemonError::DmSendInProgress);
        }
        let mut last_retry = self.last_manual_dm_retry.lock().await;
        if last_retry.is_some_and(|last| last.elapsed() < MANUAL_DM_RETRY_INTERVAL) {
            return Err(DaemonError::Conflict(
                "a delivery retry was just requested".into(),
            ));
        }
        let scheduled = rt
            .vault
            .expedite_outbox_retry(&entry_id, &record.scope_id, unix_ms())?;
        if scheduled {
            *last_retry = Some(Instant::now());
            self.outbox_notify.notify_one();
        }
        Ok(scheduled)
    }

    fn dm_receipt_label(vault: &VaultDb, id: &str, state: ReceiptState) -> Result<&'static str> {
        if state == ReceiptState::AcceptedByCarrier && vault.dm_storage_acknowledged(id)? {
            return Ok("StoredRemotely");
        }
        Ok(format_receipt_pascal(state))
    }

    fn record_dm_forwarding(&self, vault: &VaultDb, id: &str, stored: bool) -> Result<()> {
        let state = vault.record_carrier_acceptance(id)?;
        if stored && state == ReceiptState::AcceptedByCarrier {
            vault.record_dm_storage_ack(id)?;
        }
        let label = Self::dm_receipt_label(vault, id, state)?;
        self.emit_event(
            "dm_receipt",
            json!({ "message_id": id, "state": label, "receipt_state": label }),
        );
        Ok(())
    }

    async fn deliver_outbound_dm(
        &self,
        contact_id: &str,
        msg_id: Arc<str>,
        dest_route: PrivateRoute,
        frame: AppMessage,
        vault_arc: Arc<VaultDb>,
    ) -> Result<MessageEnvelopeResponse> {
        // Neither a successful write nor a mailbox report confirms delivery.
        if let Ok(stored) = self
            .send_dm_frame_report(contact_id, &dest_route, frame, &vault_arc)
            .await
        {
            let now_ms = unix_ms();
            let _ = vault_arc.mark_outbox_attempt(
                &format!("dm:{msg_id}"),
                now_ms.saturating_add(OUTBOX_DM_ACK_RETRY_MS),
            );
            self.record_dm_forwarding(&vault_arc, &msg_id, stored)?;
        } else if !vault_arc.dm_blocked(contact_id)? {
            let now_ms = unix_ms();
            let _ = vault_arc.mark_outbox_attempt(
                &format!("dm:{msg_id}"),
                now_ms.saturating_add(OUTBOX_PUSH_RETRY_MS),
            );
            self.watch_dm_path(contact_id, &dest_route).await;
        }

        let guard = self.unlocked.lock().await;
        if !guard
            .as_ref()
            .is_some_and(|rt| Arc::ptr_eq(&rt.vault, &vault_arc))
        {
            return Err(DaemonError::VaultLocked);
        }
        let stored = vault_arc
            .get_message(&msg_id)?
            .ok_or_else(|| DaemonError::NotFound(msg_id.to_string()))?;
        let view = self.dm_view(&vault_arc, &stored)?;
        self.emit_event(
            "dm_message",
            json!({
                "contact_id": contact_id,
                "message": view,
            }),
        );
        Ok(MessageEnvelopeResponse { message: view })
    }

    pub(crate) async fn mark_dm_read(
        &self,
        contact_id: &str,
        req: MarkReadRequest,
        share_read: bool,
    ) -> Result<MarkReadResponse> {
        let has_receipt = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            rt.ensure_dm_allowed(contact_id)?;
            let contact = rt
                .vault
                .get_contact(contact_id)?
                .ok_or_else(|| DaemonError::NotFound(format!("contact {contact_id}")))?;
            let msg = rt
                .vault
                .get_message(&req.message_id)?
                .ok_or_else(|| DaemonError::NotFound(req.message_id.clone()))?;
            if msg.scope_kind != MessageScopeKind::Dm
                || msg.scope_id != contact_id
                || msg.sender_id != contact_id
                || msg.deleted
            {
                return Err(DaemonError::InvalidInput(
                    "only a received, undeleted DM can be marked read".to_string(),
                ));
            }
            let ack = if share_read
                && crate::types::DevicePrivacy::load(&rt.vault).share_read_receipts()
                && !rt.vault.dm_read_is_private(&req.message_id)?
            {
                Self::dm_receipt_ack(
                    &rt.vault,
                    rt.account_id.to_bytes(),
                    contact_id,
                    &req.message_id,
                    3,
                )?
            } else {
                None
            };
            let receipt = ack
                .map(|message| {
                    self.route_push_outbox_entry(
                        format!("ack-3:{}", req.message_id),
                        Some(contact_id.to_owned()),
                        Some(&PrivateRoute::from_bytes(&contact.route_blob)?),
                        message,
                        0,
                    )
                })
                .transpose()?;
            rt.vault.commit_dm_read(&req.message_id, receipt.as_ref())?;
            receipt.is_some()
        };

        self.emit_event(
            "dm_receipt",
            json!({
                "message_id": req.message_id,
                "state": "ReadByRecipient",
                "receipt_state": "ReadByRecipient",
                "local_read": true,
            }),
        );

        if has_receipt {
            self.outbox_notify.notify_one();
        }

        Ok(MarkReadResponse { updated: true })
    }

    fn validate_decrypted_dm_payload(
        recipient_account_id_str: &str,
        sender_desc: &IdentityDescriptor,
        sender_id_bytes: &[u8; 32],
        outer_msg_id: &str,
        decoded: &DmWirePayload,
    ) -> Result<()> {
        match decoded {
            DmWirePayload::SessionPrime { .. }
            | DmWirePayload::Typing { .. }
            | DmWirePayload::DirectCall { .. }
            | DmWirePayload::SeedNotice { .. }
            | DmWirePayload::WatchSync { .. } => Ok(()),
            DmWirePayload::Chat { message_id, .. } => {
                if message_id != outer_msg_id {
                    return Err(DaemonError::InvalidInput(
                        "DM outer/inner msg_id mismatch".to_string(),
                    ));
                }
                Ok(())
            }
            DmWirePayload::Edit {
                message_id,
                new_body,
                edited_at_ms,
                author_sig,
                ..
            } => {
                let sig_arr: [u8; 64] = author_sig.as_slice().try_into().map_err(|_| {
                    DaemonError::InvalidInput("invalid DM edit signature length".to_string())
                })?;
                let transcript = edit_signing_transcript(
                    "dm",
                    recipient_account_id_str,
                    message_id,
                    sender_id_bytes,
                    new_body,
                    *edited_at_ms,
                );
                sender_desc.verify_message(&transcript, &sig_arr)?;
                Ok(())
            }
        }
    }

    fn apply_decrypted_dm_payload_locked(
        rt: &mut UnlockedRuntime,
        contact: &mut ContactRecord,
        session: &DmSessionRecord,
        decoded: DmWirePayload,
    ) -> Result<InboundDmOutcome> {
        let sender_route = match &decoded {
            DmWirePayload::SeedNotice { .. } => {
                return Self::store_authenticated_dm_locked(rt, contact, session, decoded);
            }
            DmWirePayload::SessionPrime {
                sender_route_bytes, ..
            }
            | DmWirePayload::Chat {
                sender_route_bytes, ..
            }
            | DmWirePayload::Edit {
                sender_route_bytes, ..
            }
            | DmWirePayload::Typing {
                sender_route_bytes, ..
            }
            | DmWirePayload::DirectCall {
                sender_route_bytes, ..
            }
            | DmWirePayload::WatchSync {
                sender_route_bytes, ..
            } => sender_route_bytes,
        };
        if rt.roster().managed() {
            rt.check_mesh_route(
                &contact.contact_id,
                &PrivateRoute::from_bytes(sender_route)?,
            )?;
        }
        if PrivateRoute::from_bytes(sender_route).is_ok() {
            contact.route_blob.clone_from(sender_route);
            contact.updated_at_ms = session.updated_at_ms;
        }
        Self::store_authenticated_dm_locked(rt, contact, session, decoded)
    }

    fn store_authenticated_dm_locked(
        rt: &mut UnlockedRuntime,
        contact: &ContactRecord,
        session: &DmSessionRecord,
        decoded: DmWirePayload,
    ) -> Result<InboundDmOutcome> {
        let sender_id_str = contact.contact_id.as_str();
        if !matches!(
            &decoded,
            DmWirePayload::Chat { .. }
                | DmWirePayload::Edit { .. }
                | DmWirePayload::SeedNotice { .. }
        ) {
            rt.vault.commit_inbound_dm(session, contact, None)?;
        }
        match decoded {
            DmWirePayload::SessionPrime { .. } => Ok(InboundDmOutcome::Prime),
            DmWirePayload::SeedNotice {
                message_id,
                attachment_index,
                sent_at_ms,
                sender_route_bytes,
            } => {
                // Even an expired or inapplicable hint consumes its ratchet
                // step. It cannot create a message, receipt or contact update.
                rt.vault.put_dm_session(session)?;
                let now_ms = unix_ms();
                if !sender_route_bytes.is_empty()
                    || sent_at_ms > now_ms.saturating_add(WATCH_SYNC_CLOCK_SKEW_MS)
                    || now_ms.saturating_sub(sent_at_ms) > SEED_NOTICE_LIFETIME_MS
                    || !rt
                        .authorized_dm_contact(sender_id_str)
                        .is_ok_and(|peer| peer.verified)
                    || !dm_attachment(rt, &message_id, attachment_index)
                        .is_ok_and(|(peer, _)| peer == sender_id_str)
                {
                    return Ok(InboundDmOutcome::Prime);
                }
                Ok(InboundDmOutcome::SeedNotice {
                    message_id,
                    attachment_index,
                    sent_at_ms,
                })
            }
            DmWirePayload::DirectCall {
                attempt,
                offer,
                sequence,
                sent_at_ms,
                ..
            } => {
                let Some((room_id, participants)) =
                    rt.receive_direct_call(sender_id_str, attempt, offer, sequence, sent_at_ms)?
                else {
                    return Ok(InboundDmOutcome::Prime);
                };
                Ok(InboundDmOutcome::CallState {
                    room_id,
                    participants,
                })
            }
            DmWirePayload::Chat {
                message_id,
                sender_alias,
                body,
                reply_to_id,
                mut attachments,
                embed,
                created_at_ms,
                receipt_key,
                ..
            } => {
                let reply_route = PrivateRoute::from_bytes(&contact.route_blob)?;
                sanitize_video_choices(MessageScopeKind::Dm, &mut attachments);
                let attachments_json = serde_json::to_string(&attachments)?;
                let embed_json = match &embed {
                    Some(e) => serde_json::to_string(e)?,
                    None => String::new(),
                };
                let rec = MessageRecord {
                    message_id: message_id.clone(),
                    scope_kind: MessageScopeKind::Dm,
                    scope_id: sender_id_str.to_string(),
                    thread_root_id: None,
                    reply_to_id,
                    sender_id: sender_id_str.to_string(),
                    sender_alias: if sender_alias.trim().is_empty() {
                        contact.alias.clone()
                    } else {
                        sender_alias
                    },
                    body,
                    attachments_json,
                    embed_json,
                    receipt_state: ReceiptState::DeliveredToRecipient,
                    deleted: false,
                    created_at_ms,
                    edited_at_ms: None,
                };
                rt.vault.commit_inbound_dm(
                    session,
                    contact,
                    Some((&rec, receipt_key.as_ref().map(|key| &key.0))),
                )?;
                let stored = rt
                    .vault
                    .get_message(&message_id)?
                    .ok_or_else(|| DaemonError::NotFound(message_id))?;
                let view = Self::build_message_view(&rt.vault, &stored)?;
                Ok(InboundDmOutcome::Chat {
                    reply_route,
                    view: Box::new(view),
                })
            }
            DmWirePayload::Edit {
                message_id,
                new_body,
                edited_at_ms,
                ..
            } => {
                if rt.vault.commit_inbound_dm_edit(
                    session,
                    contact,
                    &message_id,
                    &new_body,
                    edited_at_ms,
                )? {
                    Ok(InboundDmOutcome::Edit {
                        message_id,
                        body: new_body,
                        edited_at_ms,
                        scope_id: sender_id_str.to_string(),
                    })
                } else {
                    Ok(InboundDmOutcome::Prime)
                }
            }
            DmWirePayload::Typing { sender_alias, .. } => {
                let resolved_alias = if sender_alias.trim().is_empty() {
                    contact.alias.clone()
                } else {
                    sender_alias
                };
                Ok(InboundDmOutcome::Typing {
                    sender_id: sender_id_str.to_string(),
                    sender_alias: resolved_alias,
                })
            }
            DmWirePayload::WatchSync {
                sent_at_ms,
                sequence,
                request,
                ..
            } => {
                let now_ms = unix_ms();
                if sent_at_ms > now_ms.saturating_add(WATCH_SYNC_CLOCK_SKEW_MS)
                    || now_ms.saturating_sub(sent_at_ms) > WATCH_SYNC_LIFETIME_MS
                    || sequence == 0
                    || !valid_watch_signal(&request)
                    || !is_dm_video_target(&rt.vault, sender_id_str, &request)?
                {
                    return Ok(InboundDmOutcome::Prime);
                }
                Ok(InboundDmOutcome::WatchSync {
                    contact_id: sender_id_str.to_string(),
                    sequence,
                    sent_at_ms,
                    request,
                })
            }
        }
    }

    fn bootstrap_and_decrypt_inbound_direct_x3dh_locked(
        rt: &mut UnlockedRuntime,
        sender_id: AccountId,
        sender_id_bytes: &[u8; 32],
        sender_id_str: &str,
        msg_id: &str,
        env: &DirectX3dhEnvelope,
    ) -> Result<(ContactView, InboundDmOutcome)> {
        let bootstrap = &env.bootstrap;
        let initiator_desc = IdentityDescriptor::from_bytes(&bootstrap.initiator_descriptor_bytes)?;
        if bootstrap.x3dh_header.sender_identity != initiator_desc
            || initiator_desc.account_id() != sender_id
        {
            return Err(DaemonError::InvalidInput(
                "direct X3DH initiator identity mismatch".to_string(),
            ));
        }
        if sender_id == rt.account_id {
            return Err(DaemonError::InvalidInput(
                "direct X3DH self-bootstrap rejected".to_string(),
            ));
        }
        if bootstrap.x3dh_header.one_time_prekey_id.is_some() {
            return Err(DaemonError::InvalidInput(
                "direct X3DH bootstrap must not reference a one-time prekey".to_string(),
            ));
        }
        let _ = PrivateRoute::from_bytes(&bootstrap.initiator_route_bytes)?;

        let spk_rec = rt
            .vault
            .get_prekey(PreKeyKind::Signed, bootstrap.x3dh_header.signed_prekey_id)?
            .ok_or_else(|| DaemonError::NotFound("signed prekey".to_string()))?;
        let spk = reconstruct_signed_prekey(&spk_rec)?;

        let shared_root = x3dh_respond(
            &X3dhRecipientKeys {
                identity: &rt.identity,
                signed_prekey: &spk,
                one_time_prekey: None,
            },
            &initiator_desc,
            &bootstrap.x3dh_header,
        )?;

        let mut session = DoubleRatchetSession::new_responder_for_pair(
            &shared_root,
            &spk,
            rt.account_id,
            sender_id,
        );

        // Authenticate `ratchet_bytes` under the X3DH-derived `DoubleRatchetSession` BEFORE any
        // `VaultDb` or `UnlockedRuntime` mutation so an unauthenticated sender claiming another
        // user's `IdentityDescriptor` cannot poison contacts or sessions.
        let ratchet_msg = RatchetMessage::from_bytes(&env.ratchet_bytes)?;
        let plain = Zeroizing::new(session.decrypt(&ratchet_msg)?);
        let decoded: DmWirePayload = decode_cbor_slice(&plain)?;
        if matches!(decoded, DmWirePayload::SeedNotice { .. }) {
            return Err(DaemonError::Forbidden(
                "An established DM session is required.".into(),
            ));
        }
        Self::validate_decrypted_dm_payload(
            &rt.account_id_str,
            &initiator_desc,
            sender_id_bytes,
            msg_id,
            &decoded,
        )?;

        let pair_safety = safety_code(&rt.descriptor, &initiator_desc);
        let alias =
            sanitize_alias(&bootstrap.initiator_alias).unwrap_or_else(|_| "peer".to_string());
        let now_ms = unix_ms();

        let mut contact_rec = ContactRecord {
            contact_id: sender_id_str.to_string(),
            alias: alias.clone(),
            descriptor_cbor: bootstrap.initiator_descriptor_bytes.clone(),
            safety_code: pair_safety,
            verified: false,
            route_blob: bootstrap.initiator_route_bytes.clone(),
            dht_record_cap_opt: None,
            updated_at_ms: now_ms,
        };
        let next_session = DmSessionRecord {
            contact_id: sender_id_str.to_string(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: now_ms,
        };
        let contact_view = contact_record_to_view(&contact_rec)?;
        let outcome =
            Self::apply_decrypted_dm_payload_locked(rt, &mut contact_rec, &next_session, decoded)?;
        rt.known_endpoints.insert(
            sender_id_str.to_string(),
            KnownPeerEndpoint {
                account_id: contact_rec.contact_id.clone(),
                alias,
                descriptor_bytes: bootstrap.initiator_descriptor_bytes.clone(),
                route_bytes: std::mem::take(&mut contact_rec.route_blob),
            },
        );
        let _ = Self::save_runtime_bundle(rt);
        Ok((contact_view, outcome))
    }

    fn authenticate_established_dm(
        rt: &UnlockedRuntime,
        contact: &ContactRecord,
        sender_id_bytes: &[u8; 32],
        sender_id_str: &str,
        msg_id: &str,
        payload: &[u8],
    ) -> Result<(DmSessionRecord, DmWirePayload)> {
        let sess_rec = rt
            .vault
            .get_dm_session(sender_id_str)?
            .ok_or_else(|| DaemonError::NotFound(format!("dm_session {sender_id_str}")))?;
        let mut session = DoubleRatchetSession::from_bytes(&sess_rec.ratchet_state_bytes)?;
        let ratchet_msg = RatchetMessage::from_bytes(payload)?;
        let plain = Zeroizing::new(session.decrypt(&ratchet_msg)?);
        let decoded: DmWirePayload = decode_cbor_slice(&plain)?;
        let sender_desc = IdentityDescriptor::from_bytes(&contact.descriptor_cbor)?;
        Self::validate_decrypted_dm_payload(
            &rt.account_id_str,
            &sender_desc,
            sender_id_bytes,
            msg_id,
            &decoded,
        )?;
        let now_ms = unix_ms();

        let next_session = DmSessionRecord {
            contact_id: sender_id_str.to_string(),
            ratchet_state_bytes: session.to_bytes()?,
            updated_at_ms: now_ms,
        };

        Ok((next_session, decoded))
    }

    fn decrypt_and_store_inbound_dm_locked(
        rt: &mut UnlockedRuntime,
        mut contact: ContactRecord,
        sender_id_bytes: &[u8; 32],
        sender_id_str: &str,
        msg_id: &str,
        payload: &[u8],
    ) -> Result<InboundDmOutcome> {
        let (next_session, decoded) = Self::authenticate_established_dm(
            rt,
            &contact,
            sender_id_bytes,
            sender_id_str,
            msg_id,
            payload,
        )?;
        // Keep the established ratchet in sync without accepting content,
        // publishing receipts or replacing a trusted route while blocked.
        if rt.vault.dm_blocked(sender_id_str)? {
            rt.vault.put_dm_session(&next_session)?;
            return Ok(InboundDmOutcome::Prime);
        }

        if contact
            .dht_record_cap_opt
            .as_deref()
            .is_some_and(|b| b.starts_with(DIRECT_X3DH_BOOT_MARKER))
        {
            contact.dht_record_cap_opt = None;
            contact.updated_at_ms = next_session.updated_at_ms;
        }

        Self::apply_decrypted_dm_payload_locked(rt, &mut contact, &next_session, decoded)
    }

    #[allow(clippy::too_many_lines)]
    async fn handle_inbound_dm_frame(
        &self,
        sender_id_bytes: [u8; 32],
        recipient_id_bytes: [u8; 32],
        msg_id: &str,
        payload: &[u8],
    ) -> Result<()> {
        enum FrameAction {
            DuplicateAck {
                my_id_bytes: [u8; 32],
                route: PrivateRoute,
                code: u8,
                vault: Arc<VaultDb>,
            },
            Processed {
                new_contact: Option<Box<ContactView>>,
                verified_relay_hints: Vec<String>,
                outcome: InboundDmOutcome,
                my_id_bytes: [u8; 32],
                vault: Arc<VaultDb>,
            },
        }

        let sender_id = AccountId(sender_id_bytes);
        let sender_id_str = sender_id.to_wbg0_string();

        let direct_x3dh_env = if payload.starts_with(DIRECT_X3DH_MAGIC) {
            let env: DirectX3dhEnvelope = decode_cbor_slice(&payload[DIRECT_X3DH_MAGIC.len()..])?;
            Some(env)
        } else {
            None
        };
        let ratchet_bytes: &[u8] = match &direct_x3dh_env {
            Some(env) => &env.ratchet_bytes,
            None => payload,
        };

        let action = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            if rt.account_id.to_bytes() != recipient_id_bytes {
                return Ok(());
            }
            rt.check_mesh_account(&sender_id_str)?;
            if rt.roster().managed() && direct_x3dh_env.is_some() {
                return Err(membership::denied());
            }

            let existing_contact = rt.vault.get_contact(&sender_id_str)?;
            if existing_contact.is_none() && rt.vault.request_sender_blocked(&sender_id_str)? {
                return Ok(());
            }
            if let Some(contact) = &existing_contact {
                rt.check_mesh_contact(contact)?;
            }
            let has_session = rt.vault.get_dm_session(&sender_id_str)?.is_some();

            if existing_contact.is_none() || !has_session {
                if rt.vault.dm_blocked(&sender_id_str)? {
                    return Ok(());
                }
                let Some(ref env) = direct_x3dh_env else {
                    return Ok(());
                };
                let (view, outcome) = Self::bootstrap_and_decrypt_inbound_direct_x3dh_locked(
                    rt,
                    sender_id,
                    &sender_id_bytes,
                    &sender_id_str,
                    msg_id,
                    env,
                )?;
                FrameAction::Processed {
                    new_contact: Some(Box::new(view)),
                    verified_relay_hints: env.bootstrap.relay_hints.clone(),
                    outcome,
                    my_id_bytes: rt.account_id.to_bytes(),
                    vault: Arc::clone(&rt.vault),
                }
            } else {
                let Some(contact) = existing_contact else {
                    return Ok(());
                };

                // If we already decrypted and stored `msg_id` earlier (sender outbox retry),
                // re-emit `DmReceiptAck` idempotently!
                if let Some(existing) = rt.vault.get_message(msg_id)? {
                    if rt.vault.dm_blocked(&sender_id_str)? {
                        return Ok(());
                    }
                    if existing.scope_kind != MessageScopeKind::Dm
                        || existing.scope_id != sender_id_str
                        || existing.sender_id != sender_id_str
                    {
                        return Ok(());
                    }
                    // A sender retry can always confirm delivery. A private
                    // local read must never turn it into a read acknowledgment.
                    let code = if existing.receipt_state == ReceiptState::ReadByRecipient
                        && !rt.vault.dm_read_is_private(msg_id)?
                    {
                        3
                    } else {
                        2
                    };
                    let route = PrivateRoute::from_bytes(&contact.route_blob)?;
                    FrameAction::DuplicateAck {
                        my_id_bytes: rt.account_id.to_bytes(),
                        route,
                        code,
                        vault: Arc::clone(&rt.vault),
                    }
                } else {
                    #[cfg(all(test, feature = "android-app"))]
                    if self.test_inbound_dm_disk_full.load(Ordering::Relaxed) {
                        return Err(DaemonError::DiskFull);
                    }
                    let outcome = Self::decrypt_and_store_inbound_dm_locked(
                        rt,
                        contact,
                        &sender_id_bytes,
                        &sender_id_str,
                        msg_id,
                        ratchet_bytes,
                    )?;
                    FrameAction::Processed {
                        new_contact: None,
                        verified_relay_hints: Vec::new(),
                        outcome,
                        my_id_bytes: rt.account_id.to_bytes(),
                        vault: Arc::clone(&rt.vault),
                    }
                }
            }
        };

        match action {
            FrameAction::DuplicateAck {
                my_id_bytes,
                route,
                code,
                vault,
            } => {
                self.send_dm_receipt_ack(&vault, my_id_bytes, &sender_id_str, &route, msg_id, code)
                    .await
            }
            FrameAction::Processed {
                new_contact,
                verified_relay_hints,
                outcome,
                my_id_bytes,
                vault,
            } => {
                if !verified_relay_hints.is_empty() {
                    self.connect_relay_hints(&verified_relay_hints).await;
                }
                if let Some(contact_view) = new_contact {
                    self.emit_event("contact_updated", json!({ "contact": contact_view }));
                }
                match outcome {
                    InboundDmOutcome::Prime => Ok(()),
                    InboundDmOutcome::CallState {
                        room_id,
                        participants,
                    } => {
                        self.emit_event(
                            "call_state",
                            json!({ "room_id": room_id, "participants": participants }),
                        );
                        Ok(())
                    }
                    InboundDmOutcome::Chat { reply_route, view } => {
                        self.emit_event(
                            "dm_message",
                            json!({
                                "contact_id": sender_id_str,
                                "message": view,
                            }),
                        );
                        self.send_dm_receipt_ack(
                            &vault,
                            my_id_bytes,
                            &sender_id_str,
                            &reply_route,
                            msg_id,
                            2,
                        )
                        .await
                    }
                    InboundDmOutcome::Edit {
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
                                "scope_id": scope_id,
                            }),
                        );
                        Ok(())
                    }
                    InboundDmOutcome::Typing {
                        sender_id,
                        sender_alias,
                    } => {
                        self.emit_event(
                            "typing",
                            json!({
                                "scope_kind": "dm",
                                "scope_id": sender_id,
                                "sender_id": sender_id,
                                "sender_alias": sender_alias,
                            }),
                        );
                        Ok(())
                    }
                    InboundDmOutcome::SeedNotice {
                        message_id,
                        attachment_index,
                        sent_at_ms,
                    } => {
                        self.emit_event(
                            "dm_seed_notice",
                            json!({
                                "contact_id": sender_id_str,
                                "message_id": message_id,
                                "attachment_index": attachment_index,
                                "sent_at_ms": sent_at_ms,
                            }),
                        );
                        Ok(())
                    }
                    InboundDmOutcome::WatchSync {
                        contact_id,
                        sequence,
                        sent_at_ms,
                        request,
                    } => {
                        self.emit_event(
                            "watch_sync",
                            json!({ "contact_id": contact_id,
                                "sequence": sequence, "sent_at_ms": sent_at_ms, "request": request }),
                        );
                        Ok(())
                    }
                }
            }
        }
    }

    fn dm_receipt_ack(
        vault: &VaultDb,
        my_id_bytes: [u8; 32],
        peer_id_str: &str,
        msg_id: &str,
        state_code: u8,
    ) -> Result<Option<AppMessage>> {
        let Some(receipt_key) = vault.dm_receipt_key(msg_id)? else {
            return Ok(None);
        };
        let original_sender = AccountId::from_wbg0_string(peer_id_str)?.to_bytes();
        Ok(Some(AppMessage::DmReceiptAck {
            sender_id: my_id_bytes,
            msg_id: msg_id.to_string(),
            state: state_code,
            proof: dm_receipt_proof(
                &receipt_key,
                &my_id_bytes,
                &original_sender,
                msg_id,
                state_code,
            )
            .to_vec(),
        }))
    }

    async fn send_dm_receipt_ack(
        &self,
        vault: &VaultDb,
        my_id_bytes: [u8; 32],
        peer_id_str: &str,
        route: &PrivateRoute,
        msg_id: &str,
        state_code: u8,
    ) -> Result<()> {
        if vault.dm_blocked(peer_id_str)? {
            return Ok(());
        }
        let Some(ack) = Self::dm_receipt_ack(vault, my_id_bytes, peer_id_str, msg_id, state_code)?
        else {
            return Ok(());
        };
        if !self.mesh_route_allowed(peer_id_str, route) {
            return Err(membership::denied());
        }
        // A retried DM keeps its original encrypted reply route. When our
        // tunnel to that relay has gone away, use the contact's signed update.
        let refreshed_route = self.preferred_dm_route(peer_id_str, route, vault).await?;
        self.deliver_or_queue_route_push(
            vault,
            format!("ack-{state_code}:{msg_id}"),
            Some(peer_id_str.to_string()),
            refreshed_route.as_ref().unwrap_or(route),
            ack,
        )
        .await;
        Ok(())
    }

    async fn handle_inbound_dm_receipt_ack(
        &self,
        sender_id_bytes: [u8; 32],
        msg_id: &str,
        state_code: u8,
        proof: &[u8],
    ) -> Result<()> {
        if proof.len() != 32 {
            return Ok(());
        }
        let ack_sender = AccountId(sender_id_bytes).to_wbg0_string();
        let target_state = match state_code {
            2 => ReceiptState::DeliveredToRecipient,
            3 => ReceiptState::ReadByRecipient,
            _ => return Ok(()),
        };

        let updated_state = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            let Some(msg) = rt.vault.get_message(msg_id)? else {
                return Ok(());
            };
            rt.check_mesh_account(&ack_sender)?;
            // Only the intended DM recipient can confirm delivery.
            if msg.scope_kind != MessageScopeKind::Dm
                || msg.scope_id != ack_sender
                || msg.sender_id != rt.account_id_str
            {
                return Ok(());
            }
            let Some(receipt_key) = rt.vault.dm_receipt_key(msg_id)? else {
                return Ok(());
            };
            if !verify_dm_receipt_proof(
                &receipt_key,
                &sender_id_bytes,
                &rt.account_id.to_bytes(),
                msg_id,
                state_code,
                proof,
            ) {
                return Ok(());
            }
            let next = rt.vault.commit_dm_receipt(msg_id, target_state)?;
            rt.delivery_paths
                .confirmed(&ack_sender, msg_id, Instant::now());
            if let Ok(Some(mut contact)) = rt.vault.get_contact(&ack_sender)
                && contact
                    .dht_record_cap_opt
                    .as_deref()
                    .is_some_and(|b| b.starts_with(DIRECT_X3DH_BOOT_MARKER))
            {
                contact.dht_record_cap_opt = None;
                contact.updated_at_ms = unix_ms();
                let _ = rt.vault.upsert_contact(&contact);
            }
            next
        };

        let state_str = format_receipt_pascal(updated_state);
        self.emit_event(
            "dm_receipt",
            json!({
                "message_id": msg_id,
                "state": state_str,
                "receipt_state": state_str,
            }),
        );
        Ok(())
    }

    // -------------------------------------------------------------------------
    // Outbox Journal Delivery & Inbound Message Dispatch
    // -------------------------------------------------------------------------

    pub(crate) fn relay_forwarding_allowed(&self) -> bool {
        !self.network.offline() && !self.network.saved_only()
    }

    pub(crate) fn route_push_outbox_entry(
        &self,
        entry_id: String,
        peer_id: Option<String>,
        route: Option<&PrivateRoute>,
        message: AppMessage,
        attempts: u32,
    ) -> Result<OutboxEntry> {
        let target_id = peer_id.clone().unwrap_or_else(|| "overlay".to_owned());
        let packet_bytes = encode_cbor_vec(&OutboxJournalTask::RoutePush {
            route_bytes: route
                .map(PrivateRoute::to_bytes)
                .transpose()?
                .unwrap_or_default(),
            peer_id,
            message,
            tunnel_only: self.network.relay_only(),
        })?;
        let now = unix_ms();
        let delay = if attempts == 0 {
            0
        } else {
            OUTBOX_PUSH_RETRY_MS
        };
        Ok(OutboxEntry {
            entry_id,
            target_id,
            packet_bytes,
            attempts,
            next_retry_ms: now.saturating_add(delay),
            created_at_ms: now,
        })
    }

    // A DM block does not revoke common space membership or stop a signed
    // deletion. Content, contact handshakes and receipts are separate.
    fn direct_push(message: &AppMessage) -> bool {
        matches!(
            message,
            AppMessage::DmRatchetFrame { .. }
                | AppMessage::DmReceiptAck { .. }
                | AppMessage::DmRouteUpdate { .. }
                | AppMessage::InviteHandshake { .. }
        ) || matches!(message, AppMessage::ReactionFrame { scope_kind, .. } if scope_kind == "dm")
    }

    pub(crate) async fn deliver_or_queue_route_push(
        &self,
        vault: &VaultDb,
        entry_id: String,
        peer_id: Option<String>,
        route: &PrivateRoute,
        msg: AppMessage,
    ) -> bool {
        self.deliver_scoped_push(vault, entry_id, peer_id, route, msg, None)
            .await
    }

    pub(crate) async fn deliver_scoped_push(
        &self,
        vault: &VaultDb,
        entry_id: String,
        peer_id: Option<String>,
        route: &PrivateRoute,
        msg: AppMessage,
        access: Option<&crate::spaces::SpaceAccess>,
    ) -> bool {
        if access.is_some_and(|grant| !grant.current(vault)) {
            return false;
        }
        let recipient = if Self::direct_push(&msg) || Self::space_push(&msg) {
            let Some(peer) = peer_id.as_deref() else {
                return false;
            };
            Some((vault, peer))
        } else {
            None
        };
        match self
            .send_route_with_journal(route, msg.clone(), recipient, Some(&entry_id))
            .await
        {
            Ok(_) => {
                let _ = vault.ack_outbox_entry(&entry_id);
                return true;
            }
            Err(
                DaemonError::DmContactBlocked
                | DaemonError::Crypto(CryptoError::MemberNotAuthorized),
            ) => return false,
            Err(_) => {}
        }
        // The transport can fail after a local exit or signed revocation
        // cleared this Space's queue. Serialize reauthorization and insertion
        // with that cleanup so a late failure cannot put the item back.
        let space_guard = if Self::space_push(&msg) {
            let guard = self.unlocked.lock().await;
            let Some(rt) = guard
                .as_ref()
                .filter(|rt| std::ptr::eq(rt.vault.as_ref(), vault))
            else {
                return false;
            };
            if access.is_some_and(|grant| !grant.current(vault))
                || !peer_id
                    .as_deref()
                    .is_some_and(|peer| Self::space_push_allowed(rt, peer, &msg).unwrap_or(false))
            {
                return false;
            }
            Some(guard)
        } else {
            None
        };
        let receipt = matches!(&msg, AppMessage::DmReceiptAck { .. });
        if let Ok(entry) = self.route_push_outbox_entry(entry_id, peer_id, Some(route), msg, 1)
            && vault.enqueue_outbox(&entry).is_ok()
            && receipt
        {
            drop(space_guard);
            self.watch_dm_path(&entry.target_id, route).await;
        }
        false
    }

    async fn first_tunnel_ready(&self) -> bool {
        if self.overlay.tunnel_bind_epoch() == 0
            || self.network.offline()
            || self.unlocked.lock().await.is_none()
        {
            return false;
        }
        for router in self.client_routers().await {
            if self.overlay.has_live_relay_tunnel(&router).await {
                return true;
            }
        }
        false
    }

    async fn flush_outbox(&self, pass: OutboxPass) -> Result<()> {
        let now_ms = unix_ms();
        let horizon_ms = if pass == OutboxPass::Due {
            now_ms
        } else {
            i64::MAX as u64
        };
        let (due_entries, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let Some(rt) = guard.as_mut() else {
                return Ok(());
            };
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if (cfg!(target_os = "linux") || self.config.mobile_media_controls)
                && !self.managed_mesh()
                && !self.network.offline()
                && !self.network.strict()
            {
                // Retry failed preparation independently of ordinary chats.
                let _ = rt.vault.prepare_device_notices(
                    &rt.identity,
                    now_ms,
                    &crate::device_chat::Envelopes,
                );
            }
            // Snapshot active sends before reading deadlines, even on a forced rebind.
            rt.initial_dm_sends.retain(|_, id| id.strong_count() != 0);
            let mut due = rt.vault.due_outbox_entries(horizon_ms)?;
            due.retain(|entry| !rt.initial_dm_sends.contains_key(&entry.entry_id));
            (due, Arc::clone(&rt.vault))
        };

        // Preserve DM order for each target even after a long outage.
        let mut by_target = HashMap::new();
        let mut batches: Vec<Vec<OutboxEntry>> = Vec::new();
        for entry in due_entries {
            if pass == OutboxPass::FirstTunnel
                && entry.next_retry_ms > now_ms
                && !entry.entry_id.starts_with("dm:")
                && !entry.entry_id.starts_with("ack-2:")
                && !entry.entry_id.starts_with("ack-3:")
                && !entry.entry_id.starts_with("del:")
                && !entry.entry_id.starts_with("device-sync:")
                && !entry.entry_id.starts_with("device-notice:")
            {
                continue;
            }
            let index = *by_target.entry(entry.target_id.clone()).or_insert_with(|| {
                let index = batches.len();
                batches.push(Vec::new());
                index
            });
            batches[index].push(entry);
        }

        for entries in &mut batches {
            // A stale device should not keep access behind a long DM backlog.
            if entries
                .iter()
                .any(|e| e.entry_id.starts_with("device-notice:"))
            {
                entries.sort_by_key(|e| !e.entry_id.starts_with("device-notice:"));
            }
        }
        let mut retries = stream::iter(batches)
            .map(|entries| self.flush_outbox_target(&vault_arc, entries, now_ms, pass))
            .buffer_unordered(MAX_ACTIVE_OUTBOX_TARGETS);
        let primary = async {
            let mut first_error = None;
            while let Some(result) = retries.next().await {
                if let Err(error) = result {
                    first_error.get_or_insert(error);
                }
            }
            first_error.map_or(Ok(()), Err)
        };
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (result, _) = tokio::join!(primary, self.flush_device_inboxes(&vault_arc));
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let result = primary.await;
        result
    }

    async fn outbox_attempt_is_current(
        &self,
        vault: &Arc<VaultDb>,
        entry_id: &str,
    ) -> Result<bool> {
        let guard = self.unlocked.lock().await;
        Ok(guard
            .as_ref()
            .is_some_and(|rt| Arc::ptr_eq(&rt.vault, vault))
            && vault.has_outbox_entry(entry_id)?)
    }

    async fn flush_outbox_target(
        &self,
        vault_arc: &Arc<VaultDb>,
        entries: Vec<OutboxEntry>,
        now_ms: u64,
        pass: OutboxPass,
    ) -> Result<()> {
        let mut refreshed_routes = HashMap::new();
        for entry in entries {
            let entry_id = &entry.entry_id;
            if !self.outbox_attempt_is_current(vault_arc, entry_id).await? {
                continue;
            }
            let Ok(task) = decode_cbor_slice::<OutboxJournalTask>(&entry.packet_bytes) else {
                // A later version may understand the original packet. No send took place.
                vault_arc.defer_unreadable_outbox(
                    &entry,
                    now_ms.saturating_add(OUTBOX_UNREADABLE_RETRY_MS),
                )?;
                continue;
            };
            if self.network.relay_only() && !task.permits_router_only() {
                // Keep the original ciphertext and its retry budget intact.
                continue;
            }
            match task {
                OutboxJournalTask::DmDelivery {
                    msg_id,
                    contact_id,
                    message,
                    ..
                } => {
                    let Some(msg_rec) = vault_arc.get_message(&msg_id)? else {
                        vault_arc.ack_outbox_entry(entry_id)?;
                        continue;
                    };
                    if msg_rec.deleted || msg_rec.receipt_state.is_recipient_confirmed() {
                        vault_arc.ack_outbox_entry(entry_id)?;
                        continue;
                    }
                    // A restarted sender may already have a durable remote
                    // copy. Leave its normal receipt backoff undisturbed.
                    if pass == OutboxPass::FirstTunnel
                        && entry.next_retry_ms > now_ms
                        && msg_rec.receipt_state != ReceiptState::QueuedLocal
                    {
                        continue;
                    }
                    if vault_arc.dm_blocked(&contact_id)? {
                        continue;
                    }
                    let maybe_route = self
                        .resolve_latest_peer_route(&contact_id, &mut refreshed_routes)
                        .await;
                    if !self.outbox_attempt_is_current(vault_arc, entry_id).await? {
                        continue;
                    }
                    let report = if let Some(route) = maybe_route.as_ref() {
                        match self
                            .send_route_attempt(
                                route,
                                message,
                                Some((vault_arc, &contact_id)),
                                Some(entry_id),
                                entry.attempts,
                            )
                            .await
                        {
                            Err(DaemonError::DmContactBlocked) => continue,
                            result => result.ok(),
                        }
                    } else {
                        None
                    };
                    if report.is_none() && vault_arc.dm_blocked(&contact_id)? {
                        continue;
                    }
                    let base_delay = if let Some(stored) = report {
                        self.record_dm_forwarding(vault_arc, &msg_id, stored)?;
                        OUTBOX_DM_ACK_RETRY_MS
                    } else {
                        OUTBOX_PUSH_RETRY_MS
                    };
                    let delay = dm_retry_delay_ms(entry.attempts, base_delay);
                    let _ =
                        vault_arc.mark_outbox_attempt(entry_id, unix_ms().saturating_add(delay));
                    if report.is_none()
                        && let Some(route) = &maybe_route
                    {
                        self.watch_dm_path(&contact_id, route).await;
                    }
                }
                OutboxJournalTask::RoutePush {
                    route_bytes,
                    peer_id,
                    message,
                    ..
                } => {
                    // Sync packets never use the general push fallback or a
                    // carrier success as confirmation of account storage.
                    if let AppMessage::DeviceSync { payload } = message {
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        self.flush_device_copy(vault_arc, &entry, payload).await?;
                        #[cfg(not(any(target_os = "linux", target_os = "android")))]
                        drop(payload);
                        continue;
                    }
                    // Retry only a deletion issued by this DM's author for
                    // this recipient. Space deletions keep their own rules.
                    let dm_retraction = if let AppMessage::DeleteTombstoneFrame {
                        scope_kind,
                        scope_id,
                        msg_id,
                        sender_id,
                        sig,
                    } = &message
                        && scope_kind == "dm"
                    {
                        if sig.len() != 64
                            || peer_id.as_ref() != Some(scope_id)
                            || &entry.target_id != scope_id
                            || entry.entry_id != format!("del:{msg_id}:{scope_id}")
                            || !vault_arc.get_message(msg_id)?.is_some_and(|row| {
                                row.deleted
                                    && row.scope_kind == MessageScopeKind::Dm
                                    && row.scope_id == *scope_id
                                    && row.sender_id == AccountId(*sender_id).to_wbg0_string()
                            })
                        {
                            vault_arc.ack_outbox_entry(entry_id)?;
                            continue;
                        }
                        true
                    } else {
                        false
                    };
                    if pass == OutboxPass::FirstTunnel
                        && entry.next_retry_ms > now_ms
                        && !dm_retraction
                    {
                        let AppMessage::DmReceiptAck {
                            msg_id,
                            state: 2 | 3,
                            proof,
                            ..
                        } = &message
                        else {
                            continue;
                        };
                        if proof.len() != 32
                            || !vault_arc.get_message(msg_id)?.is_some_and(|row| {
                                !row.deleted
                                    && row.scope_kind == MessageScopeKind::Dm
                                    && Some(&row.sender_id) == peer_id.as_ref()
                                    && row.scope_id == row.sender_id
                            })
                        {
                            continue;
                        }
                    }
                    let recipient = if Self::space_push(&message) {
                        if !self
                            .space_push_is_current(vault_arc, peer_id.as_deref(), &message)
                            .await?
                        {
                            vault_arc.ack_outbox_entry(entry_id)?;
                            continue;
                        }
                        peer_id.as_deref().map(|peer| (vault_arc.as_ref(), peer))
                    } else if Self::direct_push(&message) {
                        let Some(peer) = peer_id.as_deref() else {
                            continue;
                        };
                        if vault_arc.dm_blocked(peer)? {
                            continue;
                        }
                        Some((vault_arc.as_ref(), peer))
                    } else {
                        None
                    };
                    if matches!(&message, AppMessage::DmRouteUpdate { .. }) {
                        self.flush_dm_route_update(vault_arc, &entry, message)
                            .await?;
                        continue;
                    }
                    let is_receipt = matches!(&message, AppMessage::DmReceiptAck { .. });
                    let valid_receipt = matches!(&message, AppMessage::DmReceiptAck { proof, .. } if proof.len() == 32);
                    if (is_receipt && !valid_receipt)
                        || (!is_receipt
                            && !dm_retraction
                            && entry.attempts > MAX_CONTROL_PUSH_ATTEMPTS)
                    {
                        let _ = vault_arc.ack_outbox_entry(entry_id);
                        continue;
                    }
                    let route = if let Some(ref pid) = peer_id
                        && let Some(fresh) = self
                            .resolve_latest_peer_route(pid, &mut refreshed_routes)
                            .await
                    {
                        Some(fresh)
                    } else {
                        PrivateRoute::from_bytes(&route_bytes).ok()
                    };
                    if !self.outbox_attempt_is_current(vault_arc, entry_id).await? {
                        continue;
                    }
                    let sent_ok = if let Some(r) = route.as_ref()
                        && (!self.managed_mesh()
                            || peer_id
                                .as_ref()
                                .is_some_and(|id| self.mesh_route_allowed(id, r)))
                    {
                        match self
                            .send_route_attempt(
                                r,
                                message,
                                recipient,
                                Some(entry_id),
                                entry.attempts,
                            )
                            .await
                        {
                            Err(DaemonError::DmContactBlocked) => continue,
                            Err(DaemonError::Crypto(CryptoError::MemberNotAuthorized)) => {
                                vault_arc.ack_outbox_entry(entry_id)?;
                                continue;
                            }
                            result => result.is_ok(),
                        }
                    } else {
                        false
                    };
                    if sent_ok {
                        let _ = vault_arc.ack_outbox_entry(entry_id);
                    } else {
                        let delay = if valid_receipt || dm_retraction {
                            dm_retry_delay_ms(entry.attempts, OUTBOX_PUSH_RETRY_MS)
                        } else {
                            OUTBOX_PUSH_RETRY_MS
                        };
                        let _ = vault_arc
                            .mark_outbox_attempt(entry_id, unix_ms().saturating_add(delay));
                        if (valid_receipt || dm_retraction)
                            && let Some(route) = &route
                        {
                            self.watch_dm_path(&entry.target_id, route).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn resolve_latest_peer_route(
        &self,
        peer_id: &str,
        refreshed_routes: &mut HashMap<String, Option<PrivateRoute>>,
    ) -> Option<PrivateRoute> {
        if !refreshed_routes.contains_key(peer_id) {
            let refreshed = self.refresh_verified_dm_route(peer_id).await;
            refreshed_routes.insert(peer_id.to_owned(), refreshed);
        }
        if let Some(Some(refreshed)) = refreshed_routes.get(peer_id)
            && self.mesh_route_allowed(peer_id, refreshed)
        {
            return Some(refreshed.clone());
        }
        let guard = self.unlocked.lock().await;
        let rt = guard.as_ref()?;
        if let Ok(Some(contact)) = rt.vault.get_contact(peer_id)
            && let Ok(route) = PrivateRoute::from_bytes(&contact.route_blob)
            && rt.check_mesh_route(peer_id, &route).is_ok()
        {
            return Some(route);
        }
        rt.known_endpoints
            .get(peer_id)
            .and_then(|ep| PrivateRoute::from_bytes(&ep.route_bytes).ok())
    }

    async fn dispatch_inbound_message(&self, inbound: InboundAppMessage) {
        let is_unlocked = self.unlocked.lock().await.is_some();
        if !is_unlocked {
            if matches!(inbound.message, AppMessage::ChannelWatch { .. }) {
                return;
            }
            let mut buf = self.locked_inbound_buffer.lock().await;
            if buf.len() >= MAX_LOCKED_INBOUND_BUFFER {
                buf.pop_front();
            }
            buf.push_back(inbound);
            return;
        }
        let _ = self.process_unlocked_app_message(inbound.message).await;
    }

    async fn replay_locked_inbound_messages(&self) {
        #[cfg(feature = "android-app")]
        if self.config.mobile_media_controls {
            self.replay_mobile_mail().await;
        }
        loop {
            let next = {
                let guard = self.unlocked.lock().await;
                if guard.is_none() {
                    return;
                }
                self.locked_inbound_buffer.lock().await.pop_front()
            };
            let Some(item) = next else {
                return;
            };
            self.dispatch_inbound_message(item).await;
        }
    }

    async fn process_unlocked_app_message(&self, message: AppMessage) -> Result<()> {
        // The managed pilot admits only contact invitations and encrypted DMs.
        if self.managed_mesh()
            && !matches!(
                message,
                AppMessage::DmRouteUpdate { .. }
                    | AppMessage::DmRatchetFrame { .. }
                    | AppMessage::DmReceiptAck { .. }
                    | AppMessage::InviteHandshake { .. }
            )
        {
            return Ok(());
        }
        match message {
            AppMessage::DeviceText { payload } => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                self.accept_inbox_text(&payload).await?;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                drop(payload);
            }
            AppMessage::DeviceHistory { payload } => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                self.answer_device_history(&payload).await?;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                drop(payload);
            }
            AppMessage::DeviceSync { payload } => {
                #[cfg(any(target_os = "linux", target_os = "android"))]
                self.accept_device_copy(&payload).await?;
                #[cfg(not(any(target_os = "linux", target_os = "android")))]
                drop(payload);
            }
            AppMessage::DmRouteUpdate {
                sender_id,
                signed_record,
            } => {
                if self.receive_dm_route(sender_id, &signed_record).await == Some(true) {
                    self.outbox_notify.notify_one();
                }
            }
            AppMessage::InviteHandshake { record_id, payload } => {
                if let Ok(slot1) = SignedSubkey::from_cbor_bytes(&payload) {
                    let _ = self.process_invite_response_subkey(record_id, &slot1).await;
                }
            }
            AppMessage::DmRatchetFrame {
                sender_id,
                recipient_id,
                msg_id,
                payload,
            } => {
                self.handle_inbound_dm_frame(sender_id, recipient_id, &msg_id, &payload)
                    .await?;
            }
            AppMessage::DmReceiptAck {
                sender_id,
                msg_id,
                state,
                proof,
            } => {
                self.handle_inbound_dm_receipt_ack(sender_id, &msg_id, state, &proof)
                    .await?;
            }
            AppMessage::SpaceInviteFrame { payload } => {
                let _ = self.handle_space_invite_frame(&payload).await;
            }
            AppMessage::ChannelSenderKeyFrame {
                space_id,
                channel_id,
                epoch,
                msg_id,
                payload,
            } => {
                let _ = self
                    .handle_channel_sender_key_frame(
                        &space_id,
                        &channel_id,
                        epoch,
                        &msg_id,
                        &payload,
                    )
                    .await;
            }
            AppMessage::ReactionFrame {
                scope_kind,
                scope_id,
                msg_id,
                sender_id,
                emoji,
                remove,
                sig,
            } => {
                let _ = self
                    .handle_reaction_frame(
                        &scope_kind,
                        &scope_id,
                        &msg_id,
                        sender_id,
                        &emoji,
                        remove,
                        &sig,
                    )
                    .await;
            }
            AppMessage::DeleteTombstoneFrame {
                scope_kind,
                scope_id,
                msg_id,
                sender_id,
                sig,
            } => {
                let _ = self
                    .handle_delete_tombstone_frame(&scope_kind, &scope_id, &msg_id, sender_id, &sig)
                    .await;
            }
            AppMessage::VoiceCallFrame {
                room_id,
                epoch,
                sender_id,
                kind,
                seq,
                encrypted_frame,
            } => {
                let _ = self
                    .handle_voice_call_frame(
                        &room_id,
                        epoch,
                        sender_id,
                        &kind,
                        seq,
                        &encrypted_frame,
                    )
                    .await;
            }
            AppMessage::PresenceTypingFrame { .. } => {}
            AppMessage::ChannelWatch {
                space_id,
                channel_id,
                epoch,
                payload,
            } => {
                self.receive_channel_watch(&space_id, &channel_id, epoch, payload)
                    .await?;
            }
        }
        Ok(())
    }

    // -------------------------------------------------------------------------
    // 64 KiB Encrypt-Before-Transfer Media & Isolated `BlockStore` Replication
    // -------------------------------------------------------------------------

    pub(crate) async fn upload_media(
        &self,
        req: MediaUploadRequest,
    ) -> Result<MediaUploadResponse> {
        let session = self.media_vault_session().await?;
        let plaintext =
            Zeroizing::new(STANDARD.decode(req.data_b64.trim()).map_err(|_| {
                DaemonError::InvalidInput("invalid base64 in data_b64".to_string())
            })?);
        let mime = if req.mime.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            req.mime.trim().to_string()
        };
        let filename = if req.filename.trim().is_empty() {
            "attachment.bin".to_string()
        } else {
            req.filename.trim().to_string()
        };

        let scope = match (req.contact_id.as_deref(), req.channel_id.as_deref()) {
            (Some(contact), None) => Some((MessageScopeKind::Dm, contact)),
            (None, Some(channel)) => Some((MessageScopeKind::Channel, channel)),
            (None, None) => None,
            _ => {
                return Err(DaemonError::InvalidInput(
                    "choose one attachment destination".into(),
                ));
            }
        };
        let draft = MediaDraft {
            scope,
            mime,
            filename,
            commons_source: None,
        };
        self.store_media_bytes(&session, &plaintext, draft, None)
            .await
    }

    async fn media_vault_session(&self) -> Result<Weak<VaultDb>> {
        let guard = self.unlocked.lock().await;
        Ok(Arc::downgrade(
            &guard.as_ref().ok_or(DaemonError::VaultLocked)?.vault,
        ))
    }

    pub(crate) async fn store_media_bytes(
        &self,
        session: &Weak<VaultDb>,
        plaintext: &[u8],
        draft: MediaDraft<'_>,
        reservation: Option<BlockReservation>,
    ) -> Result<MediaUploadResponse> {
        let MediaDraft {
            scope,
            mime,
            filename,
            commons_source,
        } = draft;
        let media = EncryptedAttachment::new(plaintext, mime, filename, commons_source, None)?;
        let placement;
        let draft_release_token = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard
                .as_mut()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            placement = UploadPlacement::prepare(rt, scope)?;
            let draft = Some(&rt.media_draft_session);
            if let Some(reservation) = reservation {
                self.blockstore.put_reserved_attachment_blob(
                    &media.cid,
                    &media.chunks,
                    draft,
                    reservation,
                )?;
            } else {
                self.blockstore
                    .put_attachment_blob(&media.cid, &media.chunks, draft)?;
            }
            placement.bind_draft(rt, media.cid);
            if let Some(source) = &media.attachment.commons_source {
                rt.recent_commons_copies.retain(|existing| {
                    existing.commons_source.as_ref().is_none_or(|previous| {
                        previous.page_id != source.page_id || previous.revision != source.revision
                    })
                });
                rt.recent_commons_copies
                    .push_front(media.attachment.clone());
                rt.recent_commons_copies.truncate(MAX_RECENT_COMMONS_COPIES);
            }
            encode_wbg0_string(&media_draft_release_token(
                &rt.media_draft_session,
                &media.cid,
            ))
        };

        let replication = self
            .replicate_new_attachment(media.replica_handle, &media.chunks, &placement)
            .await?;

        Ok(MediaUploadResponse {
            attachment: media.attachment,
            draft_release_token,
            replication,
        })
    }

    pub(crate) async fn share_dm_attachment(
        &self,
        message_id: &str,
        index: usize,
        req: ShareDmAttachmentRequest,
        operation_id: Option<&str>,
    ) -> Result<ShareDmAttachmentResponse> {
        if !req.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let operation = if let Some(value) = operation_id {
            let id = parse_dm_operation_id(value)?;
            let bytes = serde_json::to_vec(&(message_id, index, &req.contact_id))?;
            let digest = blake3::derive_key("Wobbegong share-to-DM operation digest v1", &bytes);
            Some((id, digest))
        } else {
            None
        };
        let operation = operation.as_ref().map(|(id, digest)| (id, digest));
        let (session, source, _permit) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            if let Some(message) = self.replay_dm_send(rt, &req.contact_id, operation)? {
                return Ok(ShareDmAttachmentResponse {
                    message,
                    replication: None,
                    replayed: Some(true),
                });
            }
            self.require_private_tunnel(&rt.private_route)?;
            rt.authorized_dm_contact(&req.contact_id)?;
            let source = dm_attachment(rt, message_id, index)?;
            if source.0 == req.contact_id {
                return Err(DaemonError::InvalidInput(
                    "choose a different DM for this copy".into(),
                ));
            }
            require_share_destination(rt, &req.contact_id)?;
            let permit = self.attachment_transfer_slot.try_acquire().map_err(|_| {
                DaemonError::Conflict("another attachment transfer is running".into())
            })?;
            (Arc::downgrade(&rt.vault), source, permit)
        };
        let attachment = &source.1;
        let ciphertext_bytes = validate_replica_extent(attachment)?;
        let reservation = self.blockstore.reserve_attachment_bytes(ciphertext_bytes)?;
        let plaintext = self
            .open_verified_media(
                attachment,
                MediaReadSource::PreferLocal,
                MediaOutput::Plaintext,
                &session,
            )
            .await?
            .plaintext;
        let original = attachment.clone();
        let media = tokio::task::spawn_blocking(move || {
            EncryptedAttachment::new(
                &plaintext,
                original.mime.clone(),
                original.filename.clone(),
                original.commons_source.clone(),
                original.alt_text.clone(),
            )
        })
        .await
        .map_err(|_| DaemonError::Io)??;

        let placement;
        let (msg_id, dest_route, frame, vault_arc) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
            if !session.ptr_eq(&Arc::downgrade(&rt.vault)) {
                return Err(DaemonError::VaultLocked);
            }
            if dm_attachment(rt, message_id, index)? != source {
                return Err(DaemonError::Conflict(
                    "source attachment changed during sharing".into(),
                ));
            }
            require_share_destination(rt, &req.contact_id)?;
            placement =
                UploadPlacement::prepare(rt, Some((MessageScopeKind::Dm, &req.contact_id)))?;
            self.blockstore.put_reserved_attachment_blob(
                &media.cid,
                &media.chunks,
                None,
                reservation,
            )?;
            let message = SendDmRequest {
                attachments: vec![media.attachment],
                ..SendDmRequest::default()
            };
            match Self::prepare_outbound_dm_locked(rt, &req.contact_id, message, operation) {
                Ok(prepared) => prepared,
                Err(err) => {
                    self.blockstore.delete_verified_blob(&media.cid)?;
                    return Err(err);
                }
            }
        };
        let replication = self
            .replicate_new_attachment(media.replica_handle, &media.chunks, &placement)
            .await?;
        let sent = self
            .deliver_outbound_dm(&req.contact_id, msg_id, dest_route, frame, vault_arc)
            .await?;
        Ok(ShareDmAttachmentResponse {
            message: sent.message,
            replication: Some(replication),
            replayed: None,
        })
    }

    pub(crate) async fn preview_saved_dm_image(
        &self,
        message_id: &str,
        index: usize,
        selection: SavedDmImage<'_>,
        allow_relay: bool,
    ) -> Result<MediaDownloadResponse> {
        let (session, source) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            (
                Arc::downgrade(&rt.vault),
                match selection {
                    SavedDmImage::Gif => saved_dm_gif(rt, message_id, index)?,
                    SavedDmImage::Still(blob_cid) => {
                        saved_dm_image(rt, message_id, index, blob_cid)?
                    }
                },
            )
        };
        let (_permit, read_source) = if allow_relay {
            let permit = self.attachment_transfer_slot.try_acquire().map_err(|_| {
                DaemonError::Conflict("another attachment transfer is running".into())
            })?;
            (Some(permit), MediaReadSource::PreferLocal)
        } else {
            (None, MediaReadSource::Local)
        };
        let attachment = &source.1;
        let media = self
            .open_verified_media(attachment, read_source, MediaOutput::Plaintext, &session)
            .await?;
        {
            let mut guard = self.unlocked.lock().await;
            let rt = guard
                .as_mut()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            if dm_attachment(rt, message_id, index)? != source {
                return Err(DaemonError::Conflict("source image changed".into()));
            }
            if let Some(chunks) = &media.missing_local {
                rt.media_chunks
                    .remember_complete(media.replica_handle, chunks);
            }
        }
        Ok(MediaDownloadResponse {
            filename: attachment.filename.clone(),
            mime: attachment.mime.clone(),
            data_b64: STANDARD.encode(&*media.plaintext),
            available_offline: media.missing_local.is_none(),
            cache_saved: None,
            cache_failure: None,
        })
    }

    pub(crate) async fn stage_saved_dm_attachment(
        &self,
        message_id: &str,
        index: usize,
        req: ShareDmAttachmentRequest,
        selection: SavedDmMedia<'_>,
        read_source: MediaReadSource,
    ) -> Result<MediaUploadResponse> {
        if !req.user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let (session, source) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let source = saved_dm_media(rt, message_id, index, selection)?;
            if source.0 == req.contact_id {
                return Err(DaemonError::InvalidInput(
                    "choose an attachment from another DM".into(),
                ));
            }
            require_share_destination(rt, &req.contact_id)?;
            (Arc::downgrade(&rt.vault), source)
        };
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::Conflict("another attachment transfer is running".into()))?;
        let ciphertext_bytes = validate_replica_extent(&source.1)?;
        let reservation = self.blockstore.reserve_attachment_bytes(ciphertext_bytes)?;
        let plaintext = self
            .open_verified_media(&source.1, read_source, MediaOutput::Plaintext, &session)
            .await?
            .plaintext;
        let filename = source.1.filename.clone();
        let mime = source.1.mime.clone();
        let commons_source = source.1.commons_source.clone();
        let alt_text = source.1.alt_text.clone();
        let check_revision = matches!(selection, SavedDmMedia::Commons { .. });
        let media = tokio::task::spawn_blocking(move || {
            if check_revision
                && !commons_source
                    .as_ref()
                    .is_some_and(|source| saved_commons_revision_matches(source, &plaintext))
            {
                return Err(DaemonError::Conflict(
                    "saved Commons revision differs".into(),
                ));
            }
            EncryptedAttachment::new(&plaintext, mime, filename, commons_source, alt_text)
        })
        .await
        .map_err(|_| DaemonError::Io)??;
        let placement;
        let draft_release_token = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard
                .as_mut()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            if dm_attachment(rt, message_id, index)? != source {
                return Err(DaemonError::Conflict(
                    "saved source attachment changed".into(),
                ));
            }
            require_share_destination(rt, &req.contact_id)?;
            placement =
                UploadPlacement::prepare(rt, Some((MessageScopeKind::Dm, &req.contact_id)))?;
            self.blockstore.put_reserved_attachment_blob(
                &media.cid,
                &media.chunks,
                Some(&rt.media_draft_session),
                reservation,
            )?;
            placement.bind_draft(rt, media.cid);
            encode_wbg0_string(&media_draft_release_token(
                &rt.media_draft_session,
                &media.cid,
            ))
        };
        let replication = self
            .replicate_new_attachment(media.replica_handle, &media.chunks, &placement)
            .await?;
        Ok(MediaUploadResponse {
            attachment: media.attachment,
            draft_release_token,
            replication,
        })
    }

    pub(crate) async fn download_media(
        &self,
        req: MediaDownloadRequest,
    ) -> Result<MediaDownloadResponse> {
        let att = &req.attachment;
        let (session, mut reservation) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let ciphertext_bytes = validate_replica_extent(att)?;
            let handle = saved_media_handle(&att.blob_cid, &att.media_key)
                .ok_or_else(|| DaemonError::InvalidInput("invalid attachment".into()))?;
            rt.check_media_grant(&handle)?;
            // Keeping a copy is optional here. If there is no room, still
            // open the media and recheck actual growth atomically at commit.
            let held =
                if req.cache_on_disk && !req.local_only && !Self::video_save_reserved(rt, att) {
                    let cid = parse_wbg0_or_hex_32(&att.blob_cid)?;
                    self.blockstore
                        .reserve_offline_attachment(cid, ciphertext_bytes)
                        .ok()
                } else {
                    None
                };
            (Arc::downgrade(&rt.vault), held)
        };
        let source = if req.local_only {
            MediaReadSource::Local
        } else {
            MediaReadSource::PreferLocal
        };
        let mut media = self
            .open_verified_media(att, source, MediaOutput::Plaintext, &session)
            .await?;
        let was_available_offline = media.missing_local.is_none();
        // Large base64 encodes can overlap a membership update. Keep the
        // result private until the final grant check below succeeds.
        let mut data_b64 = Zeroizing::new(STANDARD.encode(&*media.plaintext));
        let (cache_saved, cache_failure) = {
            let mut guard = self.unlocked.lock().await;
            let rt = guard
                .as_mut()
                .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                .ok_or(DaemonError::VaultLocked)?;
            // Revocation can land between the last read and this cache commit.
            rt.check_media_grant(&media.replica_handle)?;
            let write = if req.local_only {
                None
            } else {
                self.retain_verified_video_copy(
                    rt,
                    att,
                    media.replica_handle,
                    &mut media.missing_local,
                    req.cache_on_disk,
                    &mut reservation,
                )
                .or_else(|| {
                    req.cache_on_disk.then(|| {
                        self.save_verified_offline(rt, &media, reservation)
                            .map_err(|error| match error {
                                DaemonError::MediaStorageFull => MediaCacheFailure::Quota,
                                DaemonError::DiskFull => MediaCacheFailure::DiskFull,
                                _ => MediaCacheFailure::Storage,
                            })
                    })
                })
            };
            let saved = write.as_ref().map(std::result::Result::is_ok);
            if !req.local_only
                && write.is_none()
                && let Some(chunks) = &media.missing_local
            {
                rt.media_chunks
                    .remember_complete(media.replica_handle, chunks);
            }
            let failure = write.and_then(std::result::Result::err);
            (saved, failure)
        };
        Ok(MediaDownloadResponse {
            filename: att.filename.clone(),
            mime: att.mime.clone(),
            data_b64: std::mem::take(&mut *data_b64),
            available_offline: was_available_offline || cache_saved == Some(true),
            cache_saved,
            cache_failure,
        })
    }

    pub(crate) async fn keep_dm_attachment_offline(
        &self,
        message_id: &str,
        index: usize,
        user_consented: bool,
    ) -> Result<()> {
        if !user_consented {
            return Err(DaemonError::ConsentRequired);
        }
        let (session, source, video_reserved) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            let source = dm_attachment(rt, message_id, index)?;
            let reserved = Self::video_save_reserved(rt, &source.1);
            (Arc::downgrade(&rt.vault), source, reserved)
        };
        let ciphertext_bytes = validate_replica_extent(&source.1)?;
        let _permit = self
            .attachment_transfer_slot
            .try_acquire()
            .map_err(|_| DaemonError::Conflict("another attachment transfer is running".into()))?;
        let cid = parse_wbg0_or_hex_32(&source.1.blob_cid)?;
        let mut reservation = if video_reserved {
            None
        } else {
            Some(
                self.blockstore
                    .reserve_offline_attachment(cid, ciphertext_bytes)?,
            )
        };
        let mut media = self
            .open_verified_media(
                &source.1,
                MediaReadSource::PreferLocal,
                MediaOutput::CiphertextOnly,
                &session,
            )
            .await?;

        let mut guard = self.unlocked.lock().await;
        let rt = guard
            .as_mut()
            .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
            .ok_or(DaemonError::VaultLocked)?;
        if dm_attachment(rt, message_id, index)? != source {
            return Err(DaemonError::Conflict(
                "saved source attachment changed".into(),
            ));
        }
        if media.missing_local.is_none()
            && self
                .blockstore
                .blob_chunk_indexes(&media.cid, source.1.chunk_count)?
                .len()
                != source.1.chunk_count as usize
        {
            return Err(DaemonError::Conflict(
                "local attachment was removed during save".into(),
            ));
        }
        if let Some(saved) = self.retain_verified_video_copy(
            rt,
            &source.1,
            media.replica_handle,
            &mut media.missing_local,
            true,
            &mut reservation,
        ) {
            return saved.map_err(|failure| match failure {
                MediaCacheFailure::Quota => DaemonError::MediaStorageFull,
                MediaCacheFailure::DiskFull => DaemonError::DiskFull,
                MediaCacheFailure::Storage => DaemonError::Io,
            });
        }
        self.save_verified_offline(rt, &media, reservation)
    }

    fn save_verified_offline(
        &self,
        rt: &mut UnlockedRuntime,
        media: &OpenedMedia,
        reservation: Option<OfflineAttachmentReservation>,
    ) -> Result<()> {
        if let Some(chunks) = &media.missing_local {
            let write = match reservation {
                Some(held) => self
                    .blockstore
                    .save_reserved_offline_attachment(chunks, held),
                None => self.blockstore.save_offline_attachment(&media.cid, chunks),
            };
            if let Err(error) = write {
                rt.media_chunks
                    .remember_complete(media.replica_handle, chunks);
                return Err(error.into());
            }
        }
        rt.media_chunks.cancel_video_retention(&media.cid);
        Ok(())
    }

    pub(crate) async fn export_dm_attachment(
        &self,
        message_id: &str,
        index: usize,
        allow_relay: bool,
    ) -> Result<Zeroizing<String>> {
        let (session, saved) = {
            let guard = self.unlocked.lock().await;
            let rt = guard.as_ref().ok_or(DaemonError::VaultLocked)?;
            (
                Arc::downgrade(&rt.vault),
                dm_attachment(rt, message_id, index)?,
            )
        };
        validate_replica_extent(&saved.1)?;
        let source = if allow_relay {
            MediaReadSource::PreferLocal
        } else {
            MediaReadSource::LocalOrCached
        };
        let plaintext = self
            .open_verified_media(&saved.1, source, MediaOutput::Plaintext, &session)
            .await?
            .plaintext;
        let encoded = Zeroizing::new(STANDARD.encode(&*plaintext));
        let guard = self.unlocked.lock().await;
        let rt = guard
            .as_ref()
            .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
            .ok_or(DaemonError::VaultLocked)?;
        if dm_attachment(rt, message_id, index)? != saved {
            return Err(DaemonError::Conflict(
                "saved source attachment changed".into(),
            ));
        }
        Ok(encoded)
    }

    pub(crate) async fn read_attachment_bytes(
        &self,
        attachment: &AttachmentRef,
        source: MediaReadSource,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let session = self.media_vault_session().await?;
        Ok(self
            .open_verified_media(attachment, source, MediaOutput::Plaintext, &session)
            .await?
            .plaintext)
    }

    async fn open_verified_media(
        &self,
        att: &AttachmentRef,
        source: MediaReadSource,
        output: MediaOutput,
        session: &Weak<VaultDb>,
    ) -> Result<OpenedMedia> {
        if att.chunk_count == 0 || att.chunk_count > 4096 {
            return Err(DaemonError::InvalidInput("invalid chunk_count".to_string()));
        }

        let cid_bytes = parse_wbg0_or_hex_32(&att.blob_cid)?;
        let key_bytes = Zeroizing::new(parse_wbg0_or_hex_32(&att.media_key)?);
        let media_key = MediaKey::from_bytes(*key_bytes);
        let replica_handle = media_replica_handle(&cid_bytes, &media_key);
        let explicit_b3 = att
            .sha256_or_b3
            .as_deref()
            .filter(|digest| !digest.trim().is_empty())
            .map(parse_wbg0_or_hex_32)
            .transpose()?;
        let cap = AttachmentCapability {
            suite: SUITE_TAG,
            blob_cid: BlobCid(cid_bytes),
            media_key,
            mime: att.mime.clone(),
            total_bytes: att.total_bytes,
            chunk_count: att.chunk_count,
            sha256_or_b3: explicit_b3.unwrap_or([0; 32]),
        };
        if u64::from(cap.chunk_count)
            != cap
                .total_bytes
                .div_ceil(wbg_crypto::MEDIA_CHUNK_BYTES as u64)
                .max(1)
        {
            return Err(DaemonError::InvalidInput("invalid attachment size".into()));
        }
        let mut all_chunks_local = true;
        let mut raw_chunks = Vec::with_capacity(usize::try_from(att.chunk_count).unwrap_or(0));
        let mut ciphertext_digest = blake3::Hasher::new();
        let mut plaintext_digest = explicit_b3.map(|_| blake3::Hasher::new());
        let mut plaintext = Zeroizing::new(Vec::new());
        let keep_plaintext = matches!(output, MediaOutput::Plaintext);
        if keep_plaintext {
            plaintext.reserve_exact(cap.total_bytes as usize);
        }
        let peers = if matches!(
            source,
            MediaReadSource::Local | MediaReadSource::LocalOrCached
        ) {
            Vec::new()
        } else {
            self.client_routers().await
        };

        for chunk_index in 0..att.chunk_count {
            self.check_media_read_session(session, &replica_handle)
                .await?;
            let (ciphertext, part) = if source != MediaReadSource::Relay
                && let Some(local_bytes) = self.blockstore.get_chunk(&cid_bytes, chunk_index)?
                && let Ok(part) = decrypt_media_chunk(&cap, chunk_index, &local_bytes)
            {
                (local_bytes, Zeroizing::new(part))
            } else {
                all_chunks_local = false;
                let cached = if matches!(
                    source,
                    MediaReadSource::LocalOrCached | MediaReadSource::PreferLocal
                ) {
                    let mut guard = self.unlocked.lock().await;
                    let rt = guard
                        .as_mut()
                        .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
                        .ok_or(DaemonError::VaultLocked)?;
                    rt.media_chunks.get(replica_handle, chunk_index)
                } else {
                    None
                };
                if let Some(bytes) = cached
                    && let Ok(part) = decrypt_media_chunk(&cap, chunk_index, &bytes)
                {
                    (bytes, Zeroizing::new(part))
                } else {
                    self.fetch_authenticated_media_chunk(
                        &peers,
                        replica_handle,
                        chunk_index,
                        &cap,
                        || self.check_media_read_session(session, &replica_handle),
                    )
                    .await?
                }
            };
            ciphertext_digest.update(&ciphertext);
            if let Some(digest) = &mut plaintext_digest {
                digest.update(&part);
            }
            if keep_plaintext {
                plaintext.extend_from_slice(&part);
            }
            raw_chunks.push(ciphertext);
        }

        if !bool::from(ciphertext_digest.finalize().as_bytes().ct_eq(&cid_bytes)) {
            return Err(wbg_crypto::CryptoError::InvalidMediaChunk {
                reason: "BlobCid ciphertext digest mismatch",
            }
            .into());
        }
        if explicit_b3
            .zip(plaintext_digest)
            .is_some_and(|(expected, digest)| {
                !bool::from(digest.finalize().as_bytes().ct_eq(&expected))
            })
        {
            return Err(wbg_crypto::CryptoError::InvalidMediaChunk {
                reason: "reassembled plaintext BLAKE3 digest mismatch",
            }
            .into());
        }
        self.check_media_read_session(session, &replica_handle)
            .await?;
        Ok(OpenedMedia {
            cid: cid_bytes,
            plaintext,
            replica_handle,
            missing_local: (!all_chunks_local).then_some(raw_chunks),
        })
    }

    async fn check_media_read_session(
        &self,
        session: &Weak<VaultDb>,
        handle: &[u8; 32],
    ) -> Result<()> {
        let guard = self.unlocked.lock().await;
        let rt = guard
            .as_ref()
            .filter(|rt| session.ptr_eq(&Arc::downgrade(&rt.vault)))
            .ok_or(DaemonError::VaultLocked)?;
        rt.check_media_grant(handle)
    }

    pub(crate) fn media_upload_allowed(&self, hop: &RouteHop) -> bool {
        self.router_controls
            .read()
            .is_ok_and(|controls| !controls.media_denied.contains_key(&hop.hop_pk))
    }

    pub(crate) fn require_media_destination(&self, hop: &RouteHop) -> Result<()> {
        if !self.media_upload_allowed(hop) {
            return Err(DaemonError::Forbidden(
                "media uploads to this router are disabled".into(),
            ));
        }
        Ok(())
    }

    /// Transport stays available for reads and sealed messages. Aliases of
    /// the same router count as one destination, even under a copy limit.
    pub(crate) fn eligible_media_destinations(&self, mut relays: Vec<RouteHop>) -> Vec<RouteHop> {
        let mut seen = BTreeSet::new();
        relays.retain(|hop| self.media_upload_allowed(hop) && seen.insert(hop.hop_pk));
        relays
    }

    async fn replicate_new_attachment(
        &self,
        handle: [u8; 32],
        chunks: &[Vec<u8>],
        placement: &UploadPlacement,
    ) -> Result<MediaReplicationReport> {
        let relay_limit = self.attachment_relay_limit();
        if relay_limit == Some(0) || placement.count() == Some(0) {
            return Ok(MediaReplicationReport {
                relay_copy_limit: relay_limit,
                selected_router_count: placement.count(),
                separation_skipped: placement.separate().then_some(0),
                ..MediaReplicationReport::default()
            });
        }
        let mut relays = self.client_routers().await;
        if let Some(primary) = self.primary_relay_addr.lock().await.as_deref() {
            relays.sort_by_key(|hop| hop.addr != primary);
        }
        let mut relays = self.eligible_media_destinations(relays);
        let separation_skipped = placement.select(&mut relays, relay_limit);
        let mut report = self
            .transfer_replica_chunks(handle, chunks, &relays, None, Some(placement))
            .await?;
        report.relay_copy_limit = relay_limit;
        report.selected_router_count = placement.count();
        report.separation_skipped = separation_skipped;
        Ok(report)
    }

    pub(crate) async fn replicate_media_chunks(
        &self,
        handle: [u8; 32],
        chunks: &[Vec<u8>],
        relays: &[RouteHop],
        repair: Option<&ReplicaRepairAccess<'_>>,
    ) -> Result<MediaReplicationReport> {
        self.transfer_replica_chunks(handle, chunks, relays, repair, None)
            .await
    }

    async fn transfer_replica_chunks(
        &self,
        handle: [u8; 32],
        chunks: &[Vec<u8>],
        relays: &[RouteHop],
        repair: Option<&ReplicaRepairAccess<'_>>,
        placement: Option<&UploadPlacement>,
    ) -> Result<MediaReplicationReport> {
        let mut report = MediaReplicationReport::default();
        let ciphertext_bytes = chunks.iter().map(|chunk| chunk.len() as u64).sum();
        if chunks.is_empty() || relays.is_empty() {
            return Ok(report);
        }
        let part_hashes = replica_part_hashes(chunks);
        'relay: for hop in relays {
            if repair.is_none() && !self.media_upload_allowed(hop) {
                continue;
            }
            if repair.is_none() && !self.may_send_copy(report.relays_attempted) {
                break;
            }
            report.relays_attempted += 1;
            let mut relay_expiry = None;
            let mut verified_staging = false;
            let mut remaining: VecDeque<_> = (0..chunks.len()).collect();
            while let Some(index) = remaining.pop_front() {
                if let Some(access) = repair {
                    if !self.client_routers().await.contains(hop)
                        || !self.overlay.has_live_relay_tunnel(hop).await
                    {
                        return Err(DaemonError::RelayKeyMismatch);
                    }
                    self.check_replica_repair(access).await?;
                } else if !self
                    .may_upload_chunk(placement, report.relays_attempted - 1)
                    .await
                {
                    break 'relay;
                }
                // A key can be denied while waiting for another chunk's
                // acknowledgment or rechecking an explicit repair grant.
                if repair.is_some() {
                    self.require_media_destination(hop)?;
                } else if !self.media_upload_allowed(hop) {
                    continue 'relay;
                }
                let result = self
                    .overlay
                    .call_direct(
                        hop,
                        AppCall::ReplicaStageChunk {
                            handle,
                            chunk_index: u32::try_from(index).map_err(|_| {
                                DaemonError::InvalidInput("too many replica chunks".into())
                            })?,
                            ciphertext_bytes,
                            data: chunks[index].clone(),
                            accept_expiring: true,
                            part_hashes: if index == 0 {
                                part_hashes.clone()
                            } else {
                                Vec::new()
                            },
                        },
                    )
                    .await;
                match result {
                    Ok(AppReply::ReplicaStageChunkAck {
                        accepted: true,
                        refusal: None,
                        uploads_paused: false,
                        expires_at_ms,
                        verified_complete,
                    }) => {
                        relay_expiry = expires_at_ms.filter(valid_relay_expiry);
                        match verified_complete {
                            // A retry can fill the last hole before we resend every part.
                            Some(true) if verified_staging || chunks.len() == 1 => break,
                            Some(false)
                                if (index == 0 || verified_staging)
                                    && !remaining.is_empty()
                                    && expires_at_ms.is_none() =>
                            {
                                // Only after the router pins the manifest, send the
                                // short tail early and fill the interior in order.
                                if index == 0 {
                                    remaining.rotate_right(1);
                                }
                                verified_staging = true;
                            }
                            // Older routers and exact retries of an existing stored copy
                            // require a positive reply for every part, in sequence.
                            None if !verified_staging => {}
                            _ => continue 'relay,
                        }
                    }
                    Ok(AppReply::ReplicaStageChunkAck {
                        accepted: false,
                        refusal: Some(ReplicaStageRefusal::StorageQuota),
                        uploads_paused: false,
                        ..
                    }) => {
                        report.relays_without_space += 1;
                        continue 'relay;
                    }
                    Ok(AppReply::ReplicaStageChunkAck {
                        accepted: false,
                        refusal: Some(ReplicaStageRefusal::Rejected),
                        uploads_paused: true,
                        ..
                    }) => {
                        *report.relays_paused.get_or_insert(0) += 1;
                        continue 'relay;
                    }
                    _ => continue 'relay,
                }
            }
            report.replicas_stored += 1;
            if let Some(expiry) = relay_expiry {
                report.earliest_relay_expiry_ms = Some(
                    report
                        .earliest_relay_expiry_ms
                        .map_or(expiry, |previous| previous.min(expiry)),
                );
            }
        }
        if let Some(access) = repair {
            self.check_replica_repair(access).await?;
        }
        Ok(report)
    }

    pub(crate) async fn remove_local_attachment(
        &self,
        message_id: &str,
        attachment_index: usize,
    ) -> Result<usize> {
        let mut guard = self.unlocked.lock().await;
        let rt = guard.as_mut().ok_or(DaemonError::VaultLocked)?;
        let message = rt
            .vault
            .get_message(message_id)?
            .filter(|message| !message.deleted)
            .ok_or_else(|| DaemonError::NotFound("message".to_string()))?;
        let attachments: Vec<AttachmentRef> =
            serde_json::from_str(&message.attachments_json).unwrap_or_default();
        let attachment = attachments
            .get(attachment_index)
            .ok_or_else(|| DaemonError::NotFound("message attachment".to_string()))?;
        let cid = parse_wbg0_or_hex_32(&attachment.blob_cid)?;
        self.stop_offline_saves_for_copy(rt, &cid)?;
        let removed = self.blockstore.delete_attachment_copy(&cid)?;
        rt.media_seeds.revoke_copy(&cid);
        rt.media_chunks.cancel_video_retention(&cid);
        Ok(removed)
    }

    pub(crate) async fn fetch_media_replica_chunk(
        &self,
        relay_hops: &[RouteHop],
        handle: [u8; 32],
        chunk_index: u32,
    ) -> Result<Option<Vec<u8>>> {
        let mut busy = false;
        for hop in relay_hops {
            match self
                .overlay
                .call_direct(
                    hop,
                    AppCall::ReplicaGetChunk {
                        handle,
                        chunk_index,
                    },
                )
                .await
            {
                Ok(AppReply::ReplicaGetChunkResult {
                    chunk_index: returned_index,
                    data: Some(chunk),
                }) if returned_index == chunk_index => return Ok(Some(chunk)),
                Err(OverlayError::RpcTimeout | OverlayError::TransportTimeout) => busy = true,
                Ok(AppReply::Error { message })
                    if message == wbg_overlay::node::RELAY_READ_BUSY =>
                {
                    busy = true
                }
                _ => {}
            }
        }
        if busy {
            Err(DaemonError::RelayReadBusy)
        } else {
            Ok(None)
        }
    }

    // -------------------------------------------------------------------------
    // Shared View & Lookup Helpers
    // -------------------------------------------------------------------------

    fn dm_view(&self, vault: &VaultDb, rec: &MessageRecord) -> Result<MessageView> {
        let mut view = Self::build_message_view(vault, rec)?;
        if view.retry_pending == Some(true)
            && let Some(hold) = self.retry_hold(vault, &format!("dm:{}", rec.message_id))?
        {
            view.retry_held = true;
            view.retry_unreadable = matches!(hold, DaemonError::UnreadableRetry);
        }
        Ok(view)
    }

    pub(crate) fn build_message_view(vault: &VaultDb, rec: &MessageRecord) -> Result<MessageView> {
        let mut attachments: Vec<AttachmentRef> =
            if rec.deleted || rec.attachments_json.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&rec.attachments_json).unwrap_or_default()
            };
        // This path also reads older vault records and merged Space history.
        sanitize_video_choices(rec.scope_kind, &mut attachments);
        let embed: Option<EmbedPreview> = if rec.deleted || rec.embed_json.trim().is_empty() {
            None
        } else {
            serde_json::from_str(&rec.embed_json).ok()
        };

        let mut reactions = BTreeMap::new();
        if !rec.deleted {
            for summary in vault.get_reaction_counts(&rec.message_id)? {
                reactions.insert(summary.emoji, summary.sender_ids);
            }
        }

        let retry_pending = if rec.scope_kind == MessageScopeKind::Dm
            && !rec.deleted
            && !rec.receipt_state.is_recipient_confirmed()
        {
            Some(vault.has_outbox_entry(&format!("dm:{}", rec.message_id))?)
        } else {
            None
        };

        let deadline = if rec.scope_kind == MessageScopeKind::Dm && !rec.deleted {
            vault.dm_deadline(&rec.message_id)?
        } else {
            None
        };
        Ok(MessageView {
            message_id: rec.message_id.clone(),
            local_expires_at_ms: deadline.map(|(at, _)| at),
            local_expiry_revision: deadline.map(|(_, revision)| revision),
            scope_kind: rec.scope_kind.as_str().to_string(),
            scope_id: rec.scope_id.clone(),
            thread_root_id: rec.thread_root_id.clone(),
            reply_to_id: rec.reply_to_id.clone(),
            sender_id: rec.sender_id.clone(),
            sender_alias: rec.sender_alias.clone(),
            body: if rec.deleted {
                String::new()
            } else {
                rec.body.clone()
            },
            attachments,
            embed,
            receipt_state: Self::dm_receipt_label(vault, &rec.message_id, rec.receipt_state)?
                .to_string(),
            retry_pending,
            retry_held: false,
            retry_unreadable: false,
            sent_from_linked_device: vault.sent_from_linked_device(rec)?,
            // Match linked history for both ordinary and linked texts. The desktop
            // already has the ID. It only needs a short prefix for display ties.
            dm_tie_order: (rec.scope_kind == MessageScopeKind::Dm
                && rec.message_id.starts_with("dm-"))
            .then(|| hex::encode(&blake3::hash(rec.message_id.as_bytes()).as_bytes()[..8])),
            reactions,
            deleted: rec.deleted,
            created_at_ms: rec.created_at_ms,
            edited_at_ms: if rec.deleted { None } else { rec.edited_at_ms },
            post_verified: if !rec.deleted
                && rec.scope_kind == MessageScopeKind::Channel
                && rec.edited_at_ms.is_none()
            {
                Some(crate::space_posts::verified(vault, rec)?)
            } else {
                None
            },
            edit_verified: if !rec.deleted
                && rec.scope_kind == MessageScopeKind::Channel
                && rec.edited_at_ms.is_some()
            {
                Some(crate::spaces::saved_edit_proof(vault, rec)?.is_some())
            } else {
                None
            },
        })
    }

    pub(crate) fn lookup_known_descriptor(
        rt: &UnlockedRuntime,
        account_id: &str,
    ) -> Option<IdentityDescriptor> {
        if account_id == rt.account_id_str {
            return Some(rt.descriptor.clone());
        }
        if let Ok(Some(c)) = rt.vault.get_contact(account_id)
            && let Ok(desc) = IdentityDescriptor::from_bytes(&c.descriptor_cbor)
        {
            return Some(desc);
        }
        rt.known_endpoints
            .get(account_id)
            .and_then(|ep| IdentityDescriptor::from_bytes(&ep.descriptor_bytes).ok())
    }

    pub(crate) fn lookup_known_route(
        rt: &UnlockedRuntime,
        account_id: &str,
    ) -> Option<PrivateRoute> {
        if account_id == rt.account_id_str {
            return Some(rt.private_route.clone());
        }
        if let Ok(Some(c)) = rt.vault.get_contact(account_id)
            && let Ok(route) = PrivateRoute::from_bytes(&c.route_blob)
        {
            return Some(route);
        }
        rt.known_endpoints
            .get(account_id)
            .and_then(|ep| PrivateRoute::from_bytes(&ep.route_bytes).ok())
    }
}

// -----------------------------------------------------------------------------
// Zero-Knowledge Overlay `AppCall` Handler (Safe for Vaultless `--relay` Nodes!)
// -----------------------------------------------------------------------------

fn directory_reply_error(error: &DaemonError) -> String {
    match error {
        DaemonError::Dht(_) => "invalid or stale directory entry",
        DaemonError::Vault(VaultError::DhtQuotaExceeded) => "directory quota exceeded",
        _ => "directory storage unavailable",
    }
    .to_owned()
}

fn handle_dht_register_call(owner_pk: [u8; 32], schema_cbor: &[u8], core: &DaemonCore) -> AppReply {
    let register = || -> Result<OpaqueRecordId> {
        let schema = DhtSchema::from_canonical_cbor(schema_cbor)?;
        let id = OpaqueRecordId::derive(&owner_pk, &schema)?;
        core.store_dht_record(id, owner_pk, schema)
    };
    match register() {
        Ok(id) => AppReply::DhtRegistered {
            record_id: id.to_bytes(),
            error: None,
        },
        Err(error) => AppReply::DhtRegistered {
            record_id: [0; 32],
            error: Some(directory_reply_error(&error)),
        },
    }
}

fn handle_dht_put_call(
    record_id: [u8; 32],
    subkey: u16,
    seq: u64,
    signed_subkey_cbor: &[u8],
    core: &DaemonCore,
) -> AppReply {
    let put = || -> Result<()> {
        let entry = SignedSubkey::from_cbor_bytes(signed_subkey_cbor)?;
        if entry.record_id.to_bytes() != record_id || entry.subkey != subkey || entry.seq != seq {
            return Err(wbg_dht::DhtError::InvalidEncoding("subkey envelope mismatch").into());
        }
        core.store_dht_subkey(entry)
    };
    let result = put();
    AppReply::DhtPutAck {
        accepted: result.is_ok(),
        error: result.as_ref().err().map(directory_reply_error),
    }
}

fn handle_overlay_rpc_call(call: AppCall, core: &DaemonCore) -> AppReply {
    // Reads are sensitive too. Never let a caller probe the local cache,
    // including after the vault is locked. Ping is used for peer liveness.
    if !core.config.relay_enabled
        && (core.managed_mesh()
            || matches!(
                call,
                AppCall::DhtRegister { .. }
                    | AppCall::DhtPut { .. }
                    | AppCall::DhtGet { .. }
                    | AppCall::DhtGetSince { .. }
                    | AppCall::DhtWatch { .. }
            ))
    {
        return AppReply::Error {
            message: "chat clients do not host records".into(),
        };
    }
    let dht = &core.dht;
    let blockstore = &core.blockstore;
    let relay_capable = core.config.relay_enabled;
    if matches!(
        call,
        AppCall::DhtGet { .. } | AppCall::DhtGetSince { .. } | AppCall::DhtWatch { .. }
    ) && let Err(error) = core.expire_relay_directory()
    {
        return AppReply::Error {
            message: directory_reply_error(&error),
        };
    }
    match call {
        AppCall::DhtRegister {
            owner_pk,
            schema_cbor,
        } => handle_dht_register_call(owner_pk, &schema_cbor, core),
        AppCall::DhtPut {
            record_id,
            subkey,
            seq,
            signed_subkey_cbor,
        } => handle_dht_put_call(record_id, subkey, seq, &signed_subkey_cbor, core),
        AppCall::DhtGet { record_id, subkey } => {
            let oid = OpaqueRecordId::from_bytes(record_id);
            let signed_subkey_cbor = dht
                .get_subkey(oid, subkey)
                .and_then(|e| e.to_cbor_bytes().ok());
            let descriptor_cbor = dht
                .get_record_descriptor(oid)
                .and_then(|desc| encode_cbor_vec(&desc).ok());
            AppReply::DhtGetResult {
                record_id,
                subkey,
                signed_subkey_cbor,
                descriptor_cbor,
            }
        }
        AppCall::DhtGetSince {
            record_id,
            since_seq,
        } => {
            let oid = OpaqueRecordId::from_bytes(record_id);
            let entries_cbor = dht
                .get_subkeys_since(oid, since_seq)
                .into_iter()
                .filter_map(|e| e.to_cbor_bytes().ok())
                .collect();
            AppReply::DhtGetSinceResult {
                record_id,
                entries_cbor,
            }
        }
        AppCall::DhtWatch { record_id } => {
            // Do not allocate an unbounded watch queue for unknown IDs.
            let id = OpaqueRecordId::from_bytes(record_id);
            let subscribed = dht.has_record(id);
            if subscribed {
                let _ = dht.watch_record(id);
            }
            AppReply::DhtWatchAck { subscribed }
        }
        AppCall::BlockPutChunk { .. } | AppCall::BlockGetChunk { .. } => AppReply::Error {
            message: "digest-addressed block replication is disabled".to_string(),
        },
        AppCall::ReplicaPutChunk { .. } => AppReply::ReplicaPutChunkAck { stored: false },
        AppCall::ReplicaStageChunk {
            handle,
            chunk_index,
            ciphertext_bytes,
            data,
            accept_expiring,
            part_hashes,
        } => {
            let result = if relay_capable && !blockstore.router_store_detached() {
                let space = HostSpace::measure(&core.config, blockstore);
                core.replica_staging
                    .lock()
                    .map_err(|_| StageRefusal::Rejected)
                    .and_then(|mut staging| {
                        staging.stage_with_space(
                            blockstore,
                            ReplicaChunk {
                                handle,
                                chunk_index,
                                ciphertext_bytes,
                                data,
                                accept_expiring,
                                part_hashes,
                            },
                            Instant::now(),
                            unix_ms(),
                            space,
                        )
                    })
            } else {
                Err(StageRefusal::Rejected)
            };
            let (expires_at_ms, verified_complete, refusal, uploads_paused) = match result {
                Ok(_) if blockstore.router_store_detached() => {
                    (None, None, Some(ReplicaStageRefusal::Rejected), false)
                }
                Ok(outcome) => {
                    // Admission and disk locks have been released. A retry of
                    // an already stored part is a successful response only.
                    if matches!(outcome, StageOutcome::Committed { .. }) {
                        core.record_replica_commit(ciphertext_bytes);
                    }
                    let (expiry, complete) = outcome.acknowledgement();
                    (expiry, complete, None, false)
                }
                Err(StageRefusal::StorageQuota) => {
                    (None, None, Some(ReplicaStageRefusal::StorageQuota), false)
                }
                Err(StageRefusal::Rejected) => {
                    (None, None, Some(ReplicaStageRefusal::Rejected), false)
                }
                Err(StageRefusal::UploadsPaused) => {
                    (None, None, Some(ReplicaStageRefusal::Rejected), true)
                }
            };
            AppReply::ReplicaStageChunkAck {
                accepted: refusal.is_none(),
                refusal,
                uploads_paused,
                expires_at_ms,
                verified_complete,
            }
        }
        AppCall::ReplicaGetChunk {
            handle,
            chunk_index,
        } => {
            let data = relay_capable
                .then(|| replica_chunk(blockstore, &handle, chunk_index, unix_ms()))
                .flatten()
                .filter(|_| !blockstore.router_store_detached());
            if let Some(chunk) = &data {
                core.record_replica_read(chunk.len() as u64);
            }
            AppReply::ReplicaGetChunkResult { chunk_index, data }
        }
        AppCall::ReplicaProbe {
            handle,
            ciphertext_bytes,
        } => relay_capable
            .then(|| replica_probe(blockstore, &handle, ciphertext_bytes, unix_ms()))
            .flatten()
            .filter(|_| !blockstore.router_store_detached())
            .map_or_else(
                || AppReply::Error {
                    message: "replica status unavailable".into(),
                },
                |(availability, present, expires_at_ms)| AppReply::ReplicaProbeResult {
                    availability,
                    present,
                    expires_at_ms,
                    draining: availability == wbg_overlay::ReplicaAvailability::Complete
                        && core.overlay.router_draining(),
                },
            ),
        AppCall::RouteDescriptorFetch { target_id } => AppReply::RouteDescriptorResult {
            target_id,
            route_blob: None,
        },
        AppCall::Ping { nonce } => AppReply::Pong {
            nonce,
            relay_capable,
        },
        AppCall::RelayForwardCheck { .. } => AppReply::RelayForwardStatus {
            available: false,
            status: None,
        },
        AppCall::RouterControl { request } => AppReply::RouterControl {
            response: core.handle_router_control(request),
        },
    }
}

/// Use the same opaque handle for both encodings of a saved attachment.
/// Never place a raw content key in a revocation marker.
pub(crate) fn saved_media_handle(cid: &str, key: &str) -> Option<[u8; 32]> {
    let cid = parse_wbg0_or_hex_32(cid).ok()?;
    let key = Zeroizing::new(parse_wbg0_or_hex_32(key).ok()?);
    Some(media_replica_handle(&cid, &MediaKey::from_bytes(*key)))
}

pub(crate) fn media_replica_handle(blob_cid: &[u8; 32], media_key: &MediaKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(media_key.as_bytes());
    hasher.update(b"wbg.v0.media.replica-handle\0");
    hasher.update(blob_cid);
    *hasher.finalize().as_bytes()
}

pub(crate) struct MediaDraft<'a> {
    pub scope: Option<(MessageScopeKind, &'a str)>,
    pub mime: String,
    pub filename: String,
    pub commons_source: Option<CommonsMediaSource>,
}

struct EncryptedAttachment {
    attachment: AttachmentRef,
    cid: [u8; 32],
    replica_handle: [u8; 32],
    chunks: Vec<Vec<u8>>,
}

pub(crate) fn media_draft_release_token(session: &[u8; 16], cid: &[u8; 32]) -> [u8; 32] {
    let key = Zeroizing::new(blake3::derive_key(
        "wobbegong media draft release v1",
        session,
    ));
    *blake3::keyed_hash(&key, cid).as_bytes()
}

impl EncryptedAttachment {
    fn new(
        plaintext: &[u8],
        mime: String,
        filename: String,
        commons_source: Option<CommonsMediaSource>,
        alt_text: Option<String>,
    ) -> Result<Self> {
        let (chunks, cap) = encrypt_media(plaintext, &mime)?;
        let cid = *cap.blob_cid.as_bytes();
        let replica_handle = media_replica_handle(&cid, &cap.media_key);
        Ok(Self {
            attachment: AttachmentRef {
                blob_cid: cap.blob_cid.to_wbg0_string(),
                media_key: encode_wbg0_string(cap.media_key.as_bytes()),
                filename,
                mime,
                total_bytes: cap.total_bytes,
                chunk_count: cap.chunk_count,
                sha256_or_b3: Some(encode_wbg0_string(cap.plaintext_blake3())),
                commons_source,
                alt_text,
                smaller_video_for: None,
            },
            cid,
            replica_handle,
            chunks: chunks.into_iter().map(|chunk| chunk.ciphertext).collect(),
        })
    }
}

struct OpenedMedia {
    cid: [u8; 32],
    plaintext: Zeroizing<Vec<u8>>,
    replica_handle: [u8; 32],
    // Verified ciphertext eligible to be stored as a complete local copy.
    missing_local: Option<Vec<Vec<u8>>>,
}

enum MediaOutput {
    Plaintext,
    CiphertextOnly,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MediaReadSource {
    Local,
    LocalOrCached,
    PreferLocal,
    Relay,
}

#[derive(Clone, Copy)]
pub(crate) enum SavedDmMedia<'a> {
    Gif,
    UploadedVideo(&'a str),
    UploadedImage(&'a str),
    Commons {
        url: &'a str,
        expected_revision: Option<&'a CommonsFileRevision>,
    },
}

pub(crate) enum SavedDmImage<'a> {
    Gif,
    Still(&'a str),
}

fn saved_dm_media(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
    selection: SavedDmMedia<'_>,
) -> Result<(String, AttachmentRef)> {
    match selection {
        SavedDmMedia::Gif => saved_dm_gif(rt, message_id, index),
        SavedDmMedia::UploadedVideo(blob_cid) => {
            let source = dm_attachment(rt, message_id, index)?;
            playable_video_type(&source.1)?;
            if source.1.commons_source.is_some() {
                return Err(DaemonError::InvalidInput("choose an uploaded video".into()));
            }
            validate_replica_extent(&source.1)?;
            require_attachment_cid(&source.1, blob_cid)?;
            Ok(source)
        }
        SavedDmMedia::UploadedImage(blob_cid) => {
            let source = saved_dm_image(rt, message_id, index, blob_cid)?;
            if source.1.commons_source.is_some() {
                return Err(DaemonError::InvalidInput(
                    "choose an uploaded still image".into(),
                ));
            }
            Ok(source)
        }
        SavedDmMedia::Commons {
            url,
            expected_revision,
        } => {
            let source = local_dm_commons(rt, message_id, index, url)?;
            if let Some(expected) = expected_revision
                && !source.1.commons_source.as_ref().is_some_and(|current| {
                    current.page_id == expected.page_id && current.revision == expected.revision
                })
            {
                return Err(DaemonError::Conflict(
                    "saved Commons revision changed".into(),
                ));
            }
            Ok(source)
        }
    }
}

pub(crate) fn is_saved_image_type(mime: &str) -> bool {
    matches!(mime, "image/png" | "image/jpeg" | "image/webp")
}

fn saved_dm_image(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
    blob_cid: &str,
) -> Result<(String, AttachmentRef)> {
    let source = dm_attachment(rt, message_id, index)?;
    if !is_saved_image_type(&source.1.mime) {
        return Err(DaemonError::InvalidInput(
            "choose a saved PNG, JPEG, or WebP image".into(),
        ));
    }
    validate_replica_extent(&source.1)?;
    require_attachment_cid(&source.1, blob_cid)?;
    Ok(source)
}

fn require_attachment_cid(attachment: &AttachmentRef, expected: &str) -> Result<()> {
    if parse_wbg0_or_hex_32(expected)? != parse_wbg0_or_hex_32(&attachment.blob_cid)? {
        return Err(DaemonError::Conflict(
            "the source attachment changed".into(),
        ));
    }
    Ok(())
}

fn saved_dm_gif(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
) -> Result<(String, AttachmentRef)> {
    let source = dm_attachment(rt, message_id, index)?;
    if source.1.mime != "image/gif" {
        return Err(DaemonError::InvalidInput("choose a saved GIF".into()));
    }
    validate_replica_extent(&source.1)?;
    Ok(source)
}

fn local_dm_commons(
    rt: &UnlockedRuntime,
    message_id: &str,
    index: usize,
    url: &str,
) -> Result<(String, AttachmentRef)> {
    let (kind, page_url) = saved_commons_page(url)?;
    let source = dm_attachment(rt, message_id, index)?;
    let media = &source.1;
    if !media.commons_source.as_ref().is_some_and(|provenance| {
        saved_commons_source_matches(provenance, &media.mime, media.total_bytes, kind, &page_url)
    }) {
        return Err(DaemonError::NotFound("saved Commons attachment".into()));
    }
    Ok(source)
}

fn require_share_destination(rt: &UnlockedRuntime, contact_id: &str) -> Result<()> {
    rt.ensure_dm_allowed(contact_id)?;
    if rt.vault.get_contact(contact_id)?.is_none() || rt.vault.get_dm_session(contact_id)?.is_none()
    {
        return Err(DaemonError::NotFound("destination DM".into()));
    }
    Ok(())
}

fn parse_dm_operation_id(value: &str) -> Result<[u8; 16]> {
    let mut id = [0; 16];
    hex::decode_to_slice(value, &mut id).map_err(|_| {
        DaemonError::InvalidInput("direct send operation ID must contain 32 hex characters".into())
    })?;
    Ok(id)
}

// -----------------------------------------------------------------------------
// Pure Utility & Codec Helpers
// -----------------------------------------------------------------------------

// Keep only positive dates representable by the browser. A malformed
// deadline must not make a valid acknowledgement impossible to save.
pub(crate) fn valid_relay_expiry(date: &u64) -> bool {
    (1..=8_640_000_000_000_000).contains(date)
}

pub(crate) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn dm_retry_delay_ms(attempts: u32, base_delay_ms: u64) -> u64 {
    base_delay_ms
        .saturating_mul(1 << attempts.min(6))
        .min(MAX_DM_RETRY_MS)
}

pub(crate) fn random_hex_8() -> Result<String> {
    let mut b = [0u8; 4];
    getrandom::getrandom(&mut b).map_err(|_| DaemonError::Io)?;
    Ok(hex::encode(b))
}

fn dm_receipt_proof(
    key: &[u8; 32],
    acknowledging_peer: &[u8; 32],
    original_sender: &[u8; 32],
    message_id: &str,
    state: u8,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(DM_RECEIPT_DOMAIN);
    hasher.update(acknowledging_peer);
    hasher.update(original_sender);
    hasher.update(&[state]);
    hasher.update(message_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn verify_dm_receipt_proof(
    key: &[u8; 32],
    acknowledging_peer: &[u8; 32],
    original_sender: &[u8; 32],
    message_id: &str,
    state: u8,
    proof: &[u8],
) -> bool {
    let expected = dm_receipt_proof(key, acknowledging_peer, original_sender, message_id, state);
    bool::from(expected.as_slice().ct_eq(proof))
}

#[cfg(test)]
#[tokio::test]
async fn pinned_standby_returns_without_interrupting_the_other_router() {
    let temp = tempfile::tempdir().unwrap();
    let router = |name: &str| {
        let mut config = DaemonConfig::new(temp.path().join(name));
        config.relay_enabled = true;
        crate::DaemonHandle::spawn(config)
    };
    let first = router("first").await.unwrap();
    let second = router("second").await.unwrap();
    let mut config = DaemonConfig::new(temp.path().join("client"));
    config.automatic_relay_discovery = false;
    config.bootstrap_relays = vec![first.peer_spec(), second.peer_spec()];
    config.sync_interval = Duration::from_millis(100);
    let client = crate::DaemonHandle::spawn(config).await.unwrap();
    let core = &client.core;
    let wait_for_both = || async {
        tokio::time::timeout(Duration::from_secs(3), async {
            while core.client_routers().await.len() != 2 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    };
    wait_for_both().await;
    core.reconcile_primary_relay(Some(&first.listen_addr_string()), true)
        .await
        .unwrap();
    core.create_account(CreateAccountRequest {
        alias: "Sender".into(),
        passphrase: "standby-rebind-fixture".into(),
        home_domain: None,
    })
    .await
    .unwrap();
    let route = async || {
        core.unlocked
            .lock()
            .await
            .as_ref()
            .unwrap()
            .private_route
            .clone()
    };
    let initial = route().await;
    let handshakes = first.overlay().bootstrap_handshakes();
    core.overlay
        .set_excluded_keys(vec![second.overlay().hop_public_key()])
        .await;
    core.ensure_configured_relays_connected(true).await;
    let live = core.client_routers().await;
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].hop_pk, first.overlay().hop_public_key());
    core.overlay.set_excluded_keys(Vec::new()).await;
    wait_for_both().await;
    core.handle_tunnel_rebind(core.overlay.tunnel_bind_epoch())
        .await;
    assert_eq!(route().await, initial);
    assert_eq!(first.overlay().bootstrap_handshakes(), handshakes);
    client.shutdown().await;
    second.shutdown().await;
    first.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn client_cache_is_private_and_router_never_opens_a_personal_profile() {
    let temp = tempfile::tempdir().unwrap();
    let client = DaemonConfig::new(temp.path());
    let mut router = client.clone();
    router.relay_enabled = true;
    let daemon = crate::DaemonHandle::spawn(client.clone()).await.unwrap();
    let core = &daemon.core;
    core.create_account(CreateAccountRequest {
        alias: "Owner".into(),
        passphrase: "local-role-fixture".into(),
        home_domain: None,
    })
    .await
    .unwrap();
    let owner_pk = [9; 32];
    let cap = create_contact_directory(owner_pk, 1).unwrap();
    let record_id = cap.record_id.to_bytes();
    let register = || AppCall::DhtRegister {
        owner_pk,
        schema_cbor: cap.schema.to_canonical_cbor().unwrap(),
    };
    assert!(matches!(
        handle_overlay_rpc_call(register(), core),
        AppReply::Error { .. }
    ));
    assert!(!core.dht.has_record(cap.record_id));
    core.store_dht_record(cap.record_id, owner_pk, cap.schema.clone())
        .unwrap();
    for locked in [false, true] {
        if locked {
            core.lock_account().await;
        }
        for request in [
            register(),
            AppCall::DhtGet {
                record_id,
                subkey: 0,
            },
            AppCall::DhtGetSince {
                record_id,
                since_seq: 0,
            },
            AppCall::DhtWatch { record_id },
            AppCall::DhtPut {
                record_id,
                subkey: 0,
                seq: 1,
                signed_subkey_cbor: vec![],
            },
        ] {
            assert!(matches!(
                handle_overlay_rpc_call(request, core),
                AppReply::Error { .. }
            ));
        }
    }
    daemon.shutdown().await;
    assert!(matches!(
        crate::DaemonHandle::spawn(router.clone()).await,
        Err(DaemonError::ProfileRoleConflict)
    ));
    assert!(!temp.path().join("relay-dht").exists());
    // A legacy mixed directory remains available to its owner as a client.
    std::fs::remove_file(temp.path().join("profile-role")).unwrap();
    std::fs::create_dir(temp.path().join("relay-dht")).unwrap();
    assert!(matches!(
        crate::DaemonHandle::spawn(router).await,
        Err(DaemonError::ProfileRoleConflict)
    ));
    let recovered = crate::DaemonHandle::spawn(client).await.unwrap();
    assert_eq!(recovered.core.vault_status(), VaultStatus::Found);
    recovered.shutdown().await;
}

#[cfg(test)]
#[cfg(unix)]
#[tokio::test]
async fn directory_commit_precedes_ack_cache_and_watcher() {
    let temp = tempfile::tempdir().unwrap();
    let mut config = DaemonConfig::new(temp.path());
    config.relay_enabled = true;
    let daemon = crate::DaemonHandle::spawn(config).await.unwrap();
    let core = &daemon.core;
    let writer = SigningKey::from_bytes(&[7; 32]);
    let owner = writer.verifying_key().to_bytes();
    let cap = create_contact_directory(owner, 1).unwrap();
    let schema = cap.schema.to_canonical_cbor().unwrap();
    let register = || handle_dht_register_call(owner, &schema, core);
    let dir = temp.path().join("relay-dht");
    let moved = temp.path().join("relocated");
    // Moving the database away makes SQLite unable to create its rollback
    // journal. Restore the original directory and retry the very same write.
    std::fs::rename(&dir, &moved).unwrap();
    assert!(matches!(
        register(),
        AppReply::DhtRegistered { error: Some(_), .. }
    ));
    assert!(!core.dht.has_record(cap.record_id));
    std::fs::rename(&moved, &dir).unwrap();
    assert!(matches!(
        register(),
        AppReply::DhtRegistered { error: None, .. }
    ));
    let mut events = core.dht.watch_record(cap.record_id);
    let entry = cap.seal_subkey(0, 5, &writer, b"fixture").unwrap();
    let put = |signed: &SignedSubkey| {
        handle_dht_put_call(
            cap.record_id.to_bytes(),
            0,
            signed.seq,
            &signed.to_cbor_bytes().unwrap(),
            core,
        )
    };
    std::fs::rename(&dir, &moved).unwrap();
    assert!(matches!(
        put(&entry),
        AppReply::DhtPutAck {
            accepted: false,
            error: Some(_)
        }
    ));
    assert!(core.dht.get_subkey(cap.record_id, 0).is_none());
    assert!(events.try_recv().is_err());
    std::fs::rename(&moved, &dir).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            put(&entry),
            AppReply::DhtPutAck {
                accepted: true,
                error: None
            }
        ));
    }
    let conflict = cap.seal_subkey(0, 5, &writer, b"different").unwrap();
    assert!(matches!(
        put(&conflict),
        AppReply::DhtPutAck {
            accepted: false,
            ..
        }
    ));
    assert_eq!(events.try_recv().unwrap().seq, 5);
    assert!(events.try_recv().is_err());
    let reopened = DhtEngine::new();
    let store = RelayDhtStore::open(&dir).unwrap();
    assert_eq!(store.load_into_engine(&reopened).unwrap(), 1);
    assert_eq!(reopened.get_subkey(cap.record_id, 0), Some(entry));
    daemon.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn pending_preview_ends_when_its_vault_session_locks() {
    use std::cell::Cell;
    use std::future::{pending, poll_fn};
    use std::task::Poll;

    let temp = tempfile::tempdir().unwrap();
    let daemon = crate::DaemonHandle::spawn(DaemonConfig::new(temp.path()))
        .await
        .unwrap();
    let core = &daemon.core;
    let passphrase = "pending-preview-fixture";
    core.create_account(CreateAccountRequest {
        alias: "Preview fixture".into(),
        passphrase: passphrase.into(),
        home_domain: None,
    })
    .await
    .unwrap();
    let started = Cell::new(false);
    let mut preview = Box::pin(core.preview_in_vault(true, async {
        started.set(true);
        pending::<Result<()>>().await
    }));
    poll_fn(|cx| {
        assert!(preview.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    assert!(started.get());

    core.lock_account().await;
    core.unlock_account(PassphraseRequest {
        passphrase: passphrase.into(),
    })
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), preview)
            .await
            .unwrap(),
        Err(DaemonError::VaultLocked)
    ));
    assert!(core.preview_in_vault(true, async { Ok(()) }).await.is_ok());
    daemon.shutdown().await;
}

#[cfg(test)]
#[tokio::test]
async fn cancelled_account_preparation_leaves_vault_retryable() {
    use std::future::poll_fn;
    use std::task::Poll;
    use wbg_vault::VaultFiles;

    let temp = tempfile::tempdir().unwrap();
    let daemon = crate::DaemonHandle::spawn(DaemonConfig::new(temp.path()))
        .await
        .unwrap();
    let core = &daemon.core;
    let request = CreateAccountRequest {
        alias: "Setup fixture".into(),
        passphrase: "cancelled-setup-fixture".into(),
        home_domain: None,
    };
    {
        let _route_selection = core.primary_relay_addr.lock().await;
        let mut creation = Box::pin(core.create_account(request.clone()));
        poll_fn(|cx| {
            assert!(creation.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(core.account_transition.try_lock().is_err());
        assert!(matches!(
            VaultDb::inspect_files(temp.path()),
            VaultFiles::Missing
        ));
        // Drop the request while route preparation is waiting.
    }

    let created = core.create_account(request.clone()).await.unwrap();
    core.lock_account().await;
    let opened = core
        .unlock_account(PassphraseRequest {
            passphrase: request.passphrase.clone(),
        })
        .await
        .unwrap();
    assert_eq!(opened.account.account_id, created.account.account_id);
    {
        let runtime = core.unlocked.lock().await;
        let keys = runtime.as_ref().unwrap().vault.list_prekeys().unwrap();
        assert_eq!(keys.len(), INITIAL_ONE_TIME_PREKEYS as usize + 1);
        assert!(keys.iter().any(|key| key.kind == PreKeyKind::Signed));
    }
    daemon.shutdown().await;
}

#[cfg(test)]
#[test]
fn dm_receipt_proof_binds_the_key_endpoints_message_and_state() {
    let key = [1; 32];
    let peer = [2; 32];
    let sender = [3; 32];
    let proof = dm_receipt_proof(&key, &peer, &sender, "dm-1", 2);
    assert!(verify_dm_receipt_proof(
        &key, &peer, &sender, "dm-1", 2, &proof
    ));
    for (key, peer, sender, message_id, state) in [
        ([4; 32], peer, sender, "dm-1", 2),
        (key, [5; 32], sender, "dm-1", 2),
        (key, peer, [6; 32], "dm-1", 2),
        (key, peer, sender, "dm-2", 2),
        (key, peer, sender, "dm-1", 3),
    ] {
        assert!(!verify_dm_receipt_proof(
            &key, &peer, &sender, message_id, state, &proof
        ));
    }
    assert!(!verify_dm_receipt_proof(
        &key,
        &peer,
        &sender,
        "dm-1",
        2,
        &[]
    ));
}

pub(crate) fn encode_cbor_vec<T: Serialize>(val: &T) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::into_writer(val, &mut out).map_err(|_| DaemonError::Cbor)?;
    Ok(out)
}

pub(crate) fn decode_cbor_slice<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let mut cursor = Cursor::new(bytes);
    let parsed: T = ciborium::from_reader(&mut cursor).map_err(|_| DaemonError::Cbor)?;
    if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != bytes.len() {
        return Err(DaemonError::Cbor);
    }
    Ok(parsed)
}

fn sanitize_alias(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if cleaned.is_empty() {
        return Err(DaemonError::InvalidInput(
            "alias must not be empty".to_string(),
        ));
    }
    Ok(cleaned)
}

/// Validate the stored account binding before either activation or offline verification.
pub(crate) fn checked_identity(
    account: &str,
    raw: &[u8],
) -> Result<(PersistedIdentityBundle, IdentityKeyPair)> {
    let bundle = if raw.len() == 64 {
        PersistedIdentityBundle {
            version: 1,
            identity_secret: raw.to_vec(),
            directory_cap_token: String::new(),
            pending_invite_tokens: Vec::new(),
            active_contact_invites: Vec::new(),
            known_endpoints: BTreeMap::new(),
        }
    } else {
        decode_cbor_slice(raw).map_err(|_| DaemonError::InvalidVault)?
    };
    if bundle.version != 1 {
        return Err(DaemonError::InvalidVault);
    }
    let secret: &[u8; 64] = bundle
        .identity_secret
        .as_slice()
        .try_into()
        .map_err(|_| DaemonError::InvalidVault)?;
    let identity = IdentityKeyPair::from_secret_bytes(secret);
    if identity.account_id().to_wbg0_string() != account {
        return Err(DaemonError::InvalidVault);
    }
    Ok((bundle, identity))
}

fn reconstruct_signed_prekey(rec: &PreKeyRecord) -> Result<SignedPreKeyPair> {
    let sk: [u8; 32] = rec
        .secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| DaemonError::InvalidInput("corrupt signed prekey secret".to_string()))?;
    let sig: [u8; 64] =
        rec.sig_bytes.as_slice().try_into().map_err(|_| {
            DaemonError::InvalidInput("corrupt signed prekey signature".to_string())
        })?;
    Ok(SignedPreKeyPair::from_parts(rec.prekey_id, sk, sig))
}

fn reconstruct_one_time_prekey(rec: &PreKeyRecord) -> Result<OneTimePreKeyPair> {
    let sk: [u8; 32] = rec
        .secret_bytes
        .as_slice()
        .try_into()
        .map_err(|_| DaemonError::InvalidInput("corrupt one-time prekey secret".to_string()))?;
    Ok(OneTimePreKeyPair::from_secret_bytes(rec.prekey_id, sk))
}

fn validate_contact_invite_window(
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
) -> Result<()> {
    if expires_at_ms <= now_ms {
        return Err(DaemonError::InviteExpired);
    }
    if issued_at_ms == 0
        || issued_at_ms.checked_add(CONTACT_INVITE_LIFETIME_MS) != Some(expires_at_ms)
        || issued_at_ms > now_ms.saturating_add(CONTACT_INVITE_CLOCK_SKEW_MS)
    {
        return Err(DaemonError::InvalidInput(
            "invalid contact invite time window".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn contact_invite_requires_a_bounded_unexpired_offer() {
    let issued_at = 1_800_000_000_000;
    let expires_at = issued_at + CONTACT_INVITE_LIFETIME_MS;
    assert!(validate_contact_invite_window(issued_at, expires_at, expires_at - 1).is_ok());
    assert!(matches!(
        validate_contact_invite_window(issued_at, expires_at, expires_at),
        Err(DaemonError::InviteExpired)
    ));
    assert!(matches!(
        validate_contact_invite_window(0, 0, issued_at),
        Err(DaemonError::InviteExpired)
    ));
    assert!(validate_contact_invite_window(issued_at, expires_at + 1, issued_at).is_err());
    assert!(
        validate_contact_invite_window(
            issued_at,
            expires_at,
            issued_at - CONTACT_INVITE_CLOCK_SKEW_MS - 1
        )
        .is_err()
    );
}

fn choose_contact_invite_prekey(rt: &UnlockedRuntime) -> Result<OneTimePreKeyPair> {
    let unconsumed = rt.vault.list_unconsumed_one_time_prekeys()?;
    if let Some(key) = unconsumed.iter().find(|key| {
        rt.pending_invites
            .values()
            .all(|invite| invite.one_time_prekey_id != key.prekey_id)
    }) {
        return reconstruct_one_time_prekey(key);
    }
    let all = rt.vault.list_prekeys()?;
    let max_id = all
        .iter()
        .filter(|p| p.kind == PreKeyKind::OneTime)
        .map(|p| p.prekey_id)
        .max()
        .unwrap_or(0);
    let next_id = max_id.checked_add(1).ok_or(VaultError::CounterOverflow)?;
    let opk = OneTimePreKeyPair::generate(next_id)?;
    rt.vault.put_prekey(&PreKeyRecord {
        prekey_id: opk.prekey_id(),
        kind: PreKeyKind::OneTime,
        secret_bytes: opk.secret_bytes().to_vec(),
        public_bytes: opk.public_bytes().to_vec(),
        sig_bytes: Vec::new(),
        consumed: false,
    })?;
    Ok(opk)
}

fn contact_record_to_view(rec: &ContactRecord) -> Result<ContactView> {
    let desc = IdentityDescriptor::from_bytes(&rec.descriptor_cbor)?;
    Ok(ContactView {
        contact_id: rec.contact_id.clone(),
        alias: rec.alias.clone(),
        display_name: None,
        safety_code: rec.safety_code.clone(),
        verified: rec.verified,
        identity_pk: desc.to_wbg0_string()?,
    })
}

fn normalize_contact_safety_code(code: &str) -> Result<String> {
    let code = code.trim();
    match code.len() {
        60 if code.bytes().all(|byte| byte.is_ascii_digit()) => {
            let mut grouped = String::with_capacity(71);
            for start in (0..60).step_by(5) {
                if start > 0 {
                    grouped.push('-');
                }
                grouped.push_str(&code[start..start + 5]);
            }
            Ok(grouped)
        }
        71 if code.bytes().enumerate().all(|(index, byte)| {
            if index % 6 == 5 {
                matches!(byte, b'-' | b' ')
            } else {
                byte.is_ascii_digit()
            }
        }) =>
        {
            Ok(code.replace(' ', "-"))
        }
        _ => Err(DaemonError::InvalidInput("invalid_safety_code".to_string())),
    }
}

fn new_media_draft_session() -> Result<[u8; 16]> {
    let mut session = [0; 16];
    getrandom::getrandom(&mut session).map_err(|_| DaemonError::Io)?;
    Ok(session)
}

pub(crate) fn parse_wbg0_or_hex_32(encoded: &str) -> Result<[u8; 32]> {
    let trimmed = encoded.trim();
    if trimmed.starts_with("WBG0:") {
        return Ok(decode_wbg0_fixed::<32>(trimmed)?);
    }
    if trimmed.len() == 64 {
        let raw = hex::decode(trimmed)
            .map_err(|_| DaemonError::InvalidInput("invalid 64-char hex value".to_string()))?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| DaemonError::InvalidInput("expected 32 bytes".to_string()))?;
        return Ok(arr);
    }
    Err(DaemonError::InvalidInput(
        "expected WBG0:<b64url> or 64-char hex 32-byte value".to_string(),
    ))
}

enum InboundDmOutcome {
    Prime,
    CallState {
        room_id: String,
        participants: Vec<String>,
    },
    Chat {
        reply_route: PrivateRoute,
        view: Box<MessageView>,
    },
    Edit {
        message_id: String,
        body: String,
        edited_at_ms: u64,
        scope_id: String,
    },
    Typing {
        sender_id: String,
        sender_alias: String,
    },
    SeedNotice {
        message_id: String,
        attachment_index: usize,
        sent_at_ms: u64,
    },
    WatchSync {
        contact_id: String,
        sequence: u64,
        sent_at_ms: u64,
        request: WatchSyncRequest,
    },
}

pub(crate) async fn during_vault_session<T>(
    session: &mut watch::Receiver<()>,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        _ = session.changed() => Err(DaemonError::VaultLocked),
        result = work => result,
    }
}

pub(crate) fn require_vault_session(session: &watch::Receiver<()>) -> Result<()> {
    session
        .has_changed()
        .map(|_| ())
        .map_err(|_| DaemonError::VaultLocked)
}

fn is_dm_video_target(
    vault: &VaultDb,
    contact_id: &str,
    request: &WatchSyncRequest,
) -> Result<bool> {
    let Some(message) = vault.get_message(&request.message_id)? else {
        return Ok(false);
    };
    if message.deleted
        || message.scope_kind != MessageScopeKind::Dm
        || message.scope_id != contact_id
    {
        return Ok(false);
    }
    if let Some(video_id) = &request.youtube_video_id {
        return Ok(request.attachment_index == WATCH_LINK_NO_ATTACHMENT
            && crate::youtube::message_has_video(&message.body, video_id));
    }
    let attachments: Vec<AttachmentRef> =
        serde_json::from_str(&message.attachments_json).unwrap_or_default();
    Ok(attachments
        .get(request.attachment_index as usize)
        .is_some_and(|attachment| attachment.mime.starts_with("video/")))
}

fn valid_watch_signal(request: &WatchSyncRequest) -> bool {
    match request.signal {
        WatchSyncSignal::Playback {
            position_ms,
            rate_milli,
            ..
        } => {
            position_ms <= MAX_WATCH_POSITION_MS
                && rate_milli.is_none_or(|rate| {
                    request.youtube_video_id.is_none() && (250..=4000).contains(&rate)
                })
        }
        WatchSyncSignal::Request | WatchSyncSignal::Stop => true,
    }
}

#[derive(Clone)]
pub(crate) enum SavedHistorySearch {
    Dms(Option<String>),
    Channel(String),
    Space(String),
}

impl SavedHistorySearch {
    fn active_space_epoch(&self, rt: &UnlockedRuntime) -> Result<Option<(String, u64)>> {
        let space = match self {
            Self::Dms(_) => return Ok(None),
            Self::Channel(channel_id) => DaemonCore::active_channel_space(rt, channel_id)?,
            Self::Space(space_id) => DaemonCore::active_space(rt, space_id)?,
        };
        Ok(Some((space.space_id.clone(), space.epoch)))
    }
}

fn parse_dm_before_cursor(raw: &str) -> Result<DmSearchCursor> {
    let invalid = || DaemonError::InvalidInput("invalid saved message cursor".into());
    let (time, message_id) = raw.split_once(':').ok_or_else(invalid)?;
    let created_at_ms = time
        .parse::<i64>()
        .ok()
        .and_then(|time| u64::try_from(time).ok())
        .ok_or_else(invalid)?;
    if message_id.is_empty() {
        return Err(invalid());
    }
    Ok(DmSearchCursor {
        created_at_ms,
        message_id: message_id.into(),
    })
}

pub(crate) fn format_canonical_handle(alias: &str, display_domain: &str) -> String {
    format!(
        "{}@{}",
        alias.trim().to_ascii_lowercase(),
        display_domain.trim().to_ascii_lowercase()
    )
}

fn relay_spec_with_saved_key<'a>(requested: &'a str, saved: &'a [String]) -> Result<Cow<'a, str>> {
    let (addr, key) = parse_peer_spec(requested)
        .map_err(|_| DaemonError::InvalidInput("invalid relay address or key".into()))?;
    let Some(saved_spec) = saved_relay_at(saved, &addr) else {
        return Ok(Cow::Borrowed(requested));
    };
    let (saved_addr, saved_key) = parse_peer_spec(saved_spec)?;
    if key.is_none() {
        if addr == saved_addr {
            return Ok(Cow::Borrowed(saved_spec));
        }
        let hop_pk = saved_key.ok_or(DaemonError::SavedRelayPinsUnavailable)?;
        return Ok(Cow::Owned(RouteHop::new(addr, hop_pk).to_peer_spec()));
    }
    if saved_key == key {
        Ok(Cow::Borrowed(requested))
    } else {
        Err(DaemonError::RelayKeyMismatch)
    }
}

pub(crate) fn parse_handle_address(raw: &str) -> Result<(String, String, String)> {
    if raw.is_empty() || raw.chars().any(char::is_whitespace) || raw.contains('?') {
        return Err(DaemonError::InvalidInput(
            "handle address must not be empty, contain whitespace, or contain '?'".to_string(),
        ));
    }
    let Some((user_part, domain_part)) = raw.split_once('@') else {
        return Err(DaemonError::InvalidInput(
            "handle address must have format user@domain".to_string(),
        ));
    };
    if user_part.is_empty()
        || user_part.len() > 64
        || user_part.chars().any(char::is_control)
        || domain_part.is_empty()
        || domain_part.contains('@')
    {
        return Err(DaemonError::InvalidInput(
            "invalid user or domain in handle address".to_string(),
        ));
    }
    let (dial_addr, display_domain) = normalize_relay_endpoint(domain_part)?;
    let canonical = format_canonical_handle(user_part, &display_domain);
    Ok((canonical, dial_addr, display_domain))
}

fn append_len_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub(crate) fn handle_claim_signing_transcript(
    canonical_address: &str,
    descriptor_bytes: &[u8],
    route_bytes: &[u8],
    updated_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        HANDLE_CLAIM_SIG_DOMAIN.len()
            + canonical_address.len()
            + descriptor_bytes.len()
            + route_bytes.len()
            + 32,
    );
    buf.extend_from_slice(HANDLE_CLAIM_SIG_DOMAIN);
    buf.push(0);
    buf.extend_from_slice(&SUITE_TAG);
    append_len_bytes(&mut buf, canonical_address.as_bytes());
    append_len_bytes(&mut buf, descriptor_bytes);
    append_len_bytes(&mut buf, route_bytes);
    buf.extend_from_slice(&updated_at_ms.to_be_bytes());
    buf
}

pub(crate) fn edit_signing_transcript(
    scope_kind: &str,
    scope_id: &str,
    message_id: &str,
    sender_id: &[u8; 32],
    new_body: &str,
    edited_at_ms: u64,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(160 + new_body.len());
    buf.extend_from_slice(MESSAGE_EDIT_SIG_DOMAIN);
    buf.extend_from_slice(&SUITE_TAG);
    append_len_bytes(&mut buf, scope_kind.as_bytes());
    append_len_bytes(&mut buf, scope_id.as_bytes());
    append_len_bytes(&mut buf, message_id.as_bytes());
    buf.extend_from_slice(sender_id);
    append_len_bytes(&mut buf, new_body.as_bytes());
    buf.extend_from_slice(&edited_at_ms.to_be_bytes());
    buf
}

pub(crate) fn encode_direct_x3dh_marker(bootstrap: &DirectX3dhBootstrap) -> Result<Vec<u8>> {
    let cbor = encode_cbor_vec(bootstrap)?;
    let mut out = Vec::with_capacity(DIRECT_X3DH_BOOT_MARKER.len() + cbor.len());
    out.extend_from_slice(DIRECT_X3DH_BOOT_MARKER);
    out.extend_from_slice(&cbor);
    Ok(out)
}

pub(crate) fn decode_direct_x3dh_marker(raw: &[u8]) -> Option<DirectX3dhBootstrap> {
    let rest = raw.strip_prefix(DIRECT_X3DH_BOOT_MARKER)?;
    decode_cbor_slice(rest).ok()
}

pub(crate) fn encode_direct_x3dh_envelope(
    bootstrap: &DirectX3dhBootstrap,
    ratchet_bytes: &[u8],
) -> Result<Vec<u8>> {
    let env = DirectX3dhEnvelope {
        bootstrap: bootstrap.clone(),
        ratchet_bytes: ratchet_bytes.to_vec(),
    };
    let cbor = encode_cbor_vec(&env)?;
    let mut out = Vec::with_capacity(DIRECT_X3DH_MAGIC.len() + cbor.len());
    out.extend_from_slice(DIRECT_X3DH_MAGIC);
    out.extend_from_slice(&cbor);
    Ok(out)
}

pub(crate) fn wrap_dm_ratchet_payload_for_contact(
    contact: &ContactRecord,
    my_route_bytes: &[u8],
    ratchet_bytes: &[u8],
) -> Result<Vec<u8>> {
    if let Some(ref marker) = contact.dht_record_cap_opt
        && let Some(mut boot) = decode_direct_x3dh_marker(marker)
    {
        boot.initiator_route_bytes = my_route_bytes.to_vec();
        return encode_direct_x3dh_envelope(&boot, ratchet_bytes);
    }
    Ok(ratchet_bytes.to_vec())
}
