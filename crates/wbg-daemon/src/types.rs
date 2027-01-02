//! Public IPC JSON DTOs, NDJSON event shapes, and internal `WBG0` CBOR wire structures.

use core::fmt;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use wbg_crypto::X3dhHeader;
use wbg_overlay::AppMessage;
use wbg_vault::ReceiptState;
use zeroize::{Zeroize, ZeroizeOnDrop};

// -----------------------------------------------------------------------------
// Public Loopback IPC Request & Response DTOs
// -----------------------------------------------------------------------------

/// Public summary of the unlocked local pseudonymous account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Self-certifying `"WBG0:<b64url>"` account identifier.
    pub account_id: String,
    /// Local device signing public key in hex. Absent on older daemons.
    /// Never use this as a contact address or proof of device enrollment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_device_id: Option<String>,
    /// Local petname alias.
    pub alias: String,
    /// Self-signed public `IdentityDescriptor` encoded as `"WBG0:<b64url>"`.
    pub identity_pk: String,
    /// Random local namespace for this browser's video preference.
    /// This grants no access and must never be advertised to peers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_preference_scope: Option<String>,
    /// Local display and activity rules. Absent on older daemons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_privacy: Option<DevicePrivacy>,
    /// Canonical `user@domain` address only when public handle publication is enabled.
    /// Presence does not confirm that a relay accepted the latest claim.
    #[serde(default)]
    pub address: Option<String>,
}

/// Account-local device settings. No website, address or authorization
/// belongs here. The custom activity choices apply even under a preset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevicePrivacy {
    level: String,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    custom: Option<PrivacyRules>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PrivacyRules {
    base: String,
    embedded: String,
    images: String,
    gifs: String,
    audio: String,
    lookup: String,
    network_images: String,
    network_gifs: String,
    websites: String,
    youtube: String,
    commons: String,
    browser: String,
    typing: String,
    read_receipts: String,
    alerts: String,
}

impl DevicePrivacy {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        // Serde also accepts a positional array for structs. This schema
        // permits only named objects, fixed words and an explicit null.
        if bytes.len() > 1024 || bytes.contains(&b'[') {
            return None;
        }
        let profile: Self = serde_json::from_slice(bytes).ok()?;
        let preset = |s: &str| matches!(s, "low" | "medium" | "high" | "paranoid");
        if !(preset(&profile.level) || (profile.level == "custom" && profile.custom.is_some())) {
            return None;
        }
        if let Some(r) = &profile.custom {
            let preview = [
                &r.embedded,
                &r.images,
                &r.gifs,
                &r.audio,
                &r.lookup,
                &r.network_images,
                &r.network_gifs,
            ];
            if !preset(&r.base)
                || !preview
                    .iter()
                    .all(|s| matches!(s.as_str(), "auto" | "tap" | "never"))
                || !matches!(r.websites.as_str(), "once" | "chat" | "all" | "never")
                || ![&r.youtube, &r.commons, &r.browser]
                    .iter()
                    .all(|s| matches!(s.as_str(), "tap" | "never"))
                || ![&r.typing, &r.read_receipts]
                    .iter()
                    .all(|s| matches!(s.as_str(), "share" | "never"))
                || !matches!(r.alerts.as_str(), "standard" | "silent" | "sound" | "never")
            {
                return None;
            }
        }
        Some(profile)
    }

    pub(crate) fn load(vault: &wbg_vault::VaultDb) -> Self {
        match vault.device_privacy() {
            Ok(None) => {
                return Self {
                    level: "high".into(),
                    custom: None,
                };
            }
            Ok(Some(bytes)) => {
                if let Some(profile) = Self::parse(&bytes) {
                    return profile;
                }
            }
            Err(_) => {}
        }
        // An unreadable preference must neither prevent recovery nor turn
        // sharing back on. A new explicit save can repair the record.
        Self {
            level: "custom".into(),
            custom: Some(PrivacyRules {
                base: "paranoid".into(),
                embedded: "never".into(),
                images: "never".into(),
                gifs: "never".into(),
                audio: "never".into(),
                lookup: "never".into(),
                network_images: "never".into(),
                network_gifs: "never".into(),
                websites: "never".into(),
                youtube: "never".into(),
                commons: "never".into(),
                browser: "never".into(),
                typing: "never".into(),
                read_receipts: "never".into(),
                alerts: "never".into(),
            }),
        }
    }

    pub(crate) fn share_typing(&self) -> bool {
        self.custom
            .as_ref()
            .is_none_or(|rules| rules.typing == "share")
    }

    pub(crate) fn share_read_receipts(&self) -> bool {
        self.custom
            .as_ref()
            .is_none_or(|rules| rules.read_receipts == "share")
    }
}

/// Account summary and lock generation at successful creation or unlock.
#[derive(Serialize)]
pub(crate) struct AccountActivationResponse {
    #[serde(flatten)]
    pub account: AccountSummary,
    pub vault_lock_generation: u64,
}

/// Vault availability before checking the passphrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultStatus {
    /// The expected vault files are present and look like an encrypted vault.
    Found,
    /// The selected directory contains no vault files.
    Missing,
    /// The selected directory contains incomplete or invalid vault files.
    Invalid,
    /// Automatic discovery found multiple distinct vaults.
    SelectionRequired,
    /// The remembered vault selection or its files are unavailable.
    RememberedUnavailable,
}

/// Local ciphertext blockstore usage, excluding database overhead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaStorageStatus {
    /// Encrypted block payload bytes currently stored.
    pub used_bytes: u64,
    /// Maximum encrypted block payload bytes for the running process.
    pub quota_bytes: u64,
    /// Saved host limit or application default, before any command-line override.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_quota_bytes: Option<u64>,
    /// The saved host setting is invalid or unreadable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub configured_quota_unavailable: bool,
    /// Unused block quota after subtracting stored ciphertext and reservations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub available_bytes: Option<u64>,
    /// Stored ciphertext above the running cap, excluding transfer reservations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub over_quota_bytes: Option<u64>,
    /// Free-space floor applied when accepting new relay uploads, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_local_reserve_bytes: Option<u64>,
    /// Unused quota for new relay uploads after the local reserve, if configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_available_bytes: Option<u64>,
    /// Disk quota reserved for incomplete uploads on a relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_reserved_bytes: Option<u64>,
    /// Unoccupied staging slots for a new relay upload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_free_upload_slots: Option<usize>,
    /// Ciphertext ceiling for one new relay copy under current quota and staging usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_new_copy_limit_bytes: Option<u64>,
    /// The filesystem guard is more restrictive than the media allowance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_disk_space_limited: bool,
    /// Cannot safely calculate free space on the router's block filesystem.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relay_disk_space_unknown: bool,
    /// Disk quota reserved while verifying and re-encrypting a local attachment copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_reserved_bytes: Option<u64>,
    /// Configured maximum relay attempts per new attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_copy_limit: Option<u8>,
    /// Saved relay limit for the next startup when a setting exists.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub configured_relay_copy_limit: Option<u8>,
    /// The saved relay limit is malformed or unavailable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub configured_relay_copy_limit_unavailable: bool,
    /// Configured deadline interval for newly completed opaque relay copies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_retention_hours: Option<u32>,
    /// Whether the operator has paused admission of new opaque replica uploads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_uploads_paused: Option<bool>,
    /// Complete, unexpired copies with a recorded relay storage role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_active_copies: Option<u64>,
    /// Stored ciphertext bytes in those copies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_active_bytes: Option<u64>,
    /// Ciphertext payload occupied by expired relay copies awaiting cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_expired_bytes: Option<u64>,
    /// Earliest upcoming deadline for a stored relay copy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_next_expiry_ms: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct RelayCleanupRequest {
    #[serde(default)]
    pub user_consented: bool,
}

/// How the daemon currently sees an outgoing relay connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayConnectionRole {
    /// Available relay selected for routing.
    Primary,
    /// Another available relay.
    Standby,
    /// Known or configured relay with no available connection.
    Unavailable,
}

/// Local diagnostics for one relay endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConnectionStatus {
    /// Host and port without its key fragment.
    pub address: String,
    /// Current routing role.
    pub role: RelayConnectionRole,
    /// The operator saved a pin for this address.
    pub saved: bool,
    /// This live connection still depends on a signed directory recommendation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub temporary_recommendation: bool,
    /// The saved pin matches the one compiled into this Android lab build.
    #[cfg(feature = "android-inbox-lab")]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub android_lab_pin: bool,
    /// Exact endpoint and public key currently saved for reconnect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved_spec: Option<String>,
    /// Exact authenticated endpoint and public key the operator can save.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub save_spec: Option<String>,
    /// Exact authenticated standby endpoint and public key eligible to be made primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefer_spec: Option<String>,
}

/// Local outgoing relay diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConnectionsStatus {
    /// Whether startup can reconnect to saved relays after unlocking the vault.
    pub reconnect_saved_after_unlock: bool,
    /// Whether the launcher permits discovery of additional relay endpoints.
    #[serde(default)]
    pub discovery_enabled: bool,
    /// The saved relay keys could not be read or validated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub saved_pins_unavailable: bool,
    /// Available, configured, and previously connected relay endpoints.
    pub entries: Vec<RelayConnectionStatus>,
    /// Connected router specs for reads and routing. Check media_denied_specs before uploads.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restore_targets: Vec<String>,
    /// Paused for this process only. A resume does not add a saved approval.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disconnected_specs: Vec<String>,
    /// Blocked public identities, labeled with the endpoint the user chose.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_specs: Vec<String>,
    /// Identities excluded from media uploads at every address. An empty
    /// array distinguishes a supported setting from an older daemon.
    #[serde(default)]
    pub media_denied_specs: Vec<String>,
}

/// State of this router's local UDP responder, independent of TCP routing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanReplyStatus {
    /// This launch or its access policy suppresses nearby discovery.
    #[default]
    Disabled,
    /// Discovery requires a specific private IPv4 address and TCP port.
    Unsupported,
    /// The responder has not tried to bind yet.
    Starting,
    /// The local socket is open. Other hosts may still be unable to reach it.
    Listening,
    /// The socket is open but the router is withholding replies during drain.
    Draining,
    /// Another listener owns the discovery port. The router will retry.
    PortInUse,
    /// Socket setup or reception failed. The router will retry.
    Unavailable,
}

/// Process-local diagnostics from an account-free router.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterStatus {
    /// Effective mode, absent when connected to an older router.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_background_mode: Option<crate::config::RouterMailboxMode>,
    /// Whether the router can enable background access on its current endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mailbox_background_eligible: Option<bool>,
    /// Absent on daemons predating nearby responder diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_replies: Option<LanReplyStatus>,
    /// New forwarding, replica uploads and directory registrations are paused.
    #[serde(default)]
    pub draining: bool,
    /// Active forwarding admission budget in KiB per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_kib_s: Option<u32>,
    /// Shared rate for hosted media, directory reads and queued mail in KiB per second.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serve_kib_s: Option<u32>,
    /// Display name derived from the persistent public hop key.
    pub name: String,
    /// Envelopes accepted for forwarding, including frames awaiting delivery.
    pub accepted_for_forwarding_since_start: u64,
    /// Envelopes awaiting a tunnel acknowledgement.
    #[serde(default)]
    pub mailbox_pending: usize,
    /// The Linux mailbox directory changed or became inaccessible. New
    /// frames may still reach a recipient from memory until shutdown.
    #[serde(default)]
    pub mailbox_directory_detached: bool,
    /// The running Linux router lost the original media directory or database.
    #[serde(default)]
    pub media_store_detached: bool,
    /// Envelopes evicted under capacity pressure.
    #[serde(default)]
    pub mailbox_evicted_since_start: u64,
    /// Envelopes dropped after 30 days without an enqueue for the target.
    #[serde(default)]
    pub mailbox_expired_since_start: u64,
    /// Queue files with unparsed bytes at startup due to a truncated or invalid
    /// frame or the scan limit. This counts files independently of expiry or
    /// eviction and cannot establish whether any messages were lost.
    #[serde(default)]
    pub mailbox_incomplete_queues_at_startup: usize,
}

/// The selected vault's policy for outgoing private communications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationPolicy {
    /// Require independent safety-code verification before sending.
    pub require_verified_contacts: bool,
}

/// Response returned by `GET /api/v1/status` and `POST /api/v1/server/select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusResponse {
    /// Require verified contacts before starting a private send or call.
    #[serde(default)]
    pub require_verified_contacts: bool,
    /// Direct calling is available in this build.
    #[serde(default)]
    pub dm_calls_enabled: bool,
    /// Automatic connections and discovery are disabled for this launch.
    #[serde(default)]
    pub offline_launch: bool,
    /// User-selected relay fingerprint inspection is available.
    #[serde(default)]
    pub relay_preview_enabled: bool,
    /// Version of the running binary. Older daemons omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    /// Recognized local installation, without checking the publisher's feed.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_update_installation: Option<String>,
    /// Selected update policy. Only the system package can schedule installation.
    #[cfg(target_os = "linux")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_update_mode: Option<String>,
    /// Exact source commit when supplied by the build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_source_commit: Option<String>,
    /// Whether this launch publishes exact-handle directory cards.
    #[serde(default)]
    pub public_handle_publication_enabled: bool,
    /// `true` iff `VaultDb` is currently unlocked in memory.
    pub unlocked: bool,
    /// Process-local count of transitions from unlocked to locked.
    #[serde(default)]
    pub vault_lock_generation: u64,
    /// `true` iff a selected vault has the expected files.
    #[serde(default)]
    pub vault_exists: bool,
    /// Detailed vault availability. Older daemons only send `vault_exists`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_status: Option<VaultStatus>,
    /// Overlay TCP bind address (`"ip:port"`).
    pub listen_addr: String,
    /// This relay's concrete dial address and public key, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_peer_spec: Option<String>,
    /// Count of available overlay peers and relays.
    pub peer_count: usize,
    /// Connected overlay peer/relay endpoint strings.
    #[serde(default)]
    pub peers: Vec<String>,
    /// Selected or active home server display domain (e.g. `"thedead.dog"` or `"127.0.0.1:19400"`).
    #[serde(default)]
    pub home_domain: Option<String>,
    /// Primary connected blind-relay `"host:port"` endpoint.
    #[serde(default)]
    pub relay_addr: Option<String>,
    /// Local diagnostics for saved and known relays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_connections: Option<RelayConnectionsStatus>,
    /// Account-free router diagnostics when this instance runs the router service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<RouterStatus>,
    /// Active local account when unlocked (`None` when locked or uninitialized).
    pub account: Option<AccountSummary>,
    /// Usage and quota when the local blockstore is readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_storage: Option<MediaStorageStatus>,
    /// Local DM requests can carry a stable send-operation ID.
    #[serde(default)]
    pub dm_send_deduplication: bool,
    /// Cross-DM attachment shares can carry a stable operation ID.
    #[serde(default)]
    pub dm_share_deduplication: bool,
}

/// Request body for `POST /api/v1/account/create`.
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CreateAccountRequest {
    /// User-chosen local display alias.
    #[zeroize(skip)]
    pub alias: String,
    /// Vault encryption passphrase derived via `Argon2id`.
    pub passphrase: String,
    /// Optional home server domain (e.g. `"thedead.dog"` or `"127.0.0.1:19400"`).
    #[serde(default)]
    #[zeroize(skip)]
    pub home_domain: Option<String>,
}

impl fmt::Debug for CreateAccountRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateAccountRequest")
            .field("alias", &self.alias)
            .field("passphrase", &"[REDACTED]")
            .field("home_domain", &self.home_domain)
            .finish()
    }
}

/// Request body for `POST /api/v1/account/unlock`.
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PassphraseRequest {
    /// Vault encryption passphrase.
    pub passphrase: String,
}

impl fmt::Debug for PassphraseRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PassphraseRequest")
            .field("passphrase", &"[REDACTED]")
            .finish()
    }
}

/// Response returned by `POST /api/v1/account/lock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockAccountResponse {
    /// Always `true` once unlocked keys have been dropped and zeroized.
    pub locked: bool,
    /// Current vault lock generation reported by the event stream.
    #[serde(default)]
    pub vault_lock_generation: u64,
}

/// Request body for `POST /api/v1/peers/connect`.
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectPeerRequest {
    /// Peer address (`"host:port"` or `"host:port#<hop_pk_b64>"`).
    pub addr: String,
    /// Whether to configure outbound `SafetyRoute` and inbound `PrivateRoute` via this peer.
    #[serde(default)]
    pub relay: Option<bool>,
}

/// Response returned by `POST /api/v1/peers/connect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectPeerResponse {
    /// `true` once bootstrap handshake completed.
    pub connected: bool,
    /// Connected peer endpoint strings.
    pub peers: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct RelayPinRequest {
    pub(crate) peer_spec: String,
    /// Only /peers/save can promote a temporary recommendation this way.
    #[serde(default)]
    pub(crate) confirm_recommendation: bool,
}

/// Request body for `POST /api/v1/server/select`.
#[derive(Debug, Clone, Deserialize)]
pub struct SelectServerRequest {
    /// Bare relay domain (e.g. `"thedead.dog"`) or explicit `"host:port"` endpoint.
    pub domain: String,
}

/// Request body for `POST /api/v1/contacts/resolve`.
#[derive(Debug, Clone, Deserialize)]
pub struct ResolveContactRequest {
    /// Self-certifying `"user@domain"` contact handle.
    pub address: String,
    /// Optional local petname override.
    #[serde(default)]
    pub alias: Option<String>,
}

/// Response returned by `POST /api/v1/invites/create`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct CreateInviteResponse {
    /// One-shot `"WBG0:<b64url>"` invitation token.
    pub invite_code: String,
    /// The signed offer contains a router tunnel. Does not assert reachability.
    #[serde(default)]
    pub has_router_route: bool,
    /// Opaque identifier used to revoke the invite.
    #[serde(default)]
    pub invite_id: String,
    /// Local safety-code fingerprint preview (`60` digits).
    #[zeroize(skip)]
    pub safety_code: String,
    /// Unix timestamp in milliseconds when the code stops accepting new handshakes.
    #[zeroize(skip)]
    #[serde(default)]
    pub expires_at_ms: u64,
}

#[derive(Serialize)]
pub(crate) struct ActiveContactInvite {
    pub invite_id: String,
    pub expires_at_ms: u64,
}

#[derive(Deserialize)]
pub(crate) struct RevokeContactInviteRequest {
    pub invite_id: String,
}

impl fmt::Debug for CreateInviteResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateInviteResponse")
            .field("invite_code", &"[REDACTED]")
            .field("safety_code", &self.safety_code)
            .finish()
    }
}

/// Request body for `POST /api/v1/invites/accept`.
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AcceptInviteRequest {
    /// One-shot `"WBG0:<b64url>"` invitation token.
    pub invite_code: String,
    /// Optional local petname override for the inviter.
    #[serde(default)]
    #[zeroize(skip)]
    pub alias: Option<String>,
}

impl fmt::Debug for AcceptInviteRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcceptInviteRequest")
            .field("invite_code", &"[REDACTED]")
            .field("alias", &self.alias)
            .finish()
    }
}

/// Public contact view returned by `/api/v1/contacts` and `/api/v1/invites/accept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactView {
    /// Peer `AccountId` (`"WBG0:<b64url>"`).
    pub contact_id: String,
    /// Local petname alias.
    pub alias: String,
    /// Optional private name for this account and its authorized linked copies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Canonical 60-digit safety code (`wbg_crypto::safety_code(&alice, &bob)`).
    pub safety_code: String,
    /// Whether the user has verified `safety_code` out-of-band.
    pub verified: bool,
    /// Self-signed `IdentityDescriptor` encoded as `"WBG0:<b64url>"`.
    pub identity_pk: String,
}

/// Response returned by `GET /api/v1/contacts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactsListResponse {
    /// Sorted contact entries.
    pub contacts: Vec<ContactView>,
    /// Alert preferences for the current unlocked vault.
    #[serde(default)]
    pub dm_alerts: DmAlertsSnapshot,
    /// Optional local history timers for new direct messages.
    #[serde(default)]
    pub dm_retention: wbg_vault::vault::DmRetention,
    /// Direct communication blocks, separate from request limits and muting.
    #[serde(default)]
    pub dm_blocks: DmBlocksSnapshot,
    /// Optional monitoring goals for explicit DM attachment checks.
    #[serde(default)]
    pub relay_copy_goals: RelayCopyGoalsSnapshot,
    /// Explicit destinations for new uploads in individual DMs.
    #[serde(default)]
    pub relay_placements: RelayPlacementsSnapshot,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DmRetentionRequest {
    pub account_id: String,
    pub contact_id: String,
    pub revision: u64,
    pub days: u8,
    pub confirm: bool,
}

/// This vault's direct communication blocks, ordered within an unlocked session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmBlocksSnapshot {
    /// Increases after a block or unblock.
    pub revision: u64,
    /// Existing contacts with DMs blocked.
    pub blocked_contacts: Vec<String>,
    /// Removed contact ID to saved alias, available only to the unlocked owner.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub removed_contacts: BTreeMap<String, String>,
}

/// Remove or restore a contact without clearing the DM block or deleting history.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactRemovalRequest {
    /// Full account ID of the blocked contact.
    pub contact_id: String,
    /// True to remove from contacts, false to restore.
    pub removed: bool,
}

/// Explicit owner action on an existing contact.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DmBlockRequest {
    /// Full account ID of the DM contact.
    pub contact_id: String,
    /// Set a block or allow direct communication again.
    pub blocked: bool,
}

/// Local relay copy goals, ordered within one unlocked vault session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCopyGoalsSnapshot {
    /// Increments after each saved goal change.
    pub revision: u64,
    /// Desired complete copies by contact ID. Unset contacts are omitted.
    pub goals: BTreeMap<String, u8>,
}

/// Request body for `POST /api/v1/contacts/relay-copy-goal`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayCopyGoalRequest {
    /// DM contact whose goal should change.
    pub contact_id: String,
    /// Monitor 1 to 32 copies or clear the goal with zero. No uploads are initiated.
    pub copies: u8,
}

/// Per-DM placement choices, scoped to the current vault.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayPlacementsSnapshot {
    /// Increases when placement changes within an unlocked session.
    pub revision: u64,
    /// Ordered public router keys by contact. Empty means local-only.
    pub placements: BTreeMap<String, Vec<String>>,
    /// Local, user-assigned groups of routers that can fail together.
    /// These labels never establish independent storage.
    #[serde(default)]
    pub storage_groups: BTreeMap<String, u8>,
    /// DMs that reject shared hosts or repeated labels for new replicas.
    #[serde(default)]
    pub separate_contacts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum RelayPlacementRequest {
    Default {
        contact_id: String,
    },
    Selected {
        contact_id: String,
        keys: Vec<String>,
    },
    StorageGroup {
        key: String,
        group: u8,
    },
    Separate {
        contact_id: String,
        enabled: bool,
        revision: u64,
    },
}

/// Local DM alert preferences, ordered within an unlocked vault session.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmAlertsSnapshot {
    /// Increments after each saved preference change.
    pub revision: u64,
    /// Contact IDs whose alerts are muted.
    pub muted_contacts: Vec<String>,
}

/// Request body for `POST /api/v1/contacts/dm-alerts`.
#[derive(Debug, Clone, Deserialize)]
pub struct DmAlertsRequest {
    /// Contact whose alerts should change.
    pub contact_id: String,
    /// Whether the browser should suppress sound and desktop alerts for the DM.
    pub muted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContactNameRequest {
    pub account_id: String,
    pub contact_id: String,
    pub expected: String,
    pub name: String,
    pub reset: bool,
}

/// Request body for `POST /api/v1/contacts/verify`.
#[derive(Debug, Clone, Deserialize)]
pub struct VerifyContactRequest {
    /// Target `contact_id`.
    pub contact_id: String,
    /// Candidate 60-digit safety code.
    pub safety_code: String,
}

/// Response returned by `POST /api/v1/contacts/verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyContactResponse {
    /// Verified `contact_id`.
    pub contact_id: String,
    /// `true` once constant-time verification succeeded.
    pub verified: bool,
}

/// Encrypted attachment capability reference carried inside E2EE messages (never in plaintext on relays).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AttachmentRef {
    /// Content-addressed `BLAKE3` ciphertext digest (`"WBG0:<b64url>"`).
    #[zeroize(skip)]
    pub blob_cid: String,
    /// Secret 32-byte `MediaKey` (`"WBG0:<b64url>"` or 64-hex).
    pub media_key: String,
    /// Original filename (encrypted inside message payload, never sent to `BlockStore`).
    #[zeroize(skip)]
    pub filename: String,
    /// Declared MIME type.
    #[zeroize(skip)]
    pub mime: String,
    /// Total plaintext byte count.
    #[zeroize(skip)]
    pub total_bytes: u64,
    /// Number of `<= 64 KiB` encrypted chunks.
    #[zeroize(skip)]
    pub chunk_count: u32,
    /// Optional end-to-end `BLAKE3` plaintext digest (`"WBG0:<b64url>"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub sha256_or_b3: Option<String>,
    /// Optional publisher metadata for acquired Commons media.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub commons_source: Option<CommonsMediaSource>,
    /// Optional author-written image description, encrypted with the message.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_alt_text"
    )]
    pub alt_text: Option<String>,
    /// Sender-designated smaller video for this exact original ciphertext ID
    /// in the same DM message. This label grants no access to another file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smaller_video_for: Option<String>,
}

fn deserialize_alt_text<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error> {
    let text = Option::<String>::deserialize(deserializer)?;
    if let Some(text) = &text
        && (text.encode_utf16().count() > 256 || text.chars().any(char::is_control))
    {
        return Err(serde::de::Error::custom("invalid attachment alt text"));
    }
    Ok(text)
}

/// Public provenance retained inside the encrypted attachment record.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonsMediaSource {
    /// Wikimedia Commons page identifier.
    pub page_id: u64,
    /// Exact file revision digest published by Commons.
    pub revision: String,
    /// Content description page on Wikimedia Commons.
    pub page_url: String,
    /// Publication label reported by Wikimedia Commons.
    pub license: String,
    /// Optional plain-text creator attribution supplied by the file page.
    pub creator: String,
}

/// Compatibility name for the original Commons GIF provenance type.
pub type CommonsGifSource = CommonsMediaSource;

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("blob_cid", &self.blob_cid)
            .field("media_key", &"[REDACTED]")
            .field("filename", &self.filename)
            .field("mime", &self.mime)
            .field("total_bytes", &self.total_bytes)
            .field("chunk_count", &self.chunk_count)
            .field("sha256_or_b3", &self.sha256_or_b3)
            .finish_non_exhaustive()
    }
}

/// Sanitized link preview metadata generated only after explicit user consent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmbedPreview {
    /// Canonical validated URL.
    pub url: String,
    /// Site name or hostname.
    pub site_name: String,
    /// Sanitized page title.
    pub title: String,
    /// Sanitized page summary.
    pub description: String,
}

/// Public decrypted message representation returned by DM and Channel endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageView {
    /// Globally unique message identifier.
    pub message_id: String,
    /// `"dm"` or `"channel"`.
    pub scope_kind: String,
    /// `contact_id` (for DMs) or `channel_id` (for Channels).
    pub scope_id: String,
    /// Optional parent thread root ID.
    pub thread_root_id: Option<String>,
    /// Optional direct reply target ID.
    pub reply_to_id: Option<String>,
    /// Author `AccountId`.
    pub sender_id: String,
    /// Author alias at send time.
    pub sender_alias: String,
    /// Decrypted body (`""` when tombstoned).
    pub body: String,
    /// Decrypted attachment capability list (`[]` when tombstoned).
    pub attachments: Vec<AttachmentRef>,
    /// Optional sender-unfurled embed (`None` when tombstoned).
    pub embed: Option<EmbedPreview>,
    /// QueuedLocal, AcceptedByCarrier, StoredRemotely, DeliveredToRecipient or ReadByRecipient.
    pub receipt_state: String,
    /// Whether an unconfirmed DM still has an encrypted retry queued locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_pending: Option<bool>,
    /// This version cannot retry the saved envelope in the current mode.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_held: bool,
    /// The retry is held because the saved packet could not be decoded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retry_unreadable: bool,
    /// The original account accepted this outgoing DM from a linked device.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sent_from_linked_device: bool,
    /// Local display hint for equal DM timestamps. Never a history cursor or receipt ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_tie_order: Option<String>,
    /// Map of `emoji -> [sender_id, ...]`.
    pub reactions: BTreeMap<String, Vec<String>>,
    /// `true` after a verified deletion or a confirmed local removal.
    pub deleted: bool,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_ms: u64,
    /// Edit timestamp in Unix epoch milliseconds (`None` when unedited or deleted).
    #[serde(default)]
    pub edited_at_ms: Option<u64>,
    /// Only the current edited channel text is covered. Older snapshots may lack a proof.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_verified: Option<bool>,
    /// Only the original, unedited channel post is covered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_verified: Option<bool>,
    /// Device-local DM expiry. Never sent in a conversation payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_expires_at_ms: Option<u64>,
    /// Policy revision when this deadline was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_expiry_revision: Option<u64>,
}

/// Formats [`ReceiptState`] in canonical `PascalCase` expected by `WBG_E2E_SPEC.md` and `ui/app.js`.
#[must_use]
pub const fn format_receipt_pascal(state: ReceiptState) -> &'static str {
    match state {
        ReceiptState::QueuedLocal => "QueuedLocal",
        ReceiptState::AcceptedByCarrier => "AcceptedByCarrier",
        ReceiptState::DeliveredToRecipient => "DeliveredToRecipient",
        ReceiptState::ReadByRecipient => "ReadByRecipient",
    }
}

/// Request body for `POST /api/v1/dms/{contact_id}/send`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendDmRequest {
    /// Optional 16-byte operation ID in hex, kept local to this vault.
    #[serde(default)]
    pub operation_id: Option<String>,
    /// Message text body.
    #[serde(default)]
    pub body: String,
    /// Optional parent message ID being replied to.
    #[serde(default)]
    pub reply_to_id: Option<String>,
    /// Optional staged encrypted attachments.
    #[serde(default)]
    pub attachments: Vec<AttachmentRef>,
    /// Existing GIFs to reuse from the destination DM.
    #[serde(default)]
    pub reused_gifs: Vec<ReusedDmGif>,
    /// Uploaded videos to reuse from the destination DM.
    #[serde(default)]
    pub reused_videos: Vec<ReusedDmAttachment>,
    /// Uploaded still images to reuse from the destination DM.
    #[serde(default)]
    pub reused_images: Vec<ReusedDmAttachment>,
    /// Existing Commons media to reuse from the destination DM.
    #[serde(default)]
    pub reused_commons: Vec<ReusedDmCommons>,
    /// Optional consented link embed preview.
    #[serde(default)]
    pub embed: Option<EmbedPreview>,
}

/// Identifies a GIF in an existing DM message.
pub type ReusedDmGif = ReusedDmAttachment;

/// Identifies the selected version of an attachment in an existing DM message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReusedDmAttachment {
    /// Message containing the original attachment.
    pub message_id: String,
    /// Zero-based attachment index.
    pub attachment_index: usize,
    /// Ciphertext identifier shown in the search result.
    pub blob_cid: String,
    /// Description for this send. An empty string clears the original description.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_alt_text"
    )]
    pub alt_text: Option<String>,
}

/// Identifies a Commons attachment and its expected file page.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReusedDmCommons {
    /// Attachment selected from the local search result.
    #[serde(flatten)]
    pub reference: ReusedDmAttachment,
    /// Commons file page selected in the composer.
    pub url: String,
}

/// Response wrapper carrying a single [`MessageView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageEnvelopeResponse {
    /// Created/sent message view.
    pub message: MessageView,
}

/// Response wrapper carrying a list of [`MessageView`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessagesListResponse {
    /// Chronologically ordered messages.
    pub messages: Vec<MessageView>,
}

/// Request body for `POST /api/v1/dms/{contact_id}/read`.
#[derive(Debug, Clone, Deserialize)]
pub struct MarkReadRequest {
    /// Target DM `message_id` to mark as read.
    pub message_id: String,
}

/// Response returned by `POST /api/v1/dms/{contact_id}/read`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkReadResponse {
    /// `true` when receipt was updated/dispatched.
    pub updated: bool,
}

/// Request body for `POST /api/v1/spaces`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSpaceRequest {
    /// Human-readable Space name.
    pub name: String,
    /// Optional immutable owner text, separate from the platform disclosures.
    #[serde(default)]
    pub house_rules_v1: Option<String>,
}

/// Public channel view inside a [`SpaceView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelView {
    /// Channel identifier.
    pub channel_id: String,
    /// Parent Space identifier.
    pub space_id: String,
    /// Channel display name.
    pub name: String,
    /// `"text"`, `"media"`, or `"voice"`.
    pub kind: String,
}

/// Public Space view returned by `/api/v1/spaces` and `/api/v1/spaces/join`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceView {
    /// Space identifier.
    pub space_id: String,
    /// Space display name.
    pub name: String,
    /// Active cryptographic key epoch (`1, 2, ...`).
    pub epoch: u64,
    /// Creator/owner `AccountId`.
    pub owner_id: String,
    /// Older network records can overlap with another Space from this owner.
    #[serde(default)]
    pub legacy_record: bool,
    /// Authorized active member `AccountId`s.
    pub members: Vec<String>,
    /// Owner's local restrictions on future invitations. Omitted for other viewers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub revoked_members: Vec<String>,
    /// Channels within this Space.
    pub channels: Vec<ChannelView>,
}

/// Response returned by `POST /api/v1/spaces` and `POST /api/v1/spaces/join`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceEnvelopeResponse {
    /// Created or joined Space view.
    pub space: SpaceView,
}

/// Response returned by `GET /api/v1/spaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpacesListResponse {
    /// Known Spaces.
    pub spaces: Vec<SpaceView>,
    /// Unaccepted invitations, separate from active memberships.
    #[serde(default)]
    pub invitations: Vec<PendingSpaceInvitation>,
}

/// A pending invitation summary, without keys, codes or routing information.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSpaceInvitation {
    /// Identifier covered by the owner's membership signature.
    pub space_id: String,
    /// Display name from the invitation. Use the owner ID to check identity.
    pub space_name: String,
    /// Account that signed the membership.
    pub owner_id: String,
}

/// Request body for `POST /api/v1/spaces/{space_id}/channels`.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateChannelRequest {
    /// Channel name (e.g. `"general"`).
    pub name: String,
    /// `"text"` (default), `"media"`, or `"voice"`.
    #[serde(default)]
    pub kind: Option<String>,
}

/// Response returned by `POST /api/v1/spaces/{space_id}/channels`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelEnvelopeResponse {
    /// Created channel view.
    pub channel: ChannelView,
}

/// Request body for `POST /api/v1/spaces/{space_id}/invite`.
#[derive(Debug, Clone, Deserialize)]
pub struct InviteSpaceMemberRequest {
    /// Existing verified/known `contact_id` to invite.
    pub contact_id: String,
    /// Snapshot confirmed by the owner. Older clients omit this field.
    #[serde(default)]
    pub review: Option<SpaceInviteReview>,
}

/// Space audience and recipient details displayed before an invitation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceInviteReview {
    /// A host-generated review is bound to the Space and account the owner saw.
    /// Earlier browser snapshots did not include these two fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_id: Option<String>,
    /// Display name shown in the review. Legacy host callers can omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub space_name: Option<String>,
    /// Whether the older shared-record warning applied during review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_record: Option<bool>,
    /// Recipient account in the host's review.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_id: Option<String>,
    /// Owner's account ID.
    pub owner_id: String,
    /// Active Space key epoch.
    pub epoch: u64,
    /// Full active roster before inviting this contact, including the owner.
    pub members: Vec<String>,
    /// Local contact alias at review time.
    pub alias: String,
    /// Whether the owner had verified this contact's safety code.
    pub verified: bool,
}

/// Response returned by `POST /api/v1/spaces/{space_id}/invite`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct InviteSpaceMemberResponse {
    /// `"WBG0:<b64url>"` Space invite package token.
    pub space_invite_code: String,
    /// Active Space epoch bound into the invite.
    #[zeroize(skip)]
    pub epoch: u64,
}

impl fmt::Debug for InviteSpaceMemberResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InviteSpaceMemberResponse")
            .field("space_invite_code", &"[REDACTED]")
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Exact local recipient, invitation and terms displayed before joining.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize, Zeroize)]
#[serde(deny_unknown_fields)]
pub struct SpaceJoinReview {
    /// Recipient in the unlocked vault.
    pub account_id: String,
    /// Space being joined.
    pub space_id: String,
    /// Account that signed the membership.
    pub owner_id: String,
    /// Key epoch offered to this recipient.
    pub epoch: u64,
    /// Version of the built-in Space rules.
    pub rules_version: u32,
    /// Digest of the complete invitation, including unsigned display details.
    pub package_id: String,
    /// Local membership removals seen at review time.
    #[serde(default)]
    pub access_revision: u64,
}

/// Review or accept one pasted or pending Space invitation.
#[derive(Clone, Default, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct JoinSpaceRequest {
    /// `"WBG0:<b64url>"` Space invite package token.
    #[serde(default)]
    pub space_invite_code: String,
    /// Pending invitation in this vault, instead of a pasted code.
    #[serde(default)]
    pub pending_space_id: Option<String>,
    /// Required to activate a membership. Omit when asking for review.
    #[serde(default)]
    pub accept: Option<SpaceJoinReview>,
    /// Separate acknowledgment of the owner's exact text in this reviewed package.
    #[serde(default)]
    pub accept_house_rules_v1: bool,
}

impl fmt::Debug for JoinSpaceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinSpaceRequest")
            .field("space_invite_code", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `POST /api/v1/spaces/{space_id}/revoke`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeSpaceMemberRequest {
    /// Member `AccountId` to cryptographically evict.
    pub member_id: String,
}

/// Response returned by `POST /api/v1/spaces/{space_id}/revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSpaceMemberResponse {
    /// Space identifier.
    pub space_id: String,
    /// Newly rotated epoch (`previous_epoch + 1`).
    pub new_epoch: u64,
}

/// Request body for `POST /api/v1/channels/{channel_id}/send`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct SendChannelMessageRequest {
    /// Message text body.
    #[serde(default)]
    pub body: String,
    /// Optional thread root `message_id`.
    #[serde(default)]
    pub thread_root_id: Option<String>,
    /// Optional reply target `message_id`.
    #[serde(default)]
    pub reply_to_id: Option<String>,
    /// Optional staged encrypted attachments.
    #[serde(default)]
    pub attachments: Vec<AttachmentRef>,
    /// Optional consented link embed preview.
    #[serde(default)]
    pub embed: Option<EmbedPreview>,
}

/// Request body for `POST /api/v1/messages/{id}/react`.
#[derive(Debug, Clone, Deserialize)]
pub struct ReactMessageRequest {
    /// Emoji glyph or shortcode.
    pub emoji: String,
    /// `true` to remove reaction, `false` to add.
    #[serde(default)]
    pub remove: bool,
}

/// Response returned by `POST /api/v1/messages/{id}/react`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactMessageResponse {
    /// Target `message_id`.
    pub message_id: String,
    /// Updated `emoji -> [sender_id, ...]` map.
    pub reactions: BTreeMap<String, Vec<String>>,
}

/// Response returned by `POST /api/v1/messages/{id}/delete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteMessageResponse {
    /// Always `true` once tombstone is applied.
    pub deleted: bool,
    /// Redacted `message_id`.
    pub message_id: String,
    /// Whether this DM deletion queued a request, never proof of receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_retraction_queued: Option<bool>,
}

/// Request body for `POST /api/v1/messages/{id}/edit`.
#[derive(Debug, Clone, Deserialize)]
pub struct EditMessageRequest {
    /// Updated message body text.
    pub body: String,
}

/// Request body for `POST /api/v1/typing`.
#[derive(Debug, Clone, Deserialize)]
pub struct TypingRequest {
    /// `"dm"` or `"channel"`.
    pub scope_kind: String,
    /// Target `contact_id` (for `"dm"`) or `channel_id` (for `"channel"`).
    pub scope_id: String,
}

/// Response returned by `POST /api/v1/typing`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypingResponse {
    /// False when this vault suppresses typing indicators.
    pub sent: bool,
}

pub(crate) const WATCH_LINK_NO_ATTACHMENT: u32 = u32::MAX;

const fn watch_link_no_attachment() -> u32 {
    WATCH_LINK_NO_ATTACHMENT
}

/// Live synchronization for a video in an existing DM or channel post.
#[derive(Clone, Serialize, Deserialize)]
pub struct WatchSyncRequest {
    /// Message containing the video.
    pub message_id: String,
    /// Zero-based attachment index. Link requests use the reserved maximum index
    /// on the wire so older peers safely ignore the link as an unknown attachment.
    #[serde(default = "watch_link_no_attachment")]
    pub attachment_index: u32,
    /// Canonical YouTube ID from the selected message, when watching a link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub youtube_video_id: Option<String>,
    /// Playback signal for the same video on both endpoints.
    pub signal: WatchSyncSignal,
}

/// Ephemeral controls for an explicitly enabled watch session.
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum WatchSyncSignal {
    /// Ask a sharing peer for their current playback state.
    Request,
    /// Share the player's current state.
    Playback {
        /// Current position in milliseconds.
        position_ms: u64,
        /// Whether the sharing player is playing.
        playing: bool,
        /// Attachment playback speed in thousandths of normal speed. Omitted means normal speed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rate_milli: Option<u16>,
    },
    /// Tell a follower that sharing ended.
    Stop,
}

/// Request body for `POST /api/v1/media/upload`.
#[derive(Debug, Clone, Deserialize)]
pub struct MediaUploadRequest {
    /// Direct conversation selected before preparing the attachment.
    pub contact_id: Option<String>,
    /// Space channel, mutually exclusive with the DM contact.
    pub channel_id: Option<String>,
    /// Display filename.
    pub filename: String,
    /// MIME media type.
    pub mime: String,
    /// Base64-encoded plaintext bytes to encrypt into `<= 64 KiB` chunks.
    pub data_b64: String,
}

/// Response returned by `POST /api/v1/media/upload`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaUploadResponse {
    /// Generated encrypted attachment capability.
    pub attachment: AttachmentRef,
    /// Local capability to release draft protection in the current vault session.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub draft_release_token: String,
    /// Outcome of attempting to store complete replicas on connected relays.
    #[serde(flatten)]
    pub replication: MediaReplicationReport,
}

impl fmt::Debug for MediaUploadResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaUploadResponse")
            .field("attachment", &self.attachment)
            .field("replication", &self.replication)
            .finish_non_exhaustive()
    }
}

/// Local outcome summary for an upload or a restore.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MediaReplicationReport {
    /// Relays that acknowledged every chunk of the complete encrypted replica.
    pub replicas_stored: usize,
    /// Relays contacted to store a complete replica.
    pub relays_attempted: usize,
    /// Contacted relays that refused because of their encrypted block quota.
    pub relays_without_space: usize,
    /// Contacted relays that explicitly reported paused upload admission.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relays_paused: Option<usize>,
    /// Maximum relay attempts applied to this automatic placement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_copy_limit: Option<u8>,
    /// Explicit destinations for this upload, before device limits. Zero keeps it local.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_router_count: Option<u8>,
    /// Candidates skipped by this DM's host or group rule before the device cap.
    /// Present only when separation was enabled, including when none were skipped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separation_skipped: Option<usize>,
    /// Earliest stated expiry among the confirmed copies that supplied a deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_relay_expiry_ms: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct ShareDmAttachmentRequest {
    pub contact_id: String,
    pub user_consented: bool,
}

#[derive(Deserialize)]
pub(crate) struct ShareDmAttachmentOnceRequest {
    #[serde(flatten)]
    pub share: ShareDmAttachmentRequest,
    pub operation_id: String,
}

#[derive(Deserialize)]
pub(crate) struct StageSavedAttachmentRequest {
    #[serde(default)]
    pub allow_relay: bool,
    #[serde(flatten)]
    pub share: ShareDmAttachmentRequest,
}

#[derive(Deserialize)]
pub(crate) struct StageSavedUploadRequest {
    pub blob_cid: String,
    #[serde(flatten)]
    pub stage: StageSavedAttachmentRequest,
}

#[derive(Deserialize)]
pub(crate) struct StageSavedCommonsRequest {
    #[serde(flatten)]
    pub file: SavedCommonsFile,
    #[serde(flatten)]
    pub stage: StageSavedAttachmentRequest,
}

#[derive(Deserialize)]
pub(crate) struct SavedCommonsFile {
    pub url: String,
    pub expected_revision: Option<CommonsFileRevision>,
}

#[derive(Deserialize)]
pub(crate) struct CommonsFileRevision {
    pub page_id: u64,
    pub revision: String,
}

#[derive(Serialize)]
pub(crate) struct ShareDmAttachmentResponse {
    pub message: MessageView,
    #[serde(flatten)]
    pub replication: Option<MediaReplicationReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replayed: Option<bool>,
}

/// Request body for `POST /api/v1/media/download`.
#[derive(Debug, Clone, Deserialize)]
pub struct MediaDownloadRequest {
    /// Attachment capability containing `blob_cid` and `media_key`.
    pub attachment: AttachmentRef,
    /// Keep newly fetched ciphertext for offline reuse. Older clients default to caching.
    #[serde(default = "default_media_cache")]
    pub cache_on_disk: bool,
    /// Read cached ciphertext without contacting overlay peers.
    #[serde(default)]
    pub local_only: bool,
}

const fn default_media_cache() -> bool {
    true
}

/// Response returned by `POST /api/v1/media/download`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaDownloadResponse {
    /// Attachment filename.
    pub filename: String,
    /// Attachment MIME type.
    pub mime: String,
    /// Base64-encoded verified & decrypted plaintext bytes.
    pub data_b64: String,
    /// A complete verified ciphertext copy is available in the local blockstore.
    #[serde(default)]
    pub available_offline: bool,
    /// Whether the requested local ciphertext save or active video save succeeded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_saved: Option<bool>,
    /// Reason a requested offline save failed after the attachment opened successfully.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_failure: Option<MediaCacheFailure>,
}

/// Local offline storage failure. The verified attachment can still be opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaCacheFailure {
    /// The encrypted copy would exceed the local block quota.
    Quota,
    /// The database or underlying filesystem cannot allocate space.
    DiskFull,
    /// The block store could not save the copy for another reason.
    Storage,
}

/// Request body for `POST /api/v1/embeds/unfurl`.
#[derive(Debug, Clone, Deserialize)]
pub struct UnfurlRequest {
    /// Target `http://` or `https://` URL.
    pub url: String,
    /// Explicit per-link user consent gate (`false` MUST return `403` with zero network I/O).
    #[serde(default)]
    pub user_consented: bool,
}

/// Response returned by `POST /api/v1/embeds/unfurl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnfurlResponse {
    /// Nested preview object (used by `ui/app.js`).
    pub embed: EmbedPreview,
    /// Flattened URL for direct callers.
    pub url: String,
    /// Flattened site name.
    pub site_name: String,
    /// Flattened sanitized title.
    pub title: String,
    /// Flattened sanitized description.
    pub description: String,
}

/// Active voice/screen call room summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCallView {
    /// Room identifier.
    pub room_id: String,
    /// Participating `AccountId`s.
    pub participants: Vec<String>,
}

/// Response returned by `GET /api/v1/calls/active`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveCallsResponse {
    /// Active call rooms.
    pub calls: Vec<ActiveCallView>,
}

/// Request body for `POST /api/v1/calls/join` and `POST /api/v1/calls/leave`.
#[derive(Debug, Clone, Deserialize)]
pub struct CallRoomRequest {
    /// Target voice/screen room identifier.
    pub room_id: String,
    /// On join, accept a pending direct call without ever starting one.
    #[serde(default)]
    pub answer_only: bool,
}

/// Response returned by `POST /api/v1/calls/join`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCallResponse {
    /// Joined room identifier.
    pub room_id: String,
    /// Always `true`.
    pub joined: bool,
    /// Current room participant `AccountId`s.
    pub participants: Vec<String>,
}

/// Response returned by `POST /api/v1/calls/leave`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaveCallResponse {
    /// Left room identifier.
    pub room_id: String,
    /// Always `true`.
    pub left: bool,
}

/// Request body for `POST /api/v1/calls/frame`.
#[derive(Debug, Clone, Deserialize)]
pub struct SendCallFrameRequest {
    /// Call room identifier.
    pub room_id: String,
    /// `"audio"`, `"screen"`, or `"camera"`.
    pub kind: String,
    /// Base64-encoded media bytes. An empty picture frame stops its track.
    pub data_b64: String,
}

/// Response returned by `POST /api/v1/calls/frame`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendCallFrameResponse {
    /// `true` once the local daemon accepted the frame.
    pub accepted: bool,
    /// Transport submissions for an empty screen frame, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen_stop: Option<ScreenStopDispatch>,
    /// Transport submissions for an empty camera frame, when requested.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub camera_stop: Option<ScreenStopDispatch>,
}

/// Local routing result for a picture track stop. Viewer receipt is independent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenStopDispatch {
    /// Number of intended room recipients.
    pub recipient_count: usize,
    /// Number of routes that accepted the frame within the dispatch window.
    pub submitted_routes: usize,
}

/// Streaming NDJSON event envelope emitted on `POST /api/v1/events`.
#[derive(Clone, Serialize, Deserialize)]
pub struct DaemonEvent {
    /// Event kind (`"dm_message"`, `"dm_receipt"`, `"channel_message"`, `"reaction_update"`,
    /// `"message_deleted"`, `"contact_updated"`, `"space_updated"`, `"peer_status"`,
    /// `"call_state"`, `"call_frame"`).
    pub event: String,
    /// Event-specific JSON payload.
    pub data: serde_json::Value,
}

impl fmt::Debug for DaemonEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DaemonEvent")
            .field("event", &self.event)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

// -----------------------------------------------------------------------------
// Internal Encrypted Vault & Wire Structures
// -----------------------------------------------------------------------------

/// Known endpoint public identity and latest `PrivateRoute` for Space co-members.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct KnownPeerEndpoint {
    /// Peer `AccountId` string.
    #[zeroize(skip)]
    pub account_id: String,
    /// Peer display alias.
    #[zeroize(skip)]
    pub alias: String,
    /// Verified `IdentityDescriptor::to_bytes()` payload.
    #[zeroize(skip)]
    pub descriptor_bytes: Vec<u8>,
    /// Latest `PrivateRoute::to_bytes()` payload.
    pub route_bytes: Vec<u8>,
}

/// Encrypted secret bundle stored inside `LocalAccountRecord::identity_seed_or_keys_blob`.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PersistedIdentityBundle {
    /// Schema version (`1`).
    #[zeroize(skip)]
    pub version: u8,
    /// 64-byte `IdentityKeyPair` secret (`ed25519_secret || x25519_secret`).
    pub identity_secret: Vec<u8>,
    /// Local `SingleOwner` Contact/Prekey directory `RecordCapability` token.
    pub directory_cap_token: String,
    /// Legacy unbounded invite tokens, retained for decoding older vaults.
    pub pending_invite_tokens: Vec<String>,
    /// Expiring invites with their reserved one-time prekeys.
    #[serde(default)]
    pub active_contact_invites: Vec<PendingContactInvite>,
    /// Known Space co-member endpoints (`account_id -> KnownPeerEndpoint`).
    #[zeroize(skip)]
    pub known_endpoints: BTreeMap<String, KnownPeerEndpoint>,
}

/// Persisted issuer capability and the exact keys and deadline bound to its offer.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingContactInvite {
    /// The issuer's sealed-record capability.
    pub capability_token: String,
    /// Unix timestamp in milliseconds at which acceptance ends.
    pub expires_at_ms: u64,
    /// Signed prekey advertised in the offer.
    pub signed_prekey_id: u32,
    /// One-time prekey reserved for this offer.
    pub one_time_prekey_id: u32,
}

/// Self-contained `"WBG0:<b64url>"` 1-shot invitation token.
#[derive(Clone, Serialize, Deserialize)]
pub struct InviteWireToken {
    /// Early compatibility hint. The signed inner offer identifies the group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed_mesh: bool,
    /// Invitee `RecordCapability` token (contains `RecordSecret` + slot-`1` `writer_secret`).
    pub invitee_cap_token: String,
    /// Canonical CBOR `DhtSchema` for registering slot `1` on connected relays.
    pub schema_cbor: Vec<u8>,
    /// Signed & `RecordSecret`-encrypted slot `0` `SignedSubkey` CBOR fallback for direct P2P.
    pub fallback_slot0_cbor: Vec<u8>,
    /// Optional pinned blind-relay endpoints (`"host:port#<hop_pk_b64url>"`) for zero-config routing.
    #[serde(default)]
    pub relay_hints: Vec<String>,
}

/// Plaintext offer sealed inside DHT slot `0` of a 1-shot Contact Invite.
#[derive(Clone, Serialize, Deserialize)]
pub struct InviteOfferPayload {
    /// Local administrator's group, protected by the signed encrypted offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<String>,
    /// Inviter's display alias.
    pub inviter_alias: String,
    /// `PreKeyBundle::to_bytes()` (`WBG0` + CBOR).
    pub prekey_bundle_bytes: Vec<u8>,
    /// Inviter's `PrivateRoute::to_bytes()`.
    pub inviter_route_bytes: Vec<u8>,
    /// Unix timestamp in milliseconds at which this signed offer was issued.
    #[serde(default)]
    pub issued_at_ms: u64,
    /// Exclusive Unix timestamp in milliseconds for accepting this signed offer.
    #[serde(default)]
    pub expires_at_ms: u64,
}

/// Plaintext response sealed inside DHT slot `1` (and pushed via `InviteHandshake`).
#[derive(Clone, Serialize, Deserialize)]
pub struct InviteResponsePayload {
    /// Must agree with the inviter's current profile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<String>,
    /// Responder's display alias.
    pub responder_alias: String,
    /// Responder's `IdentityDescriptor::to_bytes()`.
    pub responder_descriptor_bytes: Vec<u8>,
    /// Responder's `PrivateRoute::to_bytes()`.
    pub responder_route_bytes: Vec<u8>,
    /// `X3DH` handshake header (`EK_A`, `signed_prekey_id`, `one_time_prekey_id`).
    pub x3dh_header: X3dhHeader,
    /// Priming `RatchetMessage::to_bytes()` so both sides immediately possess sending chains.
    pub prime_ratchet_bytes: Vec<u8>,
}

/// Self-certifying handle directory card sealed inside slot `0` of `derive_handle_lookup_capability`.
/// A signed withdrawal retains the identity and address but clears the alias,
/// prekey, route and relay hints. It cannot bootstrap a new contact.
#[derive(Clone, Serialize, Deserialize)]
pub struct HandleDirectoryCard {
    /// Canonical lowercase `"user@domain"` handle.
    pub canonical_address: String,
    /// Display alias of the registrant.
    pub alias: String,
    /// Registrant's `IdentityDescriptor::to_bytes()`.
    pub descriptor_bytes: Vec<u8>,
    /// Registrant's `PreKeyBundle::to_bytes()` (`one_time_prekey: None`).
    pub prekey_bundle_bytes: Vec<u8>,
    /// Registrant's active `PrivateRoute::to_bytes()`.
    pub route_bytes: Vec<u8>,
    /// Optional pinned blind-relay endpoints (`"host:port#<hop_pk_b64url>"`).
    #[serde(default)]
    pub relay_hints: Vec<String>,
    /// Publication timestamp in Unix epoch milliseconds.
    pub updated_at_ms: u64,
    /// 64-byte `Ed25519` signature by the registrant's real `IdentityKeyPair` over
    /// `("wbg.v0.handle-claim-v1", canonical_address, descriptor_bytes, route_bytes, updated_at_ms)`.
    pub claim_sig: Vec<u8>,
}

/// Persisted initiator 3-DH bootstrap metadata carried until the recipient acknowledges the session.
#[derive(Clone, Serialize, Deserialize)]
pub struct DirectX3dhBootstrap {
    /// `X3DH` handshake header (`EK_A`, `signed_prekey_id`, `one_time_prekey_id: None`).
    pub x3dh_header: X3dhHeader,
    /// Initiator's display alias.
    pub initiator_alias: String,
    /// Initiator's `IdentityDescriptor::to_bytes()`.
    pub initiator_descriptor_bytes: Vec<u8>,
    /// Initiator's `PrivateRoute::to_bytes()`.
    pub initiator_route_bytes: Vec<u8>,
    /// Initiator's blind-relay hints so the recipient can reach back.
    #[serde(default)]
    pub relay_hints: Vec<String>,
}

/// Wire wrapper prefixed with `b"WBG0X3DH"` inside `AppMessage::DmRatchetFrame::payload` for
/// direct handle-resolved 3-DH DM sessions.
#[derive(Clone, Serialize, Deserialize)]
pub struct DirectX3dhEnvelope {
    /// Initiator 3-DH bootstrap metadata.
    pub bootstrap: DirectX3dhBootstrap,
    /// Inner `RatchetMessage::to_bytes()`.
    pub ratchet_bytes: Vec<u8>,
}

/// Inner payload encrypted inside a 1:1 `DoubleRatchetSession` message.
#[derive(Clone, Serialize, Deserialize)]
pub enum DmWirePayload {
    /// Initial ratchet priming message sent inside `InviteResponsePayload` or direct X3DH bootstrap.
    SessionPrime {
        /// Sender alias.
        sender_alias: String,
        /// Sender `PrivateRoute` bytes.
        sender_route_bytes: Vec<u8>,
    },
    /// User-visible 1:1 E2EE DM message.
    Chat {
        /// Unique message ID.
        message_id: String,
        /// Sender alias.
        sender_alias: String,
        /// Plaintext message body.
        body: String,
        /// Optional parent message ID.
        reply_to_id: Option<String>,
        /// Encrypted attachment capabilities.
        attachments: Vec<AttachmentRef>,
        /// Optional consented link preview.
        embed: Option<EmbedPreview>,
        /// Creation timestamp (ms).
        created_at_ms: u64,
        /// Secret shared inside the encrypted chat for its delivery and read receipts.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        receipt_key: Option<DmReceiptKey>,
        /// Fresh sender `PrivateRoute` bytes for seamless route updates.
        sender_route_bytes: Vec<u8>,
    },
    /// Author-signed in-place edit of an existing DM message.
    Edit {
        /// Target `message_id` being edited.
        message_id: String,
        /// Updated message body text.
        new_body: String,
        /// Monotonic edit timestamp (ms).
        edited_at_ms: u64,
        /// 64-byte `Ed25519` signature by the original author.
        author_sig: Vec<u8>,
        /// Fresh sender `PrivateRoute` bytes.
        sender_route_bytes: Vec<u8>,
    },
    /// Ephemeral live typing indicator (never persisted to `messages` or `outbox_journal`).
    Typing {
        /// Sender alias.
        sender_alias: String,
        /// Fresh sender `PrivateRoute` bytes.
        sender_route_bytes: Vec<u8>,
    },
    /// Authenticated, live-only offer or withdrawal inside the existing DM ratchet.
    DirectCall {
        /// Account and local sequence of the initiating offer. Echoed in replies and withdrawals.
        attempt: String,
        /// A leave has no media key. Offers carry a fresh sender-only key.
        offer: Option<wbg_crypto::SpaceEpochKey>,
        /// Monotonic sender sequence, including withdrawals.
        sequence: u64,
        /// Reject stale offers rather than ringing after an outage.
        sent_at_ms: u64,
        /// Current return route.
        sender_route_bytes: Vec<u8>,
    },
    /// Short-lived playback control for an existing encrypted DM attachment.
    WatchSync {
        /// Sent timestamp used for expiry on the receiving daemon.
        sent_at_ms: u64,
        /// Persisted local sequence for ordering out-of-order signals.
        sequence: u64,
        /// Attachment reference and control signal.
        request: WatchSyncRequest,
        /// Sender route for reply and catch-up requests.
        sender_route_bytes: Vec<u8>,
    },
    /// Private, short-lived availability hint for an existing DM attachment.
    SeedNotice {
        /// Original message already visible to both parties.
        message_id: String,
        /// Zero-based attachment position in the original message.
        attachment_index: usize,
        /// Time the sender confirmed the upload.
        sent_at_ms: u64,
        /// Reserved and empty. These hints never update a contact route.
        sender_route_bytes: Vec<u8>,
    },
}

/// Per-message secret carried only within the encrypted DM.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct DmReceiptKey(pub(crate) [u8; 32]);

/// Space invitation / epoch rotation sync package encoded in `space_invite_code` and `SpaceInviteFrame`.
#[derive(Clone, Serialize, Deserialize)]
pub struct SpaceSyncPackage {
    /// Space identifier.
    pub space_id: String,
    /// Must match the optional digest authenticated in the membership bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub house_rules_v1: Option<String>,
    /// Space display name.
    pub name: String,
    /// Owner `AccountId`.
    pub owner_id: String,
    /// `SpaceEpochBundle::to_bytes()` wrapping the active `SpaceEpochKey` for authorized members.
    pub epoch_bundle_bytes: Vec<u8>,
    /// Read-only Space DHT manifest `RecordCapability` token (`without_writer_secret`).
    pub dht_member_cap_token: String,
    /// Canonical `DhtSchema` CBOR of the Space manifest record.
    pub dht_schema_cbor: Vec<u8>,
    /// Active channel directory.
    pub channels: Vec<ChannelView>,
    /// Active authorized member endpoints (`descriptor` + `PrivateRoute`).
    pub members: Vec<KnownPeerEndpoint>,
    /// Former member IDs sent by older owners. Empty on new packages.
    pub revoked_ids: Vec<String>,
    /// Created timestamp (ms).
    pub created_at_ms: u64,
    /// Optional pinned blind-relay endpoints (`"host:port#<hop_pk_b64url>"`) for zero-config routing.
    #[serde(default)]
    pub relay_hints: Vec<String>,
    /// Owner signature over the ordered channel directory and membership bundle.
    /// Older packages need the owner's signed metadata slot to supply channels.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub channel_directory_signature: Vec<u8>,
}

/// Encrypted payload inside `AppMessage::ChannelSenderKeyFrame`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelFrameBundle {
    /// `SenderKeyDistribution::seal_with_epoch_key` bytes (only active-epoch members can open!).
    pub sealed_distribution: Vec<u8>,
    /// Author-signed `ChannelCiphertext::to_bytes()`.
    pub ciphertext_bytes: Vec<u8>,
}

/// Plaintext payload encrypted inside `SenderKeyState::encrypt`.
#[derive(Clone, Serialize, Deserialize)]
pub struct ChannelWirePayload {
    /// Globally unique message ID.
    pub message_id: String,
    /// Space ID.
    pub space_id: String,
    /// Channel ID.
    pub channel_id: String,
    /// Optional thread root ID.
    pub thread_root_id: Option<String>,
    /// Optional direct reply target ID.
    pub reply_to_id: Option<String>,
    /// Author `AccountId`.
    pub sender_id: String,
    /// Author display alias.
    pub sender_alias: String,
    /// Message text body.
    pub body: String,
    /// Encrypted attachment capabilities.
    pub attachments: Vec<AttachmentRef>,
    /// Optional consented link preview.
    pub embed: Option<EmbedPreview>,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
    /// Author `IdentityDescriptor::to_bytes()` for reaction/tombstone signature verification.
    pub sender_descriptor_bytes: Vec<u8>,
    /// Author `PrivateRoute::to_bytes()`.
    pub sender_route_bytes: Vec<u8>,
    /// Author signature on the original post. Excludes routing information.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_sig: Option<Vec<u8>>,
    /// When `Some`, applies an author-signed edit to `edit_target_id` instead of inserting a new message.
    #[serde(default)]
    pub edit_target_id: Option<String>,
    /// Monotonic edit timestamp (ms) paired with `edit_target_id`.
    #[serde(default)]
    pub edited_at_ms: Option<u64>,
    /// 64-byte `Ed25519` author signature over the edit transcript.
    #[serde(default)]
    pub edit_sig: Option<Vec<u8>>,
    /// When `true`, represents an ephemeral typing indicator (never stored in `VaultDb`).
    #[serde(default)]
    pub typing_only: bool,
}

/// Pointer stored inside `SPACE_HISTORY_SUBKEY` (`2`) of the deterministic Space history DHT record.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SpaceHistoryPointer {
    /// Space identifier.
    #[zeroize(skip)]
    pub space_id: String,
    /// Space cryptographic epoch (`1, 2, ...`).
    #[zeroize(skip)]
    pub epoch: u64,
    /// 32-byte `BlobCid` ciphertext digest in `BlockStore`.
    #[zeroize(skip)]
    pub blob_cid: [u8; 32],
    /// Secret 32-byte `MediaKey` used to decrypt `BlockStore` chunks.
    pub media_key: [u8; 32],
    /// Plaintext byte length of the `SpaceEpochKey`-sealed snapshot envelope.
    #[zeroize(skip)]
    pub total_bytes: u64,
    /// Chunk count in `BlockStore`.
    #[zeroize(skip)]
    pub chunk_count: u32,
    /// `BLAKE3` digest of the `SpaceEpochKey`-sealed snapshot envelope.
    #[zeroize(skip)]
    pub sha256_or_b3: [u8; 32],
    /// Timestamp when the snapshot was published (ms).
    #[zeroize(skip)]
    pub updated_at_ms: u64,
}

/// Reaction entry inside [`SpaceHistoryMessage`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SpaceHistoryReaction {
    /// Emoji glyph or shortcode.
    pub emoji: String,
    /// Reactor `AccountId` strings.
    pub sender_ids: Vec<String>,
}

/// Single channel message/edit/tombstone entry inside [`SpaceHistorySnapshot`].
#[derive(Clone, Serialize, Deserialize)]
pub struct SpaceHistoryMessage {
    /// Globally unique `message_id`.
    pub message_id: String,
    /// Parent `channel_id`.
    pub channel_id: String,
    /// Optional thread root ID.
    #[serde(default)]
    pub thread_root_id: Option<String>,
    /// Optional reply target ID.
    #[serde(default)]
    pub reply_to_id: Option<String>,
    /// Author `AccountId`.
    pub sender_id: String,
    /// Author alias.
    pub sender_alias: String,
    /// Message text body (`""` when `deleted`).
    pub body: String,
    /// JSON-serialized encrypted attachment refs (`"[]"` when `deleted`).
    pub attachments_json: String,
    /// JSON-serialized consented embed (`""` when `deleted`).
    pub embed_json: String,
    /// `true` if redacted by a verified delete tombstone.
    pub deleted: bool,
    /// Creation timestamp (ms).
    pub created_at_ms: u64,
    /// Optional edit timestamp (ms).
    #[serde(default)]
    pub edited_at_ms: Option<u64>,
    /// Existing author edit signature and descriptor, encoded as base64.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_proof: Option<String>,
    /// Author signature and public descriptor for an unedited post.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_proof: Option<String>,
    /// Aggregated reactions (`emoji -> sender_ids`).
    #[serde(default)]
    pub reactions: Vec<SpaceHistoryReaction>,
}

/// Encrypted channel history snapshot uploaded to `BlockStore` for late joiners and offline catch-up.
#[derive(Clone, Serialize, Deserialize)]
pub struct SpaceHistorySnapshot {
    /// Space identifier.
    pub space_id: String,
    /// Space cryptographic epoch.
    pub epoch: u64,
    /// Snapshot timestamp (ms).
    pub updated_at_ms: u64,
    /// Chronological channel messages, edits, reactions, and tombstones across the Space.
    pub messages: Vec<SpaceHistoryMessage>,
}

/// Sealed Space DHT slot `2` log of recent encrypted channel frames for offline member catch-up.
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct SpaceChannelSyncLog {
    /// Bounded recent `(channel_id, epoch, msg_id, payload)` entries (all still `SenderKey` + `EpochKey` encrypted).
    pub frames: Vec<(String, u64, String, Vec<u8>)>,
}

/// Persisted retryable task serialized inside `VaultDb::outbox_journal`.
#[derive(Clone, Serialize, Deserialize)]
pub enum OutboxJournalTask {
    /// Outbound 1:1 DM frame awaiting `DmReceiptAck` (`DeliveredToRecipient` / `ReadByRecipient`).
    DmDelivery {
        /// Message ID.
        msg_id: String,
        /// Target `contact_id`.
        contact_id: String,
        /// Outbound `AppMessage::DmRatchetFrame`.
        message: AppMessage,
        /// The return address inside this sealed frame was a router tunnel.
        #[serde(default)]
        tunnel_only: bool,
    },
    /// Fire-and-acknowledge push (`InviteHandshake`, `DmReceiptAck`, `SpaceInviteFrame`, `ChannelSenderKeyFrame`, etc.).
    RoutePush {
        /// Fallback `PrivateRoute::to_bytes()`, empty when a DM deletion awaits a route.
        route_bytes: Vec<u8>,
        /// Optional peer `AccountId` (used to look up refreshed `PrivateRoute` if updated).
        peer_id: Option<String>,
        /// Outbound `AppMessage`.
        message: AppMessage,
        /// Created under a policy that cannot publish a direct listener.
        #[serde(default)]
        tunnel_only: bool,
    },
}

impl OutboxJournalTask {
    /// Old ciphertext cannot be inspected or rewritten without re-sending.
    /// Receipts carry no return address and route updates always use tunnels.
    pub(crate) fn permits_router_only(&self) -> bool {
        match self {
            Self::DmDelivery { tunnel_only, .. } => *tunnel_only,
            Self::RoutePush {
                tunnel_only,
                message,
                ..
            } => {
                *tunnel_only
                    || matches!(
                        message,
                        AppMessage::DmReceiptAck { .. } | AppMessage::DmRouteUpdate { .. }
                    )
            }
        }
    }
}
