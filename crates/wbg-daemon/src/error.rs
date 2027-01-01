//! Error types and HTTP status mapping for `wbg-daemon`.

use thiserror::Error;
use wbg_crypto::CryptoError;
use wbg_dht::DhtError;
use wbg_overlay::OverlayError;
use wbg_vault::VaultError;

/// Convenience `Result` alias for `wbg-daemon` operations.
pub type Result<T> = std::result::Result<T, DaemonError>;

/// Errors returned by `wbg-daemon` library, runtime, and loopback IPC handlers.
#[derive(Debug, Error)]
pub enum DaemonError {
    /// Non-loopback IPC bind address was requested (`127.0.0.1` is mandatory).
    #[error("IPC listener must bind strictly to numeric IPv4 loopback 127.0.0.1")]
    NonLoopbackIpcBind,

    /// A default build attempted to bind or contact a non-loopback overlay peer.
    #[error("remote overlay transport is disabled in this build")]
    RemoteTransportDisabled,

    /// Router-only mode cannot disclose this client's address to a contact.
    #[error("Router only requires an approved router tunnel. Connect in Mesh, then retry.")]
    RelayTunnelRequired,

    /// The signed contact offer cannot be reached through a router-only tunnel.
    #[error("Ask the sender to connect to a router and create a new invite for Router only.")]
    InviteRouteIncompatible,

    /// A previously sealed envelope may contain the old direct address.
    #[error("Router only paused this retry to protect your previous address.")]
    RouterOnlyHold,

    /// The queued packet must be retained for a compatible version.
    #[error("This version cannot read the saved retry packet.")]
    UnreadableRetry,

    /// The initial send still owns the queued message.
    #[error("This message is already being sent.")]
    DmSendInProgress,

    /// This vault's owner blocked direct communication with an existing contact.
    #[error("Unblock DMs for this contact before sending or calling.")]
    DmContactBlocked,

    /// Direct attachment references cannot extend an existing audience.
    #[error("This attachment belongs to another conversation. Share a separately encrypted copy.")]
    AttachmentAudienceMismatch,

    /// A published record could not confirm the invitation's Space.
    #[error("Could not verify the current Space membership record.")]
    SpaceMembershipUnavailable,

    /// A pinned relay did not confirm its expected identity.
    #[error("relay identity verification failed")]
    RelayKeyMismatch,

    /// Transport or identity failure while inspecting or joining a relay.
    #[error("relay setup failed: {0}")]
    RelaySetup(OverlayError),

    /// The persisted local transport identity could not be read safely.
    #[error(
        "Cannot verify this node's identity. Check the data disk, hop.key and private permissions. Restore the original profile if files are missing or mismatched."
    )]
    InvalidHopKey,

    /// The expected media disk, database or private binding is unavailable.
    #[error(
        "Cannot open the expected router media store. Check the disk mount, permissions and free space. Restore blocks/ and router-blockstore.id from the same router backup if needed."
    )]
    InvalidRouterStore,

    /// A router's mailbox volume is missing or belongs to a different store.
    #[error(
        "Cannot verify this router's mailbox. Check the mount and permissions. Restore mailboxes/ and router-mailbox.id from the same router backup if needed."
    )]
    InvalidRouterMailbox,

    /// The profile is restricted and its policy is missing or unsafe.
    #[error(
        "Restore a valid mesh-access.json for this profile. Check its owner, permissions, version and public keys."
    )]
    InvalidMeshAccess,

    /// The local saved relay keys could not be read or validated.
    #[error("saved relay keys are unavailable")]
    SavedRelayPinsUnavailable,

    /// The daemon could not persist an authenticated relay key.
    #[error("could not save the relay key")]
    RelayPinSaveFailed,

    /// All saved relay slots are assigned to other endpoints.
    #[error("the saved relay list is full")]
    RelayPinsFull,

    /// Another running daemon holds the local data directory.
    #[error("another Wobbegong daemon is using this data directory")]
    DataDirInUse,

    /// The local vault lock could not be opened or did not meet the file checks.
    #[error("invalid or unreadable vault lock file")]
    InvalidVaultLock,

    /// The requested role would reuse another service's identity or storage.
    #[error(
        "Chat and router services need separate folders. Keep the existing files and choose a different --data-dir."
    )]
    ProfileRoleConflict,

    /// A contact invitation is outside its allowed time window.
    #[error("contact invite expired; request a new code")]
    InviteExpired,

    /// An authenticated owner notice withdrew the contact invite.
    #[error("contact invite revoked; request a new code")]
    InviteRevoked,

    /// Missing/invalid `X-Wbg-Capability` header or forbidden `?` query string.
    #[error("unauthorized")]
    Unauthorized,

    /// Operation requires an unlocked `VaultDb`.
    #[error("vault_locked")]
    VaultLocked,

    /// Vault has not been created yet in `data_dir`.
    #[error("vault_not_initialized")]
    VaultNotInitialized,

    /// Vault already exists on disk.
    #[error("vault_already_exists")]
    VaultAlreadyExists,

    /// The vault files failed a basic format or completeness check.
    #[error("invalid_vault")]
    InvalidVault,

    /// Multiple vaults need an explicit selection.
    #[error("vault_selection_required")]
    VaultSelectionRequired,

    /// Wrong vault or backup passphrase.
    #[error("invalid_passphrase")]
    InvalidPassphrase,

    /// Explicit user consent is required (e.g. before link unfurling).
    #[error("explicit_user_consent_required")]
    ConsentRequired,

    /// A configured media source could not return a valid response.
    #[error("media_provider_unavailable")]
    ProviderUnavailable,

    /// Forbidden action (e.g. unauthorized Space admin operation or revoked member).
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// SSRF-blocked or unsafe URL target.
    #[error("ssrf_blocked_target: {0}")]
    SsrfBlocked(&'static str),

    /// Invalid client input or malformed request parameters.
    #[error("invalid_input: {0}")]
    InvalidInput(String),

    /// A correctly formatted safety code did not match this contact.
    #[error("safety_code_mismatch")]
    SafetyCodeMismatch,

    /// Requested entity (`contact`, `message`, `space`, `channel`, `blob`) was not found.
    #[error("not_found: {0}")]
    NotFound(String),

    /// The same encrypted file is already covered through another message.
    #[error(
        "This file already has a repair schedule on that router. Use wbg media relay-repairs to review it."
    )]
    RelayRepairAlreadyScheduled,

    /// State conflict (e.g. one-shot invite already consumed).
    #[error("conflict: {0}")]
    Conflict(String),

    /// Request body exceeded maximum allowed byte length.
    #[error("payload_too_large")]
    PayloadTooLarge,

    /// Local API capacity for a large request or buffered response is occupied.
    #[error("local_request_busy")]
    LocalRequestBusy,

    /// A router temporarily lacks capacity to serve stored data.
    #[error(
        "A router is busy serving stored data. The copy may still be available. Try again shortly."
    )]
    RelayReadBusy,

    /// No verified standby copy was available for the requested move.
    #[error(
        "Could not verify a copy on the standby. Check local availability, the standby connection and its upload limits."
    )]
    StandbyUnconfirmed,

    /// A local API read or write exceeded its deadline.
    #[error("request_timeout")]
    RequestTimeout,

    /// The local encrypted attachment store has reached its byte allowance.
    #[error("media_storage_full")]
    MediaStorageFull,

    /// The database or filesystem cannot allocate space for another write.
    #[error("This device is out of disk space. Free space and try again.")]
    DiskFull,

    /// Applying a lower media limit would displace active transfers.
    #[error("the new media limit would interrupt active transfers")]
    MediaLimitInUse,

    /// Personal archives have reached their channel or byte allowance.
    #[error("archive_storage_full")]
    ArchiveStorageFull,

    /// Cryptographic suite error (`wbg-crypto`).
    #[error("crypto_error: {0}")]
    Crypto(#[from] CryptoError),

    /// Zero-knowledge DHT error (`wbg-dht`).
    #[error("dht_error: {0}")]
    Dht(#[from] DhtError),

    /// Encrypted `VaultDb` or `BlockStore` error (`wbg-vault`).
    #[error("vault_error: {0}")]
    Vault(VaultError),

    /// Sealed overlay transport error (`wbg-overlay`).
    #[error("overlay_error: {0}")]
    Overlay(#[from] OverlayError),

    /// Local filesystem or socket I/O failure (without leaking state paths).
    #[error("io_error")]
    Io,

    /// JSON serialization or deserialization failure.
    #[error("json_error")]
    Json,

    /// CBOR serialization or deserialization failure.
    #[error("cbor_error")]
    Cbor,
}

impl From<std::io::Error> for DaemonError {
    fn from(_err: std::io::Error) -> Self {
        Self::Io
    }
}

impl From<serde_json::Error> for DaemonError {
    fn from(_err: serde_json::Error) -> Self {
        Self::Json
    }
}

impl From<VaultError> for DaemonError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::InvalidPassphrase => Self::InvalidPassphrase,
            VaultError::NotInitialized | VaultError::NoLocalAccount => Self::VaultNotInitialized,
            VaultError::AlreadyExists => Self::VaultAlreadyExists,
            VaultError::NotFound(item) => Self::NotFound(item),
            VaultError::InvalidInput(msg) => Self::InvalidInput(msg),
            VaultError::Tombstoned(id) => Self::Conflict(format!("message {id} is tombstoned")),
            VaultError::QuotaExceeded => Self::MediaStorageFull,
            VaultError::QuotaInUse => Self::MediaLimitInUse,
            VaultError::ArchiveStorageFull => Self::ArchiveStorageFull,
            VaultError::ChunkTooLarge => Self::PayloadTooLarge,
            other if other.is_disk_full() => Self::DiskFull,
            other => Self::Vault(other),
        }
    }
}

impl DaemonError {
    /// Keep these diagnostics scoped to relay setup. Other overlay operations
    /// can use the same TCP primitives without involving any relay.
    pub(crate) fn during_relay_setup(self) -> Self {
        match self {
            Self::Overlay(error) => Self::RelaySetup(error),
            other => other,
        }
    }

    /// Maps this error to an HTTP/1.1 `(status_code, reason_phrase, error_code)` tuple.
    #[must_use]
    pub const fn http_status(&self) -> (u16, &'static str, &'static str) {
        match self {
            Self::Unauthorized => (401, "Unauthorized", "unauthorized"),
            Self::Vault(VaultError::RequestLimitReached) => {
                (429, "Too Many Requests", "request_limit_reached")
            }
            Self::Vault(VaultError::RequestSenderBlocked) => {
                (403, "Forbidden", "request_sender_blocked")
            }
            Self::ConsentRequired => (403, "Forbidden", "explicit_user_consent_required"),
            Self::ProviderUnavailable => (502, "Bad Gateway", "media_provider_unavailable"),
            Self::InvalidPassphrase => (403, "Forbidden", "invalid_passphrase"),
            Self::VaultLocked => (403, "Forbidden", "vault_locked"),
            Self::Forbidden(_) => (403, "Forbidden", "forbidden"),
            Self::RemoteTransportDisabled => (403, "Forbidden", "remote_transport_disabled"),
            Self::RelayTunnelRequired => (409, "Conflict", "relay_tunnel_required"),
            Self::InviteRouteIncompatible => (409, "Conflict", "invite_route_incompatible"),
            Self::RouterOnlyHold => (409, "Conflict", "router_only_hold"),
            Self::UnreadableRetry => (409, "Conflict", "unreadable_retry"),
            Self::DmSendInProgress => (409, "Conflict", "dm_send_in_progress"),
            Self::DmContactBlocked => (403, "Forbidden", "dm_contact_blocked"),
            Self::AttachmentAudienceMismatch => (403, "Forbidden", "attachment_audience_mismatch"),
            Self::SpaceMembershipUnavailable => (409, "Conflict", "space_membership_unavailable"),
            Self::RelayKeyMismatch => (409, "Conflict", "relay_key_mismatch"),
            Self::RelayRepairAlreadyScheduled => {
                (409, "Conflict", "relay_repair_already_scheduled")
            }
            Self::RelaySetup(
                OverlayError::TransportTimeout
                | OverlayError::TcpConnect(std::io::ErrorKind::TimedOut),
            ) => (504, "Gateway Timeout", "relay_timeout"),
            Self::RelaySetup(OverlayError::TcpConnect(std::io::ErrorKind::ConnectionRefused)) => {
                (502, "Bad Gateway", "relay_connection_refused")
            }
            Self::RelaySetup(OverlayError::TcpConnect(_)) => {
                (502, "Bad Gateway", "relay_unreachable")
            }
            Self::RelaySetup(OverlayError::FrameInterrupted) => {
                (502, "Bad Gateway", "relay_connection_interrupted")
            }
            Self::RelaySetup(OverlayError::RelayDisabled) => (403, "Forbidden", "relay_not_router"),
            Self::RelaySetup(
                OverlayError::AuthenticationFailed
                | OverlayError::BootstrapVerificationFailed
                | OverlayError::InvalidBucketLength(_)
                | OverlayError::InvalidMagic
                | OverlayError::BucketCodeMismatch
                | OverlayError::MalformedInnerFraming
                | OverlayError::NonContributoryKeyAgreement
                | OverlayError::Serialization(_),
            ) => (502, "Bad Gateway", "relay_verification_failed"),
            Self::InvalidHopKey => (422, "Unprocessable Content", "invalid_hop_key"),
            Self::InvalidRouterStore => (422, "Unprocessable Content", "invalid_router_store"),
            Self::InvalidRouterMailbox => (422, "Unprocessable Content", "invalid_router_mailbox"),
            Self::InvalidMeshAccess => (422, "Unprocessable Content", "invalid_mesh_access"),
            Self::Overlay(OverlayError::MeshAccessDenied)
            | Self::RelaySetup(OverlayError::MeshAccessDenied) => {
                (403, "Forbidden", "mesh_access_denied")
            }
            Self::SavedRelayPinsUnavailable => {
                (503, "Service Unavailable", "relay_pins_unavailable")
            }
            Self::RelayPinSaveFailed => (500, "Internal Server Error", "relay_pin_save_failed"),
            Self::RelayPinsFull => (409, "Conflict", "relay_pins_full"),
            Self::Overlay(OverlayError::RelayUpgradeRequired)
            | Self::RelaySetup(OverlayError::RelayUpgradeRequired) => {
                (409, "Conflict", "relay_upgrade_required")
            }
            Self::Overlay(OverlayError::OutboundRelayLimit)
            | Self::RelaySetup(OverlayError::OutboundRelayLimit) => {
                (409, "Conflict", "relay_connection_limit")
            }
            Self::NotFound(_) | Self::VaultNotInitialized => (404, "Not Found", "not_found"),
            Self::VaultAlreadyExists | Self::Conflict(_) => (409, "Conflict", "conflict"),
            Self::DataDirInUse => (409, "Conflict", "data_dir_in_use"),
            Self::ProfileRoleConflict => (409, "Conflict", "profile_role_conflict"),
            Self::InvalidVaultLock => (422, "Unprocessable Content", "invalid_vault_lock"),
            Self::RequestTimeout => (408, "Request Timeout", "request_timeout"),
            Self::InviteExpired => (410, "Gone", "invite_expired"),
            Self::InviteRevoked => (410, "Gone", "invite_revoked"),
            Self::VaultSelectionRequired => (409, "Conflict", "vault_selection_required"),
            Self::InvalidVault => (422, "Unprocessable Content", "invalid_vault"),
            Self::PayloadTooLarge => (413, "Payload Too Large", "payload_too_large"),
            Self::LocalRequestBusy => (503, "Service Unavailable", "local_request_busy"),
            Self::RelayReadBusy => (503, "Service Unavailable", "relay_read_busy"),
            Self::StandbyUnconfirmed => (503, "Service Unavailable", "standby_unconfirmed"),
            Self::MediaStorageFull => (507, "Insufficient Storage", "media_storage_full"),
            Self::DiskFull => (507, "Insufficient Storage", "disk_full"),
            Self::MediaLimitInUse => (409, "Conflict", "media_limit_in_use"),
            Self::ArchiveStorageFull => (507, "Insufficient Storage", "archive_storage_full"),
            Self::SsrfBlocked(_) => (400, "Bad Request", "ssrf_blocked_target"),
            Self::SafetyCodeMismatch => (400, "Bad Request", "safety_code_mismatch"),
            Self::InvalidInput(_) | Self::Json | Self::Cbor | Self::NonLoopbackIpcBind => {
                (400, "Bad Request", "bad_request")
            }
            Self::Crypto(CryptoError::MemberNotAuthorized) => {
                (403, "Forbidden", "member_not_authorized")
            }
            Self::Crypto(_)
            | Self::Dht(_)
            | Self::Vault(_)
            | Self::Overlay(_)
            | Self::RelaySetup(_)
            | Self::Io => (500, "Internal Server Error", "internal_error"),
        }
    }
}
