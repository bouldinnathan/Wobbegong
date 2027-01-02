//! Numeric IPv4 loopback (`127.0.0.1` ONLY) HTTP/1.1 IPC server & chunked NDJSON event stream.
//!
//! Security invariants enforced at the transport & framing boundary:
//! - Refuses any bind address other than numeric IPv4 `127.0.0.1`.
//! - Drops any accepted socket whose remote `peer_addr` is not `127.0.0.1`.
//! - Immediately returns `401 Unauthorized` (`{"error":"unauthorized"}`) if the raw HTTP
//!   request target contains `?` (or `%3f`/`%3F`) OR if `X-Wbg-Capability` is missing/mismatched
//!   under constant-time comparison (`subtle::ConstantTimeEq`).
//! - Never logs capabilities, URLs, headers, state paths, or message payloads.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, SemaphorePermit, broadcast, watch};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

use crate::config::{DaemonIpcInfo, validate_loopback_ipc_addr};
use crate::error::{DaemonError, Result};
use crate::media_repair::{
    HandoffRelayCopyRequest, RelayCopyRoute, RestoreRelayCopyRequest, RestoreRelayCopyToRequest,
};
use crate::service::{DaemonCore, MediaReadSource, SavedDmImage, SavedDmMedia, SavedHistorySearch};
use crate::types::{
    AcceptInviteRequest, CallRoomRequest, ConnectPeerRequest, CreateAccountRequest,
    CreateChannelRequest, CreateSpaceRequest, DaemonEvent, DmAlertsRequest, EditMessageRequest,
    InviteSpaceMemberRequest, JoinSpaceRequest, MarkReadRequest, MediaDownloadRequest,
    MediaUploadRequest, PassphraseRequest, ReactMessageRequest, RelayCleanupRequest,
    RelayCopyGoalRequest, RelayPinRequest, ResolveContactRequest, RevokeContactInviteRequest,
    RevokeSpaceMemberRequest, SelectServerRequest, SendCallFrameRequest, SendChannelMessageRequest,
    SendDmRequest, ShareDmAttachmentOnceRequest, StageSavedCommonsRequest, StageSavedUploadRequest,
    TypingRequest, UnfurlRequest, VerifyContactRequest,
};
use crate::video::{RelayProbeRequest, VideoRange, VideoRetentionRequest, VideoSaveAction};

/// Required capability header name on every `/api/v1/*` request.
pub const CAPABILITY_HEADER: &str = "X-Wbg-Capability";

/// Required CSRF header name on browser-originated `/api/v1/*` UI gateway requests.
pub const UI_CSRF_HEADER: &str = "X-Wbg-Ui-Request";

/// Strict Content-Security-Policy attached to every UI gateway response.
pub const STRICT_UI_CSP: &str = "default-src 'self'; script-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// Canonical numeric IPv4 loopback host string.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

const UI_INDEX_HTML: &str = include_str!("../../../clients/wobbegong-secure/ui/index.html");
const UI_STYLES_CSS: &str = include_str!("../../../clients/wobbegong-secure/ui/styles.css");
const UI_THEME_JS: &str = include_str!("../../../clients/wobbegong-secure/ui/theme.js");
const UI_APP_JS: &str = include_str!("../../../clients/wobbegong-secure/ui/app.js");
const VIDEO_SESSION_JS: &str =
    include_str!("../../../clients/wobbegong-secure/ui/video-session.js");
const PLAYER_HTML: &str = include_str!("../../../clients/wobbegong-secure/ui/youtube-player.html");
const PLAYER_JS: &str = include_str!("../../../clients/wobbegong-secure/ui/youtube-player.js");

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024 * 1024;
/// Leave room for base64 and request framing within the local body limit.
pub const MAX_DM_COPY_BYTES: usize = 47 * 1024 * 1024;
const MAX_SMALL_BODY_BYTES: usize = 128 * 1024;
const MAX_LOCAL_CONNECTIONS: usize = 64;
pub(crate) const LARGE_BODY_SLOTS: usize = 2;
const BUFFERED_RESPONSE_SLOTS: usize = 2;
const WAITING_LOCAL_PREVIEWS: usize = 2;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(60);
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(60);
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_CONNECTION_GRACE: Duration = Duration::from_millis(250);
const UI_CODE_LIFETIME: Duration = Duration::from_secs(300);
const UI_CODE_HEX_LEN: usize = 64;
const PAIRING_BODY_BYTES: usize = b"code=".len() + UI_CODE_HEX_LEN;
const UI_SESSION_ID_HEX_LEN: usize = 16;
const MAX_PAIRED_BROWSERS: usize = 16;
const BROWSER_DISCONNECT_ROUTE: [&str; 4] = ["api", "v1", "ui", "disconnect-browser"];
const PAIRING_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const PAIRING_HEAD: &str = r#"<head>
<meta charset="utf-8"><meta name="color-scheme" content="dark light">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath fill='%2310b981' d='M16 2L5 7v9q0 10 11 14 11-4 11-14V7z'/%3E%3C/svg%3E">
<script src="/theme.js"></script><link rel="stylesheet" href="/styles.css">"#;

pub(crate) type UiPairingSlot = Arc<OnceLock<HeadlessUi>>;

pub(crate) struct HeadlessUi {
    pub(crate) addr: SocketAddr,
    pub(crate) pairing: Arc<UiPairing>,
}

pub(crate) struct UiPairing {
    state: Mutex<UiPairingState>,
    revoked: watch::Sender<()>,
    // Serialize host containment with sign-in, never with reading an HTTP body.
    activation: tokio::sync::RwLock<()>,
}

#[derive(Default)]
struct UiPairingState {
    pending: Option<ManualTicket>,
    desktop: Option<(Zeroizing<String>, Instant, tempfile::NamedTempFile)>,
    sessions: Vec<PairedBrowser>,
}

struct ManualTicket {
    code: Zeroizing<String>,
    expiry: Instant,
    require_unlock: bool,
}

struct PairedBrowser {
    id: String,
    // Set only when redeeming the one-use launcher file. A manually
    // paired browser can unlock its vault without gaining this role.
    #[cfg(target_os = "linux")]
    desktop: bool,
    paired_at: Instant,
    token: Zeroizing<String>,
    // Cookies cross ports. Only the origin that redeemed the one-use code
    // receives this second, independently generated session credential.
    origin_proof: Zeroizing<String>,
    // A replacement browser must unlock for itself, even if another owner
    // session has already reopened the same vault.
    vault_generation: Option<u64>,
    // Dropped when this browser is disconnected. Existing requests stop then.
    lifetime: watch::Sender<()>,
    // Only authenticated event streams in this lock generation hold clones.
    event_streams: Arc<()>,
}

impl PairedBrowser {
    fn live_in(&self, generation: u64) -> bool {
        self.vault_generation == Some(generation) && Arc::strong_count(&self.event_streams) > 1
    }
}

#[derive(Serialize)]
struct BrowserSessionSummary {
    id: String,
    paired_for_seconds: u64,
    live: bool,
    vault_access: bool,
}

#[derive(serde::Deserialize)]
struct RevokeBrowserSession {
    id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserHandoff {
    old_id: String,
    keep_id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeOtherBrowsers {
    keep_id: String,
}

fn valid_session_id(id: &str) -> bool {
    id.len() == UI_SESSION_ID_HEX_LEN && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

impl UiPairingState {
    fn live_session(&self, id: &str, generation: u64) -> bool {
        self.sessions
            .iter()
            .any(|session| session.id.eq_ignore_ascii_case(id) && session.live_in(generation))
    }

    fn pending_code_counts(&self) -> (usize, usize) {
        let now = Instant::now();
        let manual = self
            .pending
            .as_ref()
            .is_some_and(|ticket| ticket.expiry > now);
        let desktop = self
            .desktop
            .as_ref()
            .is_some_and(|(_, expiry, _)| *expiry > now);
        (usize::from(manual), usize::from(desktop))
    }

    fn cancel_tickets(&mut self) -> usize {
        let (manual, desktop) = self.pending_code_counts();
        self.pending = None;
        self.desktop = None;
        manual + desktop
    }

    fn session_index(&self, candidate: &[u8]) -> Option<usize> {
        self.sessions
            .iter()
            .position(|session| matches_ui_token(candidate, session.token.as_bytes()))
    }
}

impl Default for UiPairing {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            revoked: watch::channel(()).0,
            activation: tokio::sync::RwLock::new(()),
        }
    }
}

fn random_ui_token() -> Result<Zeroizing<String>> {
    let mut random = Zeroizing::new([0u8; UI_CODE_HEX_LEN / 2]);
    getrandom::getrandom(&mut *random).map_err(|_| DaemonError::Io)?;
    Ok(Zeroizing::new(hex::encode(&random[..])))
}

fn matches_ui_token(candidate: &[u8], expected: &[u8]) -> bool {
    candidate.len() == expected.len() && bool::from(candidate.ct_eq(expected))
}

// Firefox Snap has a private /tmp. Its per-user common directory is visible
// on both sides of the sandbox, including between snap revisions.
#[cfg(target_os = "linux")]
pub(crate) fn firefox_snap_directory(home: &std::path::Path) -> Result<std::path::PathBuf> {
    use std::fs::{DirBuilder, symlink_metadata};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    use std::path::Component;

    let uid = rustix::process::geteuid().as_raw();
    if !home.is_absolute()
        || home.parent().is_none()
        || home.components().any(|part| part == Component::ParentDir)
    {
        return Err(DaemonError::Io);
    }
    // Check parents before descending. Never follow a symlink or allow
    // another user to replace a directory in the browser's file URL.
    for ancestor in home.ancestors().collect::<Vec<_>>().into_iter().rev() {
        let info = symlink_metadata(ancestor)?;
        let trusted_parent = ancestor != home && info.uid() == 0;
        if !info.is_dir()
            || (info.uid() != uid && !trusted_parent)
            || (info.mode() & 0o022 != 0 && !(trusted_parent && info.mode() & 0o1000 != 0))
        {
            return Err(DaemonError::Io);
        }
    }
    let mut directory = home.to_owned();
    for part in ["snap", "firefox", "common", ".wobbegong-launch"] {
        directory.push(part);
        if let Err(error) = DirBuilder::new().mode(0o700).create(&directory)
            && error.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(DaemonError::Io);
        }
        let info = symlink_metadata(&directory)?;
        if !info.is_dir() || info.uid() != uid || info.mode() & 0o022 != 0 {
            return Err(DaemonError::Io);
        }
        if part == ".wobbegong-launch" && info.mode() & 0o077 != 0 {
            return Err(DaemonError::Io);
        }
    }
    Ok(directory)
}

impl UiPairing {
    // Only the desktop launcher can request this handoff. Keep the ticket
    // out of process arguments, URL history, referrers and the manual code slot.
    #[cfg(target_os = "linux")]
    pub(crate) fn desktop_launch(
        self: &Arc<Self>,
        addr: SocketAddr,
        directory: &std::path::Path,
    ) -> Result<String> {
        use std::io::Write as _;
        let _access = self
            .activation
            .try_read()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        let code = random_ui_token()?;
        let mut file = tempfile::Builder::new()
            .prefix("wbg-")
            .suffix(".html")
            .tempfile_in(directory)
            .map_err(|_| DaemonError::Io)?;
        let url = reqwest::Url::from_file_path(file.path()).map_err(|()| DaemonError::Io)?;
        // The private file cannot access the loopback origin's saved theme.
        // Keep its brief, automatic submission dark. A delayed manual fallback
        // follows the system. Never fetch assets from this privileged file.
        write!(file, r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="dark"><title>Opening Wobbegong</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>
html{{background:#080b10;color:#f1f5f9;font:14px system-ui,sans-serif}}
body{{margin:0;min-height:100vh;display:grid;place-content:center;text-align:center}}
a{{color:inherit}}form{{display:none}}
@media(prefers-color-scheme:light){{html{{animation:daylight 0s 1s forwards}}}}
@keyframes daylight{{to{{background:#edf3f8;color:#142438;color-scheme:light}}}}
</style>
<form method="post" autocomplete="off" action="http://{addr}/desktop-pair"><input type="hidden" name="code" value="{}"></form>
<script>document.forms[0].submit()</script>
<main><h1>Opening Wobbegong</h1><a href="http://{addr}/">Open Wobbegong manually</a></main></html>"#, code.as_str()).map_err(|_| DaemonError::Io)?;
        let lifetime = Duration::from_secs(45);
        let expiry = Instant::now() + lifetime;
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .desktop = Some((code, expiry, file));
        let pairing = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(lifetime).await;
            let mut state = pairing.state.lock().unwrap_or_else(PoisonError::into_inner);
            if state
                .desktop
                .as_ref()
                .is_some_and(|(_, deadline, _)| *deadline == expiry)
            {
                state.desktop = None;
            }
        });
        Ok(url.into())
    }

    pub(crate) fn issue(&self) -> Result<Zeroizing<String>> {
        let _access = self
            .activation
            .try_read()
            .map_err(|_| DaemonError::LocalRequestBusy)?;
        self.issue_guarded(false)
    }

    // The caller holds the activation guard until the ticket is installed.
    fn issue_guarded(&self, require_unlock: bool) -> Result<Zeroizing<String>> {
        let code = random_ui_token()?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.pending = Some(ManualTicket {
            code: code.clone(),
            expiry: Instant::now() + UI_CODE_LIFETIME,
            require_unlock,
        });
        Ok(code)
    }

    fn cancel_code(&self) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .pending
            .take()
            .is_some_and(|ticket| Instant::now() < ticket.expiry)
    }

    fn redeem(
        &self,
        code: &[u8],
        previous: Option<&str>,
        vault_generation: u64,
        desktop: bool,
    ) -> Result<Option<(Zeroizing<String>, Zeroizing<String>)>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = if desktop {
            state
                .desktop
                .as_ref()
                .map(|(secret, expiry, _)| (secret, expiry, false))
        } else {
            state
                .pending
                .as_ref()
                .map(|ticket| (&ticket.code, &ticket.expiry, ticket.require_unlock))
        };
        let Some((expected, expiry, require_unlock)) = ticket else {
            return Ok(None);
        };
        if Instant::now() >= *expiry || !matches_ui_token(code, expected.as_bytes()) {
            return Ok(None);
        }
        let replace = previous.and_then(|token| state.session_index(token.as_bytes()));
        if replace.is_none() && state.sessions.len() >= MAX_PAIRED_BROWSERS {
            return Err(DaemonError::Conflict("too many paired browsers".into()));
        }
        let token = random_ui_token()?;
        let origin_proof = random_ui_token()?;
        let mut id_bytes = [0u8; UI_SESSION_ID_HEX_LEN / 2];
        getrandom::getrandom(&mut id_bytes).map_err(|_| DaemonError::Io)?;
        let id = hex::encode(id_bytes);
        if state.sessions.iter().any(|session| session.id == id) {
            return Err(DaemonError::Io);
        }
        if let Some(index) = replace {
            state.sessions.swap_remove(index);
        }
        state.sessions.push(PairedBrowser {
            id,
            #[cfg(target_os = "linux")]
            desktop,
            paired_at: Instant::now(),
            token: token.clone(),
            origin_proof: origin_proof.clone(),
            vault_generation: (!require_unlock).then_some(vault_generation),
            lifetime: watch::channel(()).0,
            event_streams: Arc::new(()),
        });
        if desktop {
            state.desktop = None;
        } else {
            state.pending = None;
        }
        Ok(Some((token, origin_proof)))
    }

    fn has_token(&self, candidate: &[u8]) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.session_index(candidate).is_some()
    }

    fn accepts_proof(&self, token: &[u8], proof: &[u8]) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.session_index(token).is_some_and(|index| {
            matches_ui_token(proof, state.sessions[index].origin_proof.as_bytes())
        })
    }

    #[cfg(target_os = "linux")]
    fn desktop_access(&self, token: &[u8], generation: u64) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.session_index(token).is_some_and(|index| {
            let session = &state.sessions[index];
            session.desktop && session.vault_generation == Some(generation)
        })
    }

    fn session_access(&self, candidate: &[u8]) -> Option<(watch::Receiver<()>, Option<u64>)> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let index = state.session_index(candidate)?;
        let session = &state.sessions[index];
        Some((session.lifetime.subscribe(), session.vault_generation))
    }

    fn grant_vault_access(&self, candidate: &[u8], vault_generation: u64) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = state.session_index(candidate) {
            let session = &mut state.sessions[index];
            if session.vault_generation < Some(vault_generation) {
                session.vault_generation = Some(vault_generation);
                session.event_streams = Arc::new(());
            }
        }
    }

    fn event_stream(&self, candidate: &[u8], generation: u64) -> Option<Weak<()>> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let session = &state.sessions[state.session_index(candidate)?];
        (session.vault_generation == Some(generation))
            .then(|| Arc::downgrade(&session.event_streams))
    }

    fn handoff(&self, request: BrowserHandoff, generation: u64) -> Result<()> {
        if !valid_session_id(&request.old_id)
            || !valid_session_id(&request.keep_id)
            || request.old_id.eq_ignore_ascii_case(&request.keep_id)
        {
            return Err(DaemonError::InvalidInput(
                "choose two distinct browser session IDs".into(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        // A remembered session can outlive a browser window. Require an
        // authenticated connection to the current open vault and do both
        // lookups under the same registry lock as the removal.
        let ready = state.live_session(&request.keep_id, generation);
        let old = state
            .sessions
            .iter()
            .position(|s| s.id.eq_ignore_ascii_case(&request.old_id));
        let Some(index) = old.filter(|_| ready) else {
            return Err(DaemonError::Conflict("browser handoff unavailable".into()));
        };
        state.sessions.swap_remove(index);
        Ok(())
    }

    fn session_id(&self, candidate: &[u8]) -> Option<String> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let index = state.session_index(candidate)?;
        Some(state.sessions[index].id.clone())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn idle_restart_guard(&self) -> Option<tokio::sync::RwLockWriteGuard<'_, ()>> {
        let guard = self.activation.try_write().ok()?;
        let state = self.state.try_lock().ok()?;
        (state.sessions.is_empty() && state.pending_code_counts() == (0, 0)).then_some(guard)
    }

    // Host diagnostics need no session identifiers and must leave both
    // the manual code and the desktop handoff untouched.
    fn pairing_status(&self, generation: u64) -> serde_json::Value {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        json!({
            "desktop_pending": state.desktop.as_ref().is_some_and(|(_, expiry, _)| Instant::now() < *expiry),
            "paired": !state.sessions.is_empty(),
            "live": state.sessions.iter().any(|s| s.live_in(generation)),
        })
    }

    fn list_sessions(&self, generation: u64, vault_unlocked: bool) -> serde_json::Value {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let (manual, desktop) = state.pending_code_counts();
        let mut sessions: Vec<_> = state.sessions.iter().collect();
        sessions.sort_unstable_by_key(|session| session.paired_at);
        let summaries: Vec<_> = sessions
            .into_iter()
            .map(|session| BrowserSessionSummary {
                id: session.id.clone(),
                paired_for_seconds: session.paired_at.elapsed().as_secs(),
                live: session.live_in(generation),
                // A browser with its cookie and origin proof can reconnect
                // without a current event stream until this generation ends.
                vault_access: vault_unlocked && session.vault_generation == Some(generation),
            })
            .collect();
        json!({
            "sessions": summaries,
            "vault_unlocked": vault_unlocked,
            "manual_codes_pending": manual,
            "desktop_codes_pending": desktop,
        })
    }

    fn revoke_session(&self, id: &str) -> Result<bool> {
        if !valid_session_id(id) {
            return Err(DaemonError::InvalidInput(
                "expected a 16-digit hexadecimal browser session ID".into(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = state
            .sessions
            .iter()
            .position(|session| session.id.eq_ignore_ascii_case(id))
        else {
            return Ok(false);
        };
        state.sessions.swap_remove(index);
        Ok(true)
    }

    fn disconnect(&self, candidate: &[u8]) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(index) = state.session_index(candidate) else {
            return false;
        };
        state.sessions.swap_remove(index);
        true
    }

    fn revoke_others(&self, keep_id: &str, generation: u64) -> Result<(usize, usize)> {
        if !valid_session_id(keep_id) {
            return Err(DaemonError::InvalidInput(
                "expected a 16-digit hexadecimal browser session ID".into(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.live_session(keep_id, generation) {
            return Err(DaemonError::Conflict("trusted browser unavailable".into()));
        }
        // Removing each session drops its lifetime sender. Broadcasting a global
        // revocation here would also interrupt the browser the owner kept.
        let removed = state.sessions.len() - 1;
        state
            .sessions
            .retain(|session| session.id.eq_ignore_ascii_case(keep_id));
        Ok((removed, state.cancel_tickets()))
    }

    fn revoke(&self) -> (usize, usize) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let sessions = state.sessions.len();
        let codes = state.cancel_tickets();
        state.sessions.clear();
        self.revoked.send_replace(());
        (sessions, codes)
    }
}

pub(crate) enum UiAccess {
    PrivateHeader(Zeroizing<String>),
    Pairing(Arc<UiPairing>),
}

struct ParsedHttpRequest {
    method: String,
    raw_target: String,
    headers: Vec<(String, String)>,
    body_length: BodyLength,
    body_prefix: Vec<u8>,
}

#[derive(Clone, Copy)]
enum BodyLength {
    Fixed(usize),
    Chunked,
}

impl BodyLength {
    fn from_headers(headers: &[(String, String)], version: &str) -> Result<Self> {
        let content_length = find_header(headers, "content-length");
        if let Some(encoding) = find_header(headers, "transfer-encoding") {
            if content_length.is_some()
                || version != "HTTP/1.1"
                || !encoding.eq_ignore_ascii_case("chunked")
            {
                return Err(DaemonError::InvalidInput(
                    "invalid request transfer encoding".into(),
                ));
            }
            return Ok(Self::Chunked);
        }
        let length = match content_length {
            Some(length) if length.bytes().all(|byte| byte.is_ascii_digit()) => length
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid Content-Length".into()))?,
            Some(_) => return Err(DaemonError::InvalidInput("invalid Content-Length".into())),
            None => 0,
        };
        if length > MAX_BODY_BYTES {
            return Err(DaemonError::PayloadTooLarge);
        }
        Ok(Self::Fixed(length))
    }

    fn admit(self, slots: &Semaphore) -> Result<Option<SemaphorePermit<'_>>> {
        if matches!(self, Self::Fixed(length) if length <= MAX_SMALL_BODY_BYTES) {
            return Ok(None);
        }
        slots
            .try_acquire()
            .map(Some)
            .map_err(|_| DaemonError::LocalRequestBusy)
    }
}

struct AcceptedBody<'a> {
    bytes: Zeroizing<Vec<u8>>,
    _large_body_slot: Option<SemaphorePermit<'a>>,
}

/// Binds the `127.0.0.1` loopback HTTP/1.1 IPC server, generates the 256-bit capability,
/// and spawns the connection accept loop.
pub(crate) async fn bind_and_serve_ipc(
    ipc_addr: SocketAddr,
    core: Arc<DaemonCore>,
    pairing: UiPairingSlot,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(DaemonIpcInfo, JoinHandle<()>)> {
    validate_loopback_ipc_addr(ipc_addr)?;
    let listener = TcpListener::bind(ipc_addr).await?;
    let bound_addr = listener.local_addr()?;
    validate_loopback_ipc_addr(bound_addr)?;

    let ipc_info = DaemonIpcInfo::generate(bound_addr)?;
    let shared_ipc = Arc::new(ipc_info.clone());

    let handle = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = listener.accept(), if connections.len() < MAX_LOCAL_CONNECTIONS => {
                    let Ok((stream, peer_addr)) = accepted else {
                        continue;
                    };
                    if validate_loopback_ipc_addr(peer_addr).is_err() {
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let conn_core = Arc::clone(&core);
                    let conn_ipc = Arc::clone(&shared_ipc);
                    let conn_pairing = Arc::clone(&pairing);
                    let conn_shutdown = shutdown_rx.clone();
                    connections.spawn(async move {
                        let _ = handle_ipc_connection(
                            stream, conn_core, conn_ipc, conn_pairing, conn_shutdown,
                        ).await;
                    });
                }
            }
        }
        close_connections(connections).await;
    });

    Ok((ipc_info, handle))
}

struct UiGatewayState {
    cookie_name: String,
    session_token: Option<Zeroizing<String>>,
    ipc_info: Arc<DaemonIpcInfo>,
    access: UiAccess,
    player: Option<YouTubePlayerGateway>,
}

impl UiGatewayState {
    fn generate(
        bound_port: u16,
        ipc_info: Arc<DaemonIpcInfo>,
        access: UiAccess,
        player: Option<YouTubePlayerGateway>,
    ) -> Result<Self> {
        let session_token = if matches!(access, UiAccess::Pairing(_)) {
            None
        } else {
            Some(random_ui_token()?)
        };
        Ok(Self {
            cookie_name: format!("wbg_ui_session_{bound_port}"),
            session_token,
            ipc_info,
            access,
            player,
        })
    }

    fn is_authorized_api_request(&self, headers: &[(String, String)]) -> bool {
        if find_header(headers, "origin").is_some() && browser_loopback_port(headers).is_none() {
            return false;
        }
        if !matches!(self.access, UiAccess::Pairing(_))
            && let Some(direct_cap) = find_header(headers, "x-wbg-capability")
        {
            return self.ipc_info.verify_capability(direct_cap);
        }
        let Some(csrf_flag) = find_header(headers, "x-wbg-ui-request") else {
            return false;
        };
        if csrf_flag.trim() != "1" {
            return false;
        }
        self.has_browser_access(headers)
    }

    fn is_authorized_video_request(&self, headers: &[(String, String)]) -> bool {
        browser_loopback_port(headers).is_some()
            && find_header(headers, "sec-fetch-site") == Some("same-origin")
            && (find_header(headers, "sec-fetch-dest") == Some("video")
                || (matches!(self.access, UiAccess::Pairing(_))
                    && find_header(headers, "sec-fetch-dest") == Some("empty")
                    && find_header(headers, "x-wbg-ui-request") == Some("1")))
            && self.has_browser_access(headers)
    }

    fn has_browser_access(&self, headers: &[(String, String)]) -> bool {
        match &self.access {
            UiAccess::Pairing(pairing) => self
                .browser_cookie(headers)
                .zip(find_header(headers, "x-wbg-ui-session"))
                .is_some_and(|(token, proof)| {
                    pairing.accepts_proof(token.as_bytes(), proof.as_bytes())
                }),
            UiAccess::PrivateHeader(_) => self.has_session_cookie(headers),
        }
    }

    fn can_load_index(&self, headers: &[(String, String)]) -> bool {
        match &self.access {
            UiAccess::PrivateHeader(expected) => {
                self.has_session_cookie(headers)
                    || find_header(headers, "x-wbg-ui-bootstrap").is_some_and(|candidate| {
                        bool::from(candidate.as_bytes().ct_eq(expected.as_bytes()))
                    })
            }
            UiAccess::Pairing(_) => self.has_session_cookie(headers),
        }
    }

    fn session_cookie(&self, token: &str) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict",
            self.cookie_name, token
        ))
    }

    fn has_session_cookie(&self, headers: &[(String, String)]) -> bool {
        self.browser_cookie(headers)
            .is_some_and(|candidate| match &self.access {
                UiAccess::Pairing(pairing) => pairing.has_token(candidate.as_bytes()),
                _ => self
                    .session_token
                    .as_ref()
                    .is_some_and(|token| matches_ui_token(candidate.as_bytes(), token.as_bytes())),
            })
    }

    fn browser_cookie<'a>(&self, headers: &'a [(String, String)]) -> Option<&'a str> {
        extract_cookie_value(find_header(headers, "cookie")?, &self.cookie_name)
    }
}

struct YouTubePlayerGateway {
    app_port: u16,
    player_port: u16,
    app_index: String,
    app_csp: String,
    player_index: String,
    player_csp: String,
}

impl YouTubePlayerGateway {
    async fn bind(app_port: u16) -> Result<(TcpListener, Self)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let player_port = listener.local_addr()?.port();
        let app_origin = format!("http://{LOOPBACK_HOST}:{app_port}");
        let player_origin = format!("http://{LOOPBACK_HOST}:{player_port}");
        let mut proof = [0u8; 32];
        getrandom::getrandom(&mut proof).map_err(|_| DaemonError::Io)?;
        let proof = hex::encode(proof);
        let app_index = UI_INDEX_HTML.replacen(
            "<!-- WBG_YOUTUBE_PLAYER -->",
            &format!(
                "<meta name=\"wbg-youtube-origin\" content=\"{player_origin}\">\n\
                 <meta name=\"wbg-youtube-proof\" content=\"{proof}\">"
            ),
            1,
        );
        let player_index = PLAYER_HTML
            .replace("{{APP_ORIGIN}}", &app_origin)
            .replace("{{PLAYER_PROOF}}", &proof);
        let app_csp = format!("{STRICT_UI_CSP}; frame-src {player_origin}");
        let player_csp = format!(
            "default-src 'none'; script-src 'self' https://www.youtube.com/iframe_api https://www.youtube.com/s/player/; \
             style-src 'unsafe-inline'; frame-src https://www.youtube-nocookie.com; base-uri 'none'; \
             form-action 'none'; frame-ancestors {app_origin}"
        );
        Ok((
            listener,
            Self {
                app_port,
                player_port,
                app_index,
                app_csp,
                player_index,
                player_csp,
            },
        ))
    }

    async fn serve(&self, mut stream: TcpStream) -> Result<()> {
        let Ok(Ok(Some(request))) =
            tokio::time::timeout(HEADER_READ_TIMEOUT, read_http_headers(&mut stream)).await
        else {
            return Ok(());
        };
        if !matches!(request.method.as_str(), "GET" | "HEAD")
            || browser_loopback_port(&request.headers) != Some(self.player_port)
        {
            return Ok(());
        }
        let (status, mime, payload) = match request.raw_target.as_str() {
            "/" => (
                (200, "OK"),
                "text/html; charset=utf-8",
                self.player_index.as_bytes(),
            ),
            "/player.js" => (
                (200, "OK"),
                "application/javascript; charset=utf-8",
                PLAYER_JS.as_bytes(),
            ),
            _ => (
                (404, "Not Found"),
                "text/plain; charset=utf-8",
                b"Not found".as_slice(),
            ),
        };
        write_ui_static_response(
            &mut stream,
            status,
            mime,
            payload,
            None,
            request.method == "HEAD",
            (&self.player_csp, "strict-origin-when-cross-origin"),
        )
        .await
    }
}

async fn accept_player_connection(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

// A loopback tunnel can remap the browser port without changing the HTTP authority.
fn browser_loopback_port(headers: &[(String, String)]) -> Option<u16> {
    let port = find_header(headers, "host").and_then(loopback_authority_port)?;
    find_header(headers, "origin")
        .is_none_or(|origin| {
            origin
                .trim()
                .strip_prefix("http://")
                .and_then(loopback_authority_port)
                == Some(port)
        })
        .then_some(port)
}

fn loopback_authority_port(authority: &str) -> Option<u16> {
    let authority = authority.trim();
    if authority == LOOPBACK_HOST {
        return Some(80);
    }
    let (host, port) = authority.split_once(':')?;
    if host != LOOPBACK_HOST
        || port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    port.parse::<u16>().ok().filter(|port| *port != 0)
}

fn extract_cookie_value<'a>(raw_cookie: &'a str, target_name: &str) -> Option<&'a str> {
    for pair in raw_cookie.split(';') {
        let Some((name, val)) = pair.trim().split_once('=') else {
            continue;
        };
        if name.trim() == target_name {
            return Some(val.trim().trim_matches('"'));
        }
    }
    None
}

/// Binds an embedded `127.0.0.1` desktop UI gateway serving compiled-in static UI assets
/// and browser routes protected by a session cookie, per-origin proof and CSRF header
/// directly against [`DaemonCore`].
pub(crate) async fn bind_and_serve_ui_gateway(
    ui_addr: SocketAddr,
    core: Arc<DaemonCore>,
    ipc_info: Arc<DaemonIpcInfo>,
    access: UiAccess,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(SocketAddr, JoinHandle<()>)> {
    validate_loopback_ipc_addr(ui_addr)?;
    let listener = TcpListener::bind(ui_addr).await?;
    let bound_addr = listener.local_addr()?;
    validate_loopback_ipc_addr(bound_addr)?;

    let (player_listener, player) = if !cfg!(target_os = "android")
        && !matches!(access, UiAccess::PrivateHeader(_))
        && let Ok((listener, player)) = YouTubePlayerGateway::bind(bound_addr.port()).await
    {
        (Some(listener), Some(player))
    } else {
        (None, None)
    };
    let state = Arc::new(UiGatewayState::generate(
        bound_addr.port(),
        ipc_info,
        access,
        player,
    )?);

    let handle = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = connections.join_next(), if !connections.is_empty() => {}
                accepted = accept_player_connection(player_listener.as_ref()),
                    if connections.len() < MAX_LOCAL_CONNECTIONS => {
                    if let Ok((stream, peer_addr)) = accepted
                        && validate_loopback_ipc_addr(peer_addr).is_ok()
                    {
                        let state = Arc::clone(&state);
                        connections.spawn(async move {
                            if let Some(player) = &state.player {
                                let _ = player.serve(stream).await;
                            }
                        });
                    }
                }
                accepted = listener.accept(), if connections.len() < MAX_LOCAL_CONNECTIONS => {
                    let Ok((stream, peer_addr)) = accepted else {
                        continue;
                    };
                    if validate_loopback_ipc_addr(peer_addr).is_err() {
                        drop(stream);
                        continue;
                    }
                    let _ = stream.set_nodelay(true);
                    let conn_core = Arc::clone(&core);
                    let conn_state = Arc::clone(&state);
                    let conn_shutdown = shutdown_rx.clone();
                    let revocations = match &conn_state.access {
                        UiAccess::Pairing(pairing) => Some(pairing.revoked.subscribe()),
                        _ => None,
                    };
                    connections.spawn(async move {
                        let request = handle_ui_gateway_connection(
                            stream,
                            conn_core,
                            conn_state,
                            conn_shutdown,
                        );
                        if let Some(mut revocations) = revocations {
                            tokio::select! {
                                biased;
                                _ = revocations.changed() => {}
                                _ = request => {}
                            }
                        } else {
                            let _ = request.await;
                        }
                    });
                }
            }
        }
        close_connections(connections).await;
    });

    Ok((bound_addr, handle))
}

async fn close_connections(mut connections: JoinSet<()>) {
    // Give event streams time to finish and cancel unfinished requests after that.
    let drained = tokio::time::timeout(SHUTDOWN_CONNECTION_GRACE, async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.shutdown().await;
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_ui_gateway_connection(
    mut stream: TcpStream,
    core: Arc<DaemonCore>,
    state: Arc<UiGatewayState>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let parsed =
        match tokio::time::timeout(HEADER_READ_TIMEOUT, read_http_headers(&mut stream)).await {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(err)) => {
                let _ = write_ui_error_response(&mut stream, &err).await;
                return Ok(());
            }
        };

    if let Some(host_val) = find_header(&parsed.headers, "host")
        && loopback_authority_port(host_val).is_none()
    {
        let _ = write_ui_json_response(
            &mut stream,
            403,
            "Forbidden",
            &json!({ "error": "invalid_host_header" }),
        )
        .await;
        return Ok(());
    }

    if contains_forbidden_query(&parsed.raw_target) {
        let _ = write_ui_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "error": "unauthorized" }),
        )
        .await;
        return Ok(());
    }

    let segments = match split_and_decode_path(&parsed.raw_target) {
        Ok(segs) => segs,
        Err(err) => {
            let _ = write_ui_error_response(&mut stream, &err).await;
            return Ok(());
        }
    };

    let desktop = segments.iter().map(String::as_str).eq(["desktop-pair"]);
    if parsed.method == "POST"
        && (desktop || segments.iter().map(String::as_str).eq(["pair"]))
        && let UiAccess::Pairing(pairing) = &state.access
    {
        let generation = *core.subscribe_vault_locks().borrow();
        return redeem_browser_code(&mut stream, &state, pairing, parsed, generation, desktop)
            .await;
    }
    if parsed.method == "DELETE"
        && segments
            .iter()
            .map(String::as_str)
            .eq(BROWSER_DISCONNECT_ROUTE)
        && let UiAccess::Pairing(pairing) = &state.access
    {
        return disconnect_browser(&mut stream, &state, pairing, &parsed).await;
    }
    let access = if let UiAccess::Pairing(pairing) = &state.access {
        state
            .browser_cookie(&parsed.headers)
            .and_then(|token| pairing.session_access(token.as_bytes()))
    } else {
        None
    };
    if let Some((mut lifetime, generation)) = access {
        let path: Vec<_> = segments.iter().map(String::as_str).collect();
        let vault_access = requires_paired_vault_access(&state, &parsed, &path);
        let mut vault_locks = core.subscribe_vault_locks();
        // A replacement starts with no grant. Only discovery and passphrase
        // unlock are available until this exact browser proves access.
        if generation.is_none()
            && path.first() == Some(&"api")
            && !matches!(
                (parsed.method.as_str(), path.as_slice()),
                ("GET", ["api", "v1", "status"]) | ("POST", ["api", "v1", "account", "unlock"])
            )
            || (vault_access && generation != Some(*vault_locks.borrow_and_update()))
        {
            return write_ui_error_response(&mut stream, &DaemonError::VaultLocked).await;
        }
        // Event streams send a final lock notice before closing. Other vault reads
        // stop even if they are waiting on a body, the daemon, or a response write.
        let cancel_on_lock = vault_access && path.as_slice() != ["api", "v1", "events"];
        let request = serve_ui_gateway_request(
            &mut stream,
            &core,
            &state,
            &segments,
            parsed,
            shutdown_rx,
            generation,
        );
        tokio::select! {
            biased;
            _ = lifetime.changed() => Ok(()),
            _ = vault_locks.changed(), if cancel_on_lock => Ok(()),
            result = request => result,
        }
    } else {
        serve_ui_gateway_request(
            &mut stream,
            &core,
            &state,
            &segments,
            parsed,
            shutdown_rx,
            None,
        )
        .await
    }
}

fn requires_paired_vault_access(
    state: &UiGatewayState,
    request: &ParsedHttpRequest,
    path: &[&str],
) -> bool {
    match (request.method.as_str(), path) {
        ("GET" | "HEAD", ["media", "video", ..]) => {
            state.is_authorized_video_request(&request.headers)
        }
        ("GET", ["api", "v1", "status"])
        | ("POST", ["api", "v1", "account", "create" | "unlock" | "lock"])
        | (_, ["api", "v1", "host" | "ui", ..]) => false,
        (_, ["api", ..]) => state.is_authorized_api_request(&request.headers),
        _ => false,
    }
}

async fn serve_ui_gateway_request(
    stream: &mut TcpStream,
    core: &Arc<DaemonCore>,
    state: &UiGatewayState,
    segments: &[String],
    parsed: ParsedHttpRequest,
    shutdown_rx: watch::Receiver<bool>,
    paired_generation: Option<u64>,
) -> Result<()> {
    let seg_refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    if parsed.method == "GET" || parsed.method == "HEAD" {
        let head_only = parsed.method == "HEAD";
        match seg_refs.as_slice() {
            ["pair"] if matches!(state.access, UiAccess::Pairing(_)) => {
                return write_pairing_page(stream, head_only, pairing_text(&parsed.headers), None)
                    .await;
            }
            ["video-session.js"] if matches!(state.access, UiAccess::Pairing(_)) => {
                return write_ui_static_response(
                    stream,
                    (200, "OK"),
                    "application/javascript; charset=utf-8",
                    VIDEO_SESSION_JS.as_bytes(),
                    None,
                    head_only,
                    (STRICT_UI_CSP, "no-referrer"),
                )
                .await;
            }
            ["media", "image", ..]
                if !head_only
                    && core.config.mobile_media_controls
                    && matches!(state.access, UiAccess::PrivateHeader(_)) =>
            {
                return serve_android_image(stream, core, state, &parsed, &seg_refs).await;
            }
            ["media", "video", message_id, index]
            | ["media", "video", message_id, index, "local"] => {
                if !state.is_authorized_video_request(&parsed.headers) {
                    return write_ui_error_response(stream, &DaemonError::Unauthorized).await;
                }
                return serve_video(
                    stream,
                    core,
                    message_id,
                    index,
                    find_header(&parsed.headers, "range"),
                    head_only,
                    seg_refs.len() == 5,
                )
                .await;
            }
            [] | ["index.html"] => {
                if !state.can_load_index(&parsed.headers) {
                    if matches!(state.access, UiAccess::Pairing(_)) {
                        return write_pairing_page(
                            stream,
                            head_only,
                            pairing_text(&parsed.headers),
                            None,
                        )
                        .await;
                    }
                    return write_ui_json_response(
                        stream,
                        401,
                        "Unauthorized",
                        &json!({ "error": "unauthorized" }),
                    )
                    .await;
                }
                let cookie_hdr = state
                    .session_token
                    .as_ref()
                    .map(|token| state.session_cookie(token));
                let (index, csp) = state
                    .player
                    .as_ref()
                    .filter(|player| {
                        browser_loopback_port(&parsed.headers) == Some(player.app_port)
                    })
                    .map_or((UI_INDEX_HTML, STRICT_UI_CSP), |player| {
                        (player.app_index.as_str(), player.app_csp.as_str())
                    });
                let phone = (core.config.mobile_media_controls
                    && matches!(state.access, UiAccess::PrivateHeader(_)))
                .then(|| crate::mobile_display::index(&core.config.data_dir, index));
                let index = phone.as_deref().unwrap_or(index);
                return write_ui_static_response(
                    stream,
                    (200, "OK"),
                    "text/html; charset=utf-8",
                    index.as_bytes(),
                    cookie_hdr.as_ref().map(|cookie| cookie.as_str()),
                    head_only,
                    (csp, "no-referrer"),
                )
                .await;
            }
            ["styles.css"] => {
                return write_ui_static_response(
                    stream,
                    (200, "OK"),
                    "text/css; charset=utf-8",
                    UI_STYLES_CSS.as_bytes(),
                    None,
                    head_only,
                    (STRICT_UI_CSP, "no-referrer"),
                )
                .await;
            }
            ["theme.js" | "app.js"] => {
                let script = if seg_refs[0] == "theme.js" {
                    UI_THEME_JS
                } else {
                    UI_APP_JS
                };
                return write_ui_static_response(
                    stream,
                    (200, "OK"),
                    "application/javascript; charset=utf-8",
                    script.as_bytes(),
                    None,
                    head_only,
                    (STRICT_UI_CSP, "no-referrer"),
                )
                .await;
            }
            ["gif-doggie.gif" | "gif-coffee.gif" | "gif-sprinting.gif"] => {
                let bytes: &[u8] = match seg_refs[0] {
                    "gif-doggie.gif" => {
                        include_bytes!("../../../clients/wobbegong-secure/ui/gif-doggie.gif")
                    }
                    "gif-coffee.gif" => {
                        include_bytes!("../../../clients/wobbegong-secure/ui/gif-coffee.gif")
                    }
                    _ => include_bytes!("../../../clients/wobbegong-secure/ui/gif-sprinting.gif"),
                };
                return write_ui_static_response(
                    stream,
                    (200, "OK"),
                    "image/gif",
                    bytes,
                    None,
                    head_only,
                    (STRICT_UI_CSP, "no-referrer"),
                )
                .await;
            }
            ["favicon.ico"] => {
                return write_ui_static_response(
                    stream,
                    (204, "No Content"),
                    "text/plain; charset=utf-8",
                    &[],
                    None,
                    true,
                    (STRICT_UI_CSP, "no-referrer"),
                )
                .await;
            }
            _ => {}
        }
    }

    if seg_refs.first().copied() != Some("api") {
        return write_ui_json_response(stream, 404, "Not Found", &json!({ "error": "not_found" }))
            .await;
    }

    if !state.is_authorized_api_request(&parsed.headers) {
        let error = if matches!(state.access, UiAccess::Pairing(_))
            && !state.has_browser_access(&parsed.headers)
        {
            "browser_access_required"
        } else {
            "unauthorized"
        };
        return write_ui_json_response(stream, 401, "Unauthorized", &json!({ "error": error }))
            .await;
    }

    // The native GIF action sends a short JSON string with a known size.
    #[cfg(target_os = "linux")]
    if parsed.method == "POST"
        && seg_refs.as_slice() == ["api", "v1", "desktop", "gif"]
        && !matches!(parsed.body_length, BodyLength::Fixed(0..=1024))
    {
        return write_ui_error_response(stream, &DaemonError::PayloadTooLarge).await;
    }
    let body = match receive_api_body(
        stream,
        &parsed.headers,
        parsed.body_length,
        parsed.body_prefix,
        &core.local_large_body_slots,
    )
    .await
    {
        Ok(body) => body,
        Err(error) => return write_ui_error_response(stream, &error).await,
    };

    if (parsed.method == "POST" || parsed.method == "GET")
        && seg_refs.as_slice() == ["api", "v1", "events"]
    {
        drop(body);
        let registration = match (&state.access, paired_generation) {
            (UiAccess::Pairing(pairing), Some(generation)) => state
                .browser_cookie(&parsed.headers)
                .and_then(|token| pairing.event_stream(token.as_bytes(), generation)),
            _ => None,
        };
        return stream_ndjson_events(stream, core, shutdown_rx, paired_generation, registration)
            .await;
    }

    let _response_slot = match reserve_buffered_response(core, &parsed.method, &seg_refs).await {
        Ok(slot) => slot,
        Err(error) => {
            drop(body);
            return write_ui_error_response(stream, &error).await;
        }
    };
    // Cancellation of the connection alone cannot stop an unlock already
    // being polled. A queued activation must reauthenticate after lockdown.
    let activation = if let UiAccess::Pairing(pairing) = &state.access
        && parsed.method == "POST"
        && matches!(
            seg_refs.as_slice(),
            ["api", "v1", "account", "create" | "unlock"]
        ) {
        let guard = pairing.activation.read().await;
        if !state.has_browser_access(&parsed.headers) {
            drop(guard);
            return write_ui_json_response(
                stream,
                401,
                "Unauthorized",
                &json!({ "error": "browser_access_required" }),
            )
            .await;
        }
        Some(guard)
    } else {
        None
    };
    // API authorization already checked the origin proof and CSRF header.
    // Recheck the exact session after the body read, including replacements.
    #[cfg(target_os = "linux")]
    let desktop = match (&state.access, paired_generation) {
        (UiAccess::Pairing(pairing), Some(generation)) if !core.config.mobile_media_controls => {
            state
                .browser_cookie(&parsed.headers)
                .filter(|cookie| pairing.desktop_access(cookie.as_bytes(), generation))
                .map(|_| generation)
        }
        _ => None,
    };
    #[cfg(target_os = "linux")]
    if parsed.method == "POST"
        && let ["api", "v1", "desktop", kind @ ("video" | "gif")] = seg_refs.as_slice()
    {
        if desktop.is_none() || !core.desktop_video_allowed() {
            return write_ui_error_response(stream, &DaemonError::NotFound("desktop media".into()))
                .await;
        }
        return serve_desktop_media(stream, core, kind, &body.bytes).await;
    }
    // Only a native, privately bootstrapped phone session may change device
    // preferences or exchange offline codes. Keep both out of shared routes.
    let mobile = core.config.mobile_media_controls
        && matches!(state.access, UiAccess::PrivateHeader(_))
        && state.has_session_cookie(&parsed.headers)
        && find_header(&parsed.headers, "x-wbg-ui-request") == Some("1");
    let mut response = match (mobile, parsed.method.as_str(), seg_refs.as_slice()) {
        // A paired remote browser must never launch a program on the host.
        #[cfg(target_os = "linux")]
        (false, "POST", ["api", "v1", "desktop", "open-browser"]) => match desktop {
            Some(generation) if body.bytes.len() <= 4096 => {
                #[derive(serde::Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Visit {
                    url: String,
                }
                match parse_json_body::<Visit>(&body.bytes) {
                    Ok(visit) => core.open_browser_link(generation, &visit.url).await,
                    Err(error) => Err(error),
                }
            }
            _ => Err(DaemonError::NotFound("desktop browser".into())),
        },
        // Only the native desktop's own paired session can offer a terminal.
        // A remote browser, phone or regular API client gets no launch route.
        #[cfg(target_os = "linux")]
        (false, "POST", ["api", "v1", "updates", "check"])
            if desktop.is_some() && crate::linux_updates::empty_request(&body.bytes) =>
        {
            core.check_linux_update(desktop, true).await
        }
        #[cfg(target_os = "linux")]
        (false, "POST", ["api", "v1", "desktop", "update"]) => match desktop {
            Some(generation) if crate::linux_updates::empty_request(&body.bytes) => {
                core.open_update_terminal(generation).await
            }
            _ => Err(DaemonError::NotFound("desktop update".into())),
        },
        #[cfg(target_os = "linux")]
        (false, "POST", ["api", "v1", "desktop", "resume-inboxes"]) => match desktop {
            Some(generation) => core.resume_inboxes(&body.bytes, Some(generation)).await,
            None => Err(DaemonError::NotFound("device inbox".into())),
        },
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (true, "POST", ["api", "v1", "android", "resume-inboxes"]) => {
            core.resume_inboxes(&body.bytes, None).await
        }
        #[cfg(feature = "android-inbox-lab")]
        (true, "POST", ["api", "v1", "android", "lab-router"]) if &body.bytes[..] == b"{}" => {
            core.android_lab_invitation().await
        }
        #[cfg(feature = "android-inbox-lab")]
        (true, "POST", ["api", "v1", "android", "finish-link"]) => {
            core.mobile_finish_link(&body.bytes).await
        }
        #[cfg(target_os = "linux")]
        (false, "POST", ["api", "v1", "desktop", "device-inbox"]) => match desktop {
            Some(generation) => core.desktop_inbox(&body.bytes, generation).await,
            None => Err(DaemonError::NotFound("device inbox".into())),
        },
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (true, "POST", ["api", "v1", "android", "device-text"]) => {
            core.mobile_device_text(&body.bytes).await
        }
        (true, "POST", ["api", "v1", "android", "display-settings"]) => {
            if body.bytes.len() > 1024 {
                Err(DaemonError::InvalidInput("invalid display settings".into()))
            } else {
                match parse_json_body(&body.bytes) {
                    Ok(change) => crate::mobile_display::save(&core.config.data_dir, change)
                        .await
                        .map(|()| json!({"ok": true})),
                    Err(error) => Err(error),
                }
            }
        }
        (true, "POST", ["api", "v1", "android", "media-limit"]) => {
            match parse_json_body(&body.bytes) {
                Ok(change) => core
                    .save_mobile_limit(change)
                    .await
                    .map(|()| json!({"ok": true})),
                Err(error) => Err(error),
            }
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        (
            true,
            "POST",
            [
                "api",
                "v1",
                "android",
                "dm-file",
                action @ ("export" | "import"),
            ],
        ) => core.dm_file_request(action, &body.bytes, true).await,
        _ => {
            dispatch_json_route(
                core,
                &parsed.method,
                segments,
                &body.bytes,
                paired_generation,
            )
            .await
        }
    };
    drop(activation);
    drop(body);
    #[cfg(target_os = "linux")]
    if desktop.is_some()
        && parsed.method == "GET"
        && seg_refs.as_slice() == ["api", "v1", "status"]
        && let Ok(status) = &mut response
        && status["unlocked"] == true
    {
        status["desktop_open_browser"] = json!(true);
        if core.desktop_video_allowed() {
            status["desktop_gif_download"] = json!(true);
            if crate::youtube::downloader().is_some() {
                status["desktop_video_download"] = json!(true);
            }
        }
        if crate::linux_updates::desktop_terminal().is_some() {
            status["desktop_update_terminal"] = json!(true);
        }
    }
    #[cfg(target_os = "linux")]
    if parsed.method == "GET"
        && seg_refs.as_slice() == ["api", "v1", "status"]
        && let Some(generation) = desktop
        && let Ok(status) = &mut response
        && let Some(mode) = core.desktop_inbox_mode(generation).await
    {
        status["desktop_inbox_mode"] = json!(mode);
        if mode == "desktop_account" && cfg!(feature = "experimental-remote") {
            // The picker may show private IPv4 addresses on this build.
            // Every submitted address still goes through network::device_relay.
            status["desktop_inbox_lan"] = json!(true);
        }
        if mode == "desktop_link" && core.config.saved_link_present() {
            status["saved_link_present"] = json!(true);
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if mobile
        && parsed.method == "GET"
        && seg_refs.as_slice() == ["api", "v1", "status"]
        && let Ok(status) = &mut response
        && let Some(mode) = core.mobile_device_text_mode().await
    {
        status["device_text_mode"] = json!(mode);
        if mode == "setup" && core.config.saved_link_present() {
            status["saved_link_present"] = json!(true);
        }
    }
    if mobile
        && parsed.method == "GET"
        && seg_refs.as_slice() == ["api", "v1", "status"]
        && let Ok(status) = &mut response
        && status["unlocked"] == true
        && let Some(storage) = status
            .get_mut("media_storage")
            .and_then(serde_json::Value::as_object_mut)
    {
        storage.insert(
            "mobile_transfers".into(),
            json!(if core.optional_media_ready() {
                "ready"
            } else {
                "paused"
            }),
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if core.mobile_dm_codes_enabled().await {
            status["offline_dm_codes"] = json!(true);
        }
    }
    if let UiAccess::Pairing(pairing) = &state.access
        && let Ok(serde_json::Value::Object(fields)) = &mut response
        && let Some(cookie) = state.browser_cookie(&parsed.headers)
    {
        let response_generation = fields
            .get("vault_lock_generation")
            .and_then(serde_json::Value::as_u64);
        match (parsed.method.as_str(), seg_refs.as_slice()) {
            ("GET", ["api", "v1", "status"]) => {
                fields.insert("paired_browser".into(), json!(true));
                if let Some(id) = pairing.session_id(cookie.as_bytes()) {
                    fields.insert("browser_session_id".into(), json!(id));
                }
                let current = *core.subscribe_vault_locks().borrow();
                if paired_generation != Some(current) || response_generation != Some(current) {
                    fields.insert("unlocked".into(), json!(false));
                    fields.insert("account".into(), serde_json::Value::Null);
                }
            }
            ("POST", ["api", "v1", "account", "create" | "unlock"]) => {
                let current = *core.subscribe_vault_locks().borrow();
                if response_generation != Some(current) {
                    return write_ui_error_response(stream, &DaemonError::VaultLocked).await;
                }
                pairing.grant_vault_access(cookie.as_bytes(), current);
            }
            _ => {}
        }
    }
    match response {
        Ok(resp_value) => write_ui_json_response(stream, 200, "OK", &resp_value).await,
        Err(err) => write_ui_error_response(stream, &err).await,
    }
}

enum PairingIssue {
    RejectedCode,
    BrowserLimit,
}

// Pairing is available before the app loads. The request can only select
// a built-in set of strings, never supply content for the page.
struct PairingText {
    lang: &'static str,
    heading: &'static str,
    command_help: &'static str,
    code_help: &'static str,
    label: &'static str,
    input_title: &'static str,
    connect: &'static str,
    help: &'static str,
    path_help: &'static str,
    service_help: &'static str,
    rejected: &'static str,
    limit: &'static str,
    opening: &'static str,
    storage_help: &'static str,
    retry: &'static str,
}

const PAIRING_EN: PairingText = PairingText {
    lang: "en",
    heading: "Connect this browser",
    command_help: "Open a terminal on the computer running Wobbegong and run this command.",
    code_help: "Paste all 64 characters of the single-use code. It expires in five minutes.",
    label: "Browser access code",
    input_title: "Paste all 64 characters of your browser access code",
    connect: "Connect browser",
    help: "Help getting a code",
    path_help: "Use the same user account and vault options you used to start Wobbegong. If Linux cannot find the command, try the full path.",
    service_help: "If you selected a vault for the headless service, use this command instead.",
    rejected: "The code is invalid or expired. Get a new code from the terminal.",
    limit: "The browser limit was reached. Disconnect an unused browser before trying again. Run this command on the host to see connected browsers.",
    opening: "Opening Wobbegong",
    storage_help: "If this page stays open, enable cookies and site storage for this address, then",
    retry: "pair again",
};

const PAIRING_ES: PairingText = PairingText {
    lang: "es",
    heading: "Conectar este navegador",
    command_help: "Abre una terminal en el equipo donde se ejecuta Wobbegong y ejecuta este comando.",
    code_help: "Pega los 64 caracteres del código de un solo uso. Caduca en cinco minutos.",
    label: "Código de acceso del navegador",
    input_title: "Pega los 64 caracteres del código de acceso del navegador",
    connect: "Conectar navegador",
    help: "Cómo obtener un código",
    path_help: "Usa la misma cuenta de usuario y las mismas opciones de la bóveda que usaste al iniciar Wobbegong. Si Linux no encuentra el comando, prueba con la ruta completa.",
    service_help: "Si elegiste una bóveda para el servicio sin interfaz gráfica, usa este comando en su lugar.",
    rejected: "El código no es válido o ha caducado. Obtén uno nuevo en la terminal.",
    limit: "Se alcanzó el límite de navegadores. Desconecta uno que ya no uses antes de volver a intentarlo. Para ver los navegadores conectados, ejecuta este comando en el equipo donde se ejecuta Wobbegong.",
    opening: "Abriendo Wobbegong",
    storage_help: "Si esta página sigue abierta, permite las cookies y el almacenamiento de datos para esta dirección y",
    retry: "vuelve a conectar el navegador",
};

fn pairing_quality(parameter: &str) -> Option<u16> {
    let (name, value) = parameter.trim().split_once('=')?;
    if !name.eq_ignore_ascii_case("q") {
        return None;
    }
    let (whole, decimals) = value.split_once('.').unwrap_or((value, ""));
    if decimals.len() > 3 || !decimals.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut quality = 0;
    for (digit, weight) in decimals.bytes().zip([100, 10, 1]) {
        quality += u16::from(digit - b'0') * weight;
    }
    match whole {
        "0" => Some(quality),
        "1" if quality == 0 => Some(1000),
        _ => None,
    }
}

fn pairing_text(headers: &[(String, String)]) -> &'static PairingText {
    let mut selected = &PAIRING_EN;
    let mut best = 0;
    // Prefer the first supported language on ties. Unsupported ranges
    // and wildcards alone leave the default English page in place.
    let preferences = find_header(headers, "accept-language").unwrap_or_default();
    for item in preferences.split(',').take(16) {
        let (range, quality) = match item.trim().split_once(';') {
            Some((range, parameter)) => (range.trim_end(), pairing_quality(parameter).unwrap_or(0)),
            None => (item.trim(), 1000),
        };
        if quality <= best || range.len() > 35 {
            continue;
        }
        let mut subtags = range.split('-');
        let primary = subtags.next().unwrap_or_default();
        if !subtags
            .all(|s| (1..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        {
            continue;
        }
        selected = if primary.eq_ignore_ascii_case("es") {
            &PAIRING_ES
        } else if primary.eq_ignore_ascii_case("en") {
            &PAIRING_EN
        } else {
            continue;
        };
        best = quality;
    }
    selected
}

async fn disconnect_browser(
    stream: &mut TcpStream,
    state: &UiGatewayState,
    pairing: &UiPairing,
    request: &ParsedHttpRequest,
) -> Result<()> {
    let headers = &request.headers;
    if !state.is_authorized_api_request(headers) {
        let error = if state.has_browser_access(headers) {
            "unauthorized"
        } else {
            "browser_access_required"
        };
        return write_ui_json_response(stream, 401, "Unauthorized", &json!({ "error": error }))
            .await;
    }
    if !matches!(request.body_length, BodyLength::Fixed(0)) {
        return write_ui_error_response(
            stream,
            &DaemonError::InvalidInput("disconnect takes no body".into()),
        )
        .await;
    }
    if !state
        .browser_cookie(headers)
        .is_some_and(|token| pairing.disconnect(token.as_bytes()))
    {
        return write_ui_json_response(
            stream,
            401,
            "Unauthorized",
            &json!({ "error": "browser_access_required" }),
        )
        .await;
    }
    let expired = format!("{}; Max-Age=0", state.session_cookie("").as_str());
    write_ui_static_response(
        stream,
        (200, "OK"),
        "application/json",
        br#"{"disconnected":true}"#,
        Some(&expired),
        false,
        (STRICT_UI_CSP, "no-referrer"),
    )
    .await
}

async fn write_pairing_page(
    stream: &mut TcpStream,
    head_only: bool,
    text: &PairingText,
    error: Option<PairingIssue>,
) -> Result<()> {
    // Keep the initial reading order. On retry, focus the part the user
    // can act on. Never echo the submitted code or any request data.
    let (status, notice, field) = match error {
        None => (
            (200, "OK"),
            String::new(),
            r#"aria-describedby="pair-help""#,
        ),
        Some(PairingIssue::RejectedCode) => (
            (403, "Forbidden"),
            format!(r#"<p id="pair-error" role="alert">{}</p>"#, text.rejected),
            r#"autofocus aria-invalid="true" aria-describedby="pair-error pair-help""#,
        ),
        Some(PairingIssue::BrowserLimit) => (
            (409, "Conflict"),
            format!(
                r#"<p id="pair-error" role="alert" tabindex="-1" autofocus>{} <code>wbg ui sessions</code></p>"#,
                text.limit
            ),
            r#"aria-describedby="pair-error pair-help""#,
        ),
    };
    let page = format!(
        r#"<!doctype html><html lang="{lang}">{PAIRING_HEAD}<title>{heading} · Wobbegong</title></head>
<body class="pairing"><main class="pairing-card">
<div class="pairing-brand">Wobbegong</div>
<h1>{heading}</h1>
{notice}
<p>{command_help}</p>
<code>wbg ui access-code</code>
<p id="pair-help">{code_help}</p>
<form method="post" action="/pair" autocomplete="off">
<label class="field-label" for="pair-code">{label}</label>
<input class="field-input" id="pair-code" name="code" type="password" required {field}
       autocomplete="off" autocapitalize="none" spellcheck="false" minlength="64" maxlength="64"
       pattern="[0-9a-f]{{64}}" title="{input_title}">
<button class="btn btn-emerald btn-block" type="submit">{connect}</button>
</form>
<details><summary>{help}</summary>
<p>{path_help}</p>
<code>/usr/bin/wbg ui access-code</code>
<p>{service_help}</p>
<code>wbg --service-vault ui access-code</code>
</details></main></body></html>"#,
        lang = text.lang,
        heading = text.heading,
        command_help = text.command_help,
        code_help = text.code_help,
        label = text.label,
        input_title = text.input_title,
        connect = text.connect,
        help = text.help,
        path_help = text.path_help,
        service_help = text.service_help,
    );
    write_ui_static_response(
        stream,
        status,
        "text/html; charset=utf-8",
        page.as_bytes(),
        None,
        head_only,
        (PAIRING_CSP, "same-origin"),
    )
    .await
}

async fn redeem_browser_code(
    stream: &mut TcpStream,
    state: &UiGatewayState,
    pairing: &UiPairing,
    request: ParsedHttpRequest,
    vault_generation: u64,
    desktop: bool,
) -> Result<()> {
    let headers = &request.headers;
    let valid_source = if desktop {
        // A file-origin top-level navigation carries a null origin. Its only
        // authority is the independent, short-lived desktop secret.
        find_header(headers, "origin") == Some("null")
            && find_header(headers, "host")
                .and_then(loopback_authority_port)
                .is_some_and(|port| stream.local_addr().is_ok_and(|addr| addr.port() == port))
            && find_header(headers, "sec-fetch-mode") == Some("navigate")
            && find_header(headers, "sec-fetch-dest") == Some("document")
    } else {
        browser_loopback_port(headers).is_some()
            && find_header(headers, "sec-fetch-site").is_none_or(|site| site == "same-origin")
    };
    if !valid_source
        || find_header(headers, "content-type") != Some("application/x-www-form-urlencoded")
        || !matches!(request.body_length, BodyLength::Fixed(PAIRING_BODY_BYTES))
    {
        return write_ui_error_response(stream, &DaemonError::Unauthorized).await;
    }
    let text = pairing_text(headers);
    let body = match tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        read_http_body(stream, request.body_length, request.body_prefix),
    )
    .await
    {
        Ok(Ok(body)) => Zeroizing::new(body),
        _ => {
            return write_pairing_page(stream, false, text, Some(PairingIssue::RejectedCode)).await;
        }
    };
    let Some(code) = body.strip_prefix(b"code=") else {
        return write_pairing_page(stream, false, text, Some(PairingIssue::RejectedCode)).await;
    };
    let (token, proof) = match pairing.redeem(
        code,
        state.browser_cookie(headers),
        vault_generation,
        desktop,
    ) {
        Ok(Some(token)) => token,
        Ok(None) => {
            return write_pairing_page(stream, false, text, Some(PairingIssue::RejectedCode)).await;
        }
        Err(DaemonError::Conflict(_)) => {
            return write_pairing_page(stream, false, text, Some(PairingIssue::BrowserLimit)).await;
        }
        Err(error) => return write_ui_error_response(stream, &error).await,
    };
    let cookie = state.session_cookie(&token);
    // The proof appears only in this uncacheable, one-use POST response.
    // A cookie alone can load the UI shell but can never recover the proof.
    let response = Zeroizing::new(format!(
        r#"<!doctype html><html lang="{lang}">{PAIRING_HEAD}<title>{opening}</title>
<meta name="wbg-origin-proof" content="{}"><script src="/app.js" defer></script></head>
<body class="pairing"><main class="pairing-card">
<div class="pairing-brand">Wobbegong</div><h1>{opening}</h1>
<p>{storage_help} <a href="/pair">{retry}</a>.</p></main></body></html>"#,
        proof.as_str(),
        lang = text.lang,
        opening = text.opening,
        storage_help = text.storage_help,
        retry = text.retry,
    ));
    write_ui_static_response(
        stream,
        (200, "OK"),
        "text/html; charset=utf-8",
        response.as_bytes(),
        Some(cookie.as_str()),
        false,
        (STRICT_UI_CSP, "no-referrer"),
    )
    .await
}

async fn write_ui_error_response(
    stream: &mut (impl AsyncWrite + Unpin),
    err: &DaemonError,
) -> Result<()> {
    let (status_code, reason, err_tag) = err.http_status();
    write_ui_json_response(stream, status_code, reason, &json!({ "error": err_tag })).await
}

#[cfg(target_os = "linux")]
fn desktop_media_request(kind: &str, body: &[u8]) -> Result<(String, bool)> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Video {
        video_id: String,
        user_consented: bool,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Gif {
        url: String,
        user_consented: bool,
    }
    match kind {
        "video" if body.len() <= 256 => {
            let request = parse_json_body::<Video>(body)?;
            Ok((request.video_id, request.user_consented))
        }
        "gif" if body.len() <= 1024 => {
            let request = parse_json_body::<Gif>(body)?;
            if request.url.len() > 512 {
                return Err(DaemonError::PayloadTooLarge);
            }
            Ok((request.url, request.user_consented))
        }
        _ => Err(DaemonError::PayloadTooLarge),
    }
}

#[cfg(target_os = "linux")]
async fn serve_desktop_media(
    stream: &mut TcpStream,
    core: &DaemonCore,
    kind: &str,
    body: &[u8],
) -> Result<()> {
    static DOWNLOAD: Semaphore = Semaphore::const_new(1);
    let (source, consent) = match desktop_media_request(kind, body) {
        Ok(request) => request,
        Err(error) => return write_ui_error_response(stream, &error).await,
    };
    let Ok(_slot) = DOWNLOAD.try_acquire() else {
        return write_ui_error_response(stream, &DaemonError::LocalRequestBusy).await;
    };
    let fetch = core.preview_in_vault(consent, async {
        if kind == "gif" {
            crate::unfurl::download_gif(&source).await
        } else {
            crate::youtube::download_video(&source).await
        }
    });
    let mut probe = [0_u8; 1];
    let result = tokio::select! {
        biased;
        // One request per connection. Disconnecting cancels the fetch.
        _ = stream.read(&mut probe) => return Ok(()),
        response = tokio::time::timeout(Duration::from_secs(180), fetch) =>
            response.unwrap_or(Err(DaemonError::RequestTimeout)),
    };
    match result {
        Ok((mime, bytes)) => {
            write_ui_static_response(
                stream,
                (200, "OK"),
                mime,
                &Zeroizing::new(bytes),
                None,
                false,
                (STRICT_UI_CSP, "no-referrer"),
            )
            .await
        }
        Err(error) => write_ui_error_response(stream, &error).await,
    }
}

// Match the native document picker's path exactly. The gateway's general
// path parser also accepts escaped characters and redundant separators.
fn android_image_selection<'a>(
    raw: &str,
    path: &[&'a str],
) -> Option<(&'a str, usize, &'static str, u64)> {
    let ["media", "image", id, index, kind, size] = path else {
        return None;
    };
    let (seq, suffix) = id
        .strip_prefix("dm-")
        .or_else(|| id.strip_prefix("chmsg-"))?
        .split_once('-')?;
    let index = index.parse::<usize>().ok()?;
    let size = size.parse::<u64>().ok()?;
    if !(1..=20).contains(&seq.len())
        || !seq.bytes().all(|b| b.is_ascii_digit())
        || suffix.len() != 8
        || !suffix
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        || index > 9999
        || !(1..=64 * 1024 * 1024).contains(&size)
        || raw != format!("/media/image/{id}/{index}/{kind}/{size}")
    {
        return None;
    }
    let mime = match *kind {
        "gif" => "image/gif",
        "jpeg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        _ => return None,
    };
    Some((*id, index, mime, size))
}

async fn serve_android_image(
    stream: &mut TcpStream,
    core: &DaemonCore,
    state: &UiGatewayState,
    request: &ParsedHttpRequest,
    path: &[&str],
) -> Result<()> {
    let headers = &request.headers;
    if browser_loopback_port(headers).is_none()
        || !state.has_session_cookie(headers)
        || find_header(headers, "x-wbg-ui-request") != Some("1")
        || find_header(headers, "sec-fetch-site") != Some("same-origin")
        || find_header(headers, "sec-fetch-dest") != Some("empty")
    {
        return write_ui_error_response(stream, &DaemonError::Unauthorized).await;
    }
    let Some((id, index, mime, size)) = android_image_selection(&request.raw_target, path) else {
        return write_ui_error_response(stream, &DaemonError::NotFound("image".into())).await;
    };
    if !matches!(request.body_length, BodyLength::Fixed(0))
        || !request.body_prefix.is_empty()
        || find_header(headers, "range").is_some()
        || !headers
            .iter()
            .filter(|(name, _)| name == "accept")
            .map(|(_, value)| value.as_str())
            .eq([mime])
    {
        return write_ui_error_response(
            stream,
            &DaemonError::InvalidInput("invalid image request".into()),
        )
        .await;
    }
    let Ok(_permit) = core.local_buffered_responses.active.try_acquire() else {
        return write_ui_error_response(stream, &DaemonError::LocalRequestBusy).await;
    };
    let mut vault_locks = core.subscribe_vault_locks();
    let (mut reader, mut writer) = stream.split();
    let mut probe = [0_u8; 1];
    // Verify the entire original before returning any bytes. This read
    // makes no persistent cache, preview or thumbnail.
    let verified = async {
        let attachment = core.image_export_source(id, index).await?;
        if attachment.mime != mime || attachment.total_bytes != size {
            return Err(DaemonError::Conflict("image selection changed".into()));
        }
        let bytes = core
            .read_attachment_bytes(&attachment, MediaReadSource::PreferLocal)
            .await?;
        if bytes.len() as u64 != size || core.image_export_source(id, index).await? != attachment {
            return Err(DaemonError::Conflict("image selection changed".into()));
        }
        Ok((attachment, bytes))
    };
    tokio::select! {
        biased;
        _ = vault_locks.changed() => Ok(()),
        _ = reader.read(&mut probe) => Ok(()),
        result = async {
            let (attachment, bytes) = match verified.await {
                Ok(image) => image,
                Err(err) => return write_ui_error_response(&mut writer, &err).await,
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {size}\r\n\
                 Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
                 Content-Security-Policy: {STRICT_UI_CSP}\r\nCross-Origin-Resource-Policy: same-origin\r\n\
                 Connection: close\r\n\r\n"
            );
            write_http_parts(&mut writer, STREAM_WRITE_TIMEOUT, &[head.as_bytes()]).await?;
            for part in bytes.chunks(1024 * 1024) {
                if core.image_export_source(id, index).await? != attachment {
                    return Err(DaemonError::Conflict("image selection changed".into()));
                }
                write_http_parts(&mut writer, STREAM_WRITE_TIMEOUT, &[part]).await?;
            }
            Ok(())
        } => result,
    }
}

async fn serve_video(
    stream: &mut TcpStream,
    core: &DaemonCore,
    message_id: &str,
    index: &str,
    range_header: Option<&str>,
    head_only: bool,
    local_only: bool,
) -> Result<()> {
    let Ok(index) = index.parse::<usize>() else {
        return write_ui_error_response(
            stream,
            &DaemonError::InvalidInput("invalid attachment index".into()),
        )
        .await;
    };
    let Ok(_permit) = core.video_stream_slots.try_acquire() else {
        return write_ui_json_response(
            stream,
            503,
            "Service Unavailable",
            &json!({ "error": "video_busy" }),
        )
        .await;
    };
    // Each video connection serves one bodyless GET or HEAD. The player
    // keeps its sending half open while reading. A FIN, read error or extra
    // input ends the request, including during the first relay lookup.
    let mut vault_locks = core.subscribe_vault_locks();
    let (mut reader, mut writer) = stream.split();
    let mut probe = [0_u8; 1];
    tokio::select! {
        biased;
        _ = vault_locks.changed() => Ok(()),
        _ = reader.read(&mut probe) => Ok(()),
        result = write_video_response(
            &mut writer, core, message_id, index, range_header, head_only, local_only,
        ) => result,
    }
}

async fn write_video_response(
    stream: &mut (impl AsyncWrite + Unpin),
    core: &DaemonCore,
    message_id: &str,
    index: usize,
    range_header: Option<&str>,
    head_only: bool,
    local_only: bool,
) -> Result<()> {
    let video = match core.prepare_video(message_id, index).await {
        Ok(video) => video,
        Err(err) => return write_ui_error_response(stream, &err).await,
    };
    let size = video.len();
    let Some(range) = VideoRange::parse(range_header, size) else {
        let head = format!(
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{size}\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        return write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[head.as_bytes()]).await;
    };
    let chunk_bytes = wbg_crypto::MEDIA_CHUNK_BYTES as u64;
    let first = u32::try_from(range.start / chunk_bytes).map_err(|_| DaemonError::Io)?;
    let last = u32::try_from(range.end / chunk_bytes).map_err(|_| DaemonError::Io)?;
    let length = range.end - range.start + 1;
    let (status, content_range) = if range.partial {
        (
            "206 Partial Content",
            format!(
                "Content-Range: bytes {}-{}/{size}\r\n",
                range.start, range.end
            ),
        )
    } else {
        ("200 OK", String::new())
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {}\r\n{content_range}Content-Length: {length}\r\n\
         Accept-Ranges: bytes\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: {STRICT_UI_CSP}\r\nCross-Origin-Resource-Policy: same-origin\r\n\
         Connection: close\r\n\r\n",
        video.content_type,
    );
    if head_only {
        return write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[head.as_bytes()]).await;
    }

    // Keep the first read inside the ordered window. Dropping the response
    // cancels pending reads and clears any buffered plaintext with it.
    let mut chunks = futures_util::stream::FuturesOrdered::new();
    let mut remaining = first..=last;
    for part in first..=last {
        // On a metered or power-constrained phone, drain already requested
        // parts before starting another. Check again as the stream advances.
        let window = if local_only || core.optional_media_ready() {
            3
        } else {
            1
        };
        while chunks.len() < window {
            let Some(next) = remaining.next() else { break };
            chunks.push_back(core.read_video_chunk(&video, next, local_only));
        }
        let chunk = match chunks.next().await.ok_or(DaemonError::Io)? {
            Ok(chunk) => chunk,
            Err(err) if part == first => {
                drop(chunks);
                return write_ui_error_response(stream, &err).await;
            }
            Err(err) => return Err(err),
        };
        if part == first {
            if let Err(err) = core.check_video_access(&video).await {
                drop(chunks);
                return write_ui_error_response(stream, &err).await;
            }
            write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[head.as_bytes()]).await?;
        }
        // The message may have been removed while an earlier chunk or
        // the response headers waited on the socket.
        core.check_video_access(&video).await?;
        write_video_slice(stream, &range, part, &chunk).await?;
    }
    Ok(())
}

async fn write_video_slice(
    stream: &mut (impl AsyncWrite + Unpin),
    range: &VideoRange,
    index: u32,
    chunk: &[u8],
) -> Result<()> {
    let offset = u64::from(index) * wbg_crypto::MEDIA_CHUNK_BYTES as u64;
    let start = range.start.saturating_sub(offset) as usize;
    let end = (range.end - offset + 1).min(chunk.len() as u64) as usize;
    write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[&chunk[start..end]]).await
}

async fn write_ui_static_response(
    stream: &mut TcpStream,
    (status_code, reason): (u16, &str),
    content_type: &str,
    payload: &[u8],
    set_cookie: Option<&str>,
    head_only: bool,
    (csp, referrer): (&str, &str),
) -> Result<()> {
    let mut head = Zeroizing::new(String::with_capacity(512));
    let _ = write!(
        head,
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Security-Policy: {csp}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: {referrer}\r\n\
         Cache-Control: no-store\r\n"
    );
    if let Some(cookie) = set_cookie {
        let _ = write!(head, "Set-Cookie: {cookie}\r\n");
    }
    if status_code != 204 {
        let _ = write!(head, "Content-Type: {content_type}\r\n");
    }
    let _ = write!(
        head,
        "Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        payload.len()
    );
    let body = if head_only { &[] } else { payload };
    write_http_parts(stream, RESPONSE_WRITE_TIMEOUT, &[head.as_bytes(), body]).await
}

async fn write_ui_json_response<T: Serialize>(
    stream: &mut (impl AsyncWrite + Unpin),
    status_code: u16,
    reason: &str,
    payload: &T,
) -> Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(payload)?);
    let mut head = String::with_capacity(512);
    let _ = write!(
        head,
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Security-Policy: {STRICT_UI_CSP}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Referrer-Policy: no-referrer\r\n\
         Cache-Control: no-store\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    write_http_parts(stream, RESPONSE_WRITE_TIMEOUT, &[head.as_bytes(), &body]).await
}

async fn handle_ipc_connection(
    mut stream: TcpStream,
    core: Arc<DaemonCore>,
    ipc_info: Arc<DaemonIpcInfo>,
    pairing: UiPairingSlot,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let parsed =
        match tokio::time::timeout(HEADER_READ_TIMEOUT, read_http_headers(&mut stream)).await {
            Ok(Ok(Some(req))) => req,
            Ok(Ok(None)) | Err(_) => return Ok(()),
            Ok(Err(err)) => {
                let _ = write_error_response(&mut stream, &err).await;
                return Ok(());
            }
        };

    // HARD GATE 1: Strictly forbid any `?` query component (including percent-encoded `%3f`).
    if contains_forbidden_query(&parsed.raw_target) {
        let _ = write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "error": "unauthorized" }),
        )
        .await;
        return Ok(());
    }

    // HARD GATE 2: Constant-time `X-Wbg-Capability: <64-hex>` verification.
    let provided_cap = find_header(&parsed.headers, "x-wbg-capability");
    if !provided_cap.is_some_and(|val| ipc_info.verify_capability(val)) {
        let _ = write_json_response(
            &mut stream,
            401,
            "Unauthorized",
            &json!({ "error": "unauthorized" }),
        )
        .await;
        return Ok(());
    }

    if matches!(parsed.method.as_str(), "GET" | "HEAD")
        && parsed.raw_target.starts_with("/media/video/")
    {
        let segments = match split_and_decode_path(&parsed.raw_target) {
            Ok(segments) => segments,
            Err(err) => return write_error_response(&mut stream, &err).await,
        };
        let path: Vec<&str> = segments.iter().map(String::as_str).collect();
        if let ["media", "video", message_id, index]
        | ["media", "video", message_id, index, "local"] = path.as_slice()
        {
            return serve_video(
                &mut stream,
                &core,
                message_id,
                index,
                find_header(&parsed.headers, "range"),
                parsed.method == "HEAD",
                path.len() == 5,
            )
            .await;
        }
    }

    let body = match receive_api_body(
        &mut stream,
        &parsed.headers,
        parsed.body_length,
        parsed.body_prefix,
        &core.local_large_body_slots,
    )
    .await
    {
        Ok(body) => body,
        Err(error) => return write_error_response(&mut stream, &error).await,
    };

    let segments = match split_and_decode_path(&parsed.raw_target) {
        Ok(segs) => segs,
        Err(err) => {
            let _ = write_error_response(&mut stream, &err).await;
            return Ok(());
        }
    };

    if parsed.method == "GET"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "url"])
    {
        let Some(ui) = pairing.get() else {
            return write_error_response(&mut stream, &DaemonError::NotFound("headless UI".into()))
                .await;
        };
        return write_json_response(&mut stream, 200, "OK", &json!({ "listen_addr": ui.addr }))
            .await;
    }

    let pairing_status = parsed.method == "GET"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "pairing-status"]);
    let list_sessions = parsed.method == "GET"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "sessions"]);
    let revoke_session = parsed.method == "POST"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "revoke-session"]);
    let handoff = parsed.method == "POST"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "handoff"]);
    let revoke_others = parsed.method == "POST"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "revoke-others"]);
    if pairing_status || list_sessions || revoke_session || handoff || revoke_others {
        let Some(ui) = pairing.get() else {
            return write_error_response(&mut stream, &DaemonError::NotFound("headless UI".into()))
                .await;
        };
        if pairing_status {
            let generation = *core.subscribe_vault_locks().borrow();
            let status = ui.pairing.pairing_status(generation);
            return write_json_response(&mut stream, 200, "OK", &status).await;
        }
        if list_sessions {
            let report = {
                // Read the generation and unlocked state under the same
                // guard used by a lock transition, then release it before I/O.
                let vault = core.unlocked.lock().await;
                let generation = *core.subscribe_vault_locks().borrow();
                ui.pairing.list_sessions(generation, vault.is_some())
            };
            return write_json_response(&mut stream, 200, "OK", &report).await;
        }
        if revoke_others {
            let request = parse_json_body::<RevokeOtherBrowsers>(&body.bytes);
            drop(body);
            let result = {
                // Finish any sign-in first. A waiting sign-in has to recheck its
                // session after removal. The vault cannot relock during the check.
                let _exclusive = ui.pairing.activation.write().await;
                let vault = core.unlocked.lock().await;
                request.and_then(|request| {
                    if vault.is_none() {
                        return Err(DaemonError::Conflict("unlock the trusted browser".into()));
                    }
                    ui.pairing
                        .revoke_others(&request.keep_id, *core.subscribe_vault_locks().borrow())
                })
            };
            return match result {
                Ok((sessions, codes)) => {
                    write_json_response(
                        &mut stream,
                        200,
                        "OK",
                        &json!({
                            "revoked": true, "kept": true,
                            "sessions_revoked": sessions, "codes_cancelled": codes,
                        }),
                    )
                    .await
                }
                Err(err) => write_error_response(&mut stream, &err).await,
            };
        }
        if handoff {
            let request = parse_json_body::<BrowserHandoff>(&body.bytes);
            drop(body);
            let result = {
                let vault = core.unlocked.lock().await;
                request.and_then(|request| {
                    if vault.is_none() {
                        return Err(DaemonError::Conflict(
                            "unlock the replacement browser".into(),
                        ));
                    }
                    ui.pairing
                        .handoff(request, *core.subscribe_vault_locks().borrow())
                })
            };
            return match result {
                Ok(()) => {
                    write_json_response(
                        &mut stream,
                        200,
                        "OK",
                        &json!({ "revoked": true, "kept": true }),
                    )
                    .await
                }
                Err(err) => write_error_response(&mut stream, &err).await,
            };
        }
        let result = parse_json_body::<RevokeBrowserSession>(&body.bytes)
            .and_then(|request| ui.pairing.revoke_session(&request.id));
        drop(body);
        return match result {
            Ok(revoked) => {
                write_json_response(&mut stream, 200, "OK", &json!({ "revoked": revoked })).await
            }
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }

    let cancel_code = segments
        .iter()
        .map(String::as_str)
        .eq(["api", "v1", "ui", "cancel-code"]);
    let lockdown = segments
        .iter()
        .map(String::as_str)
        .eq(["api", "v1", "ui", "lockdown"]);
    let replace = segments
        .iter()
        .map(String::as_str)
        .eq(["api", "v1", "ui", "replace-browser"]);
    if parsed.method == "POST"
        && (cancel_code
            || lockdown
            || replace
            || segments
                .iter()
                .map(String::as_str)
                .eq(["api", "v1", "ui", "revoke-access"]))
    {
        drop(body);
        let Some(ui) = pairing.get() else {
            return write_error_response(&mut stream, &DaemonError::NotFound("headless UI".into()))
                .await;
        };
        if cancel_code {
            return write_json_response(
                &mut stream,
                200,
                "OK",
                &json!({ "cancelled": ui.pairing.cancel_code() }),
            )
            .await;
        }
        if lockdown || replace {
            if replace && core.config.vault_status() != crate::types::VaultStatus::Found {
                return write_error_response(
                    &mut stream,
                    &DaemonError::Conflict(
                        "select the original vault for browser replacement".into(),
                    ),
                )
                .await;
            }
            #[derive(Serialize)]
            struct Containment<'a> {
                revoked: bool,
                locked: bool,
                sessions_revoked: usize,
                codes_cancelled: usize,
                #[serde(skip_serializing_if = "Option::is_none")]
                code: Option<&'a str>,
            }
            // This route exists only on capability-authenticated owner IPC.
            // Do not hold the synchronous pairing mutex across a vault lock.
            let (sessions, codes, locked, ticket) = {
                let _exclusive = ui.pairing.activation.write().await;
                let (sessions, codes) = ui.pairing.revoke();
                let locked = core.lock_account().await.locked;
                // Issue last so entropy failure leaves the vault closed.
                let ticket = (replace && locked)
                    .then(|| ui.pairing.issue_guarded(true))
                    .transpose();
                (sessions, codes, locked, ticket)
            };
            let ticket = match ticket {
                Ok(code) => code,
                Err(error) => return write_error_response(&mut stream, &error).await,
            };
            return write_json_response(
                &mut stream,
                200,
                "OK",
                &Containment {
                    revoked: true,
                    locked,
                    sessions_revoked: sessions,
                    codes_cancelled: codes,
                    code: ticket.as_ref().map(|code| code.as_str()),
                },
            )
            .await;
        }
        let (sessions, codes) = ui.pairing.revoke();
        return write_json_response(
            &mut stream,
            200,
            "OK",
            &json!({
                "revoked": true, "sessions_revoked": sessions, "codes_cancelled": codes,
            }),
        )
        .await;
    }

    if parsed.method == "POST"
        && segments
            .iter()
            .map(String::as_str)
            .eq(["api", "v1", "ui", "access-code"])
    {
        drop(body);
        let Some(ui) = pairing.get() else {
            return write_error_response(&mut stream, &DaemonError::NotFound("headless UI".into()))
                .await;
        };
        #[derive(Serialize)]
        struct BrowserAccessCode<'a> {
            code: &'a str,
        }
        return match ui.pairing.issue() {
            Ok(code) => {
                write_json_response(
                    &mut stream,
                    200,
                    "OK",
                    &BrowserAccessCode {
                        code: code.as_str(),
                    },
                )
                .await
            }
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }

    // Streaming NDJSON endpoint (`POST /api/v1/events` or `GET /api/v1/events`).
    if (parsed.method == "POST" || parsed.method == "GET")
        && segments.len() == 3
        && segments[0] == "api"
        && segments[1] == "v1"
        && segments[2] == "events"
    {
        drop(body);
        return stream_ndjson_events(&mut stream, &core, shutdown_rx, None, None).await;
    }

    let path: Vec<_> = segments.iter().map(String::as_str).collect();
    #[cfg(target_os = "linux")]
    if parsed.method == "POST"
        && let [
            "api",
            "v1",
            "host",
            "dm-file",
            action @ ("export" | "import"),
        ] = path.as_slice()
    {
        // Only the host capability can move files. The browser API and
        // development gateway both deny the entire host namespace.
        let result = core.dm_file_request(action, &body.bytes, false).await;
        drop(body);
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "POST" && path.as_slice() == ["api", "v1", "host", "media-limit"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct MediaLimitApplyRequest {}

        let request = parse_json_body::<MediaLimitApplyRequest>(&body.bytes);
        drop(body);
        let result = match request {
            Ok(_) => core.apply_media_limit().await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(quota_bytes) => {
                write_json_response(
                    &mut stream,
                    200,
                    "OK",
                    &json!({ "quota_bytes": quota_bytes }),
                )
                .await
            }
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "POST" && path.as_slice() == ["api", "v1", "host", "directory-probe"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ProbeRequest {
            consent: bool,
        }
        let request = parse_json_body::<ProbeRequest>(&body.bytes);
        drop(body);
        let result = match request {
            Ok(request) => core.probe_directory(request.consent).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "GET" && path.as_slice() == ["api", "v1", "host", "router-health"] {
        drop(body);
        return match core.router_health().await {
            Ok(health) => write_json_response(&mut stream, 200, "OK", &health).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if path.as_slice() == ["api", "v1", "host", "router-links"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RouterLinkChange {
            fingerprint: String,
            approved: bool,
        }
        let change = match parsed.method.as_str() {
            "GET" => Ok(None),
            "POST" => parse_json_body::<RouterLinkChange>(&body.bytes)
                .map(|change| Some((change.fingerprint, change.approved))),
            _ => Err(DaemonError::NotFound("router links".into())),
        };
        drop(body);
        let result = match change {
            Ok(change) => core.router_links(change).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(links) => write_json_response(&mut stream, 200, "OK", &links).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "POST"
        && matches!(
            path.as_slice(),
            ["api", "v1", "host", "router-claim" | "nodes"]
        )
    {
        let request = parse_json_body::<crate::service::node_links::LinkCommand>(&body.bytes);
        drop(body);
        let result = match request {
            Ok(command) if path[3] == "router-claim" => core.router_claim(command),
            Ok(command) => core.account_node_command(command).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "GET" && path.as_slice() == ["api", "v1", "host", "router-traffic"] {
        drop(body);
        return match core.router_traffic_report().await {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if path.as_slice() == ["api", "v1", "host", "router-drain"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DrainRequest {
            draining: bool,
        }
        let update = match parsed.method.as_str() {
            "GET" => Ok(None),
            "POST" => {
                parse_json_body::<DrainRequest>(&body.bytes).map(|request| Some(request.draining))
            }
            _ => Err(DaemonError::NotFound("router drain".into())),
        };
        drop(body);
        let result = match update {
            Ok(update) => core.router_drain(update).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "POST" && path.as_slice() == ["api", "v1", "host", "router-withdraw"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct WithdrawRequest {
            user_consented: bool,
        }
        let request = parse_json_body::<WithdrawRequest>(&body.bytes);
        drop(body);
        let result = match request {
            Ok(request) => core.withdraw_router_media(request.user_consented).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if path.as_slice() == ["api", "v1", "host", "relay-uploads"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct RelayUploadsRequest {
            paused: bool,
        }
        let update = match parsed.method.as_str() {
            "GET" => Ok(None),
            "POST" => parse_json_body::<RelayUploadsRequest>(&body.bytes)
                .map(|request| Some(request.paused)),
            _ => Err(DaemonError::NotFound("relay upload control".into())),
        };
        drop(body);
        let result = match update {
            Ok(update) => core.relay_upload_policy(update).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(paused) => {
                write_json_response(&mut stream, 200, "OK", &json!({ "paused": paused })).await
            }
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    if parsed.method == "POST" && path.as_slice() == ["api", "v1", "dms", "pending"] {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PendingDmRequest {
            before: Option<String>,
        }
        let request = parse_json_body::<PendingDmRequest>(&body.bytes);
        drop(body);
        let result = match request {
            Ok(request) => core.list_pending_dms(request.before.as_deref()).await,
            Err(err) => Err(err),
        };
        return match result {
            Ok(page) => write_json_response(&mut stream, 200, "OK", &page).await,
            Err(err) => write_error_response(&mut stream, &err).await,
        };
    }
    let _response_slot = match reserve_buffered_response(&core, &parsed.method, &path).await {
        Ok(slot) => slot,
        Err(error) => {
            drop(body);
            return write_error_response(&mut stream, &error).await;
        }
    };
    // Keep backup file access outside the shared browser dispatcher.
    if let ("POST", ["api", "v1", "host", "media-copy", message_id, index]) =
        (parsed.method.as_str(), path.as_slice())
    {
        let request = index
            .parse::<usize>()
            .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))
            .and_then(|index| Ok((index, parse_json_body(&body.bytes)?)));
        drop(body);
        let result = match request {
            Ok((index, request)) => core.dm_file_copy(message_id, index, request).await,
            Err(error) => Err(error),
        };
        return match result {
            Ok(value) => write_json_response(&mut stream, 200, "OK", &value).await,
            Err(error) => write_error_response(&mut stream, &error).await,
        };
    }
    if let (
        "POST",
        [
            "api",
            "v1",
            "messages",
            message_id,
            "attachments",
            index,
            "export",
        ],
    ) = (parsed.method.as_str(), path.as_slice())
    {
        return serve_dm_attachment_export(&mut stream, &core, message_id, index, &body.bytes)
            .await;
    }

    // Keep the legacy direct operations on capability-authenticated host IPC
    // only. Both paired browsers and private WebViews use the shared routes.
    let response = match (parsed.method.as_str(), path.as_slice()) {
        ("POST", ["api", "v1", "spaces", space_id, "invite"]) => {
            match parse_json_body::<InviteSpaceMemberRequest>(&body.bytes) {
                Ok(req) => core
                    .invite_space_member(space_id, req)
                    .await
                    .and_then(to_val),
                Err(error) => Err(error),
            }
        }
        ("POST", ["api", "v1", "spaces", space_id, "revoke"]) => {
            match parse_json_body::<RevokeSpaceMemberRequest>(&body.bytes) {
                Ok(req) => core
                    .revoke_space_member(space_id, req, None)
                    .await
                    .and_then(to_val),
                Err(error) => Err(error),
            }
        }
        _ => dispatch_json_route(&core, &parsed.method, &segments, &body.bytes, None).await,
    };
    drop(body);
    match response {
        Ok(resp_value) => {
            write_json_response(&mut stream, 200, "OK", &resp_value).await?;
        }
        Err(err) => {
            write_error_response(&mut stream, &err).await?;
        }
    }

    Ok(())
}

async fn reserve_buffered_response<'a>(
    core: &'a DaemonCore,
    method: &str,
    path: &[&str],
) -> Result<Option<SemaphorePermit<'a>>> {
    if method == "POST" && path == ["api", "v1", "media", "local-preview"] {
        let guard = core.unlocked.lock().await;
        if guard.is_none() {
            return Err(DaemonError::VaultLocked);
        }
        let vault_locks = core.subscribe_vault_locks();
        drop(guard);
        return core
            .local_buffered_responses
            .reserve_preview(vault_locks)
            .await;
    }
    core.local_buffered_responses.reserve(method, path)
}

pub(crate) struct BufferedResponses {
    active: Semaphore,
    waiting_previews: Semaphore,
}

impl BufferedResponses {
    pub(crate) fn new() -> Self {
        Self {
            active: Semaphore::new(BUFFERED_RESPONSE_SLOTS),
            waiting_previews: Semaphore::new(WAITING_LOCAL_PREVIEWS),
        }
    }

    async fn reserve_preview(
        &self,
        mut vault_locks: watch::Receiver<u64>,
    ) -> Result<Option<SemaphorePermit<'_>>> {
        tokio::select! {
            biased;
            _ = vault_locks.changed() => Err(DaemonError::VaultLocked),
            slot = async {
                if let Ok(slot) = self.active.try_acquire() {
                    return Ok(Some(slot));
                }
                // Bound how many automatic previews can wait for a response slot.
                let _waiting = self.waiting_previews.try_acquire()
                    .map_err(|_| DaemonError::LocalRequestBusy)?;
                tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, self.active.acquire())
                    .await
                    .map_err(|_| DaemonError::LocalRequestBusy)?
                    .map(Some)
                    .map_err(|_| DaemonError::LocalRequestBusy)
            } => slot,
        }
    }

    fn reserve(&self, method: &str, path: &[&str]) -> Result<Option<SemaphorePermit<'_>>> {
        match (method, path) {
            ("POST", ["api", "v1", "media", "download"])
            | ("POST", ["api", "v1", "host", "media-copy", _, _])
            | ("POST", ["api", "v1", "spaces", _, "export-mine"])
            | (
                "POST",
                [
                    "api",
                    "v1",
                    "messages",
                    _,
                    "attachments",
                    _,
                    "export" | "preview-saved-gif" | "preview-relay-gif" | "preview-image",
                ],
            )
            | ("GET", ["api", "v1", "archives", "discord", _, _])
            | ("POST", ["api", "v1", "archives", "discord", "open-message"]) => self
                .active
                .try_acquire()
                .map(Some)
                .map_err(|_| DaemonError::LocalRequestBusy),
            _ => Ok(None),
        }
    }
}

async fn serve_dm_attachment_export(
    stream: &mut TcpStream,
    core: &DaemonCore,
    message_id: &str,
    index: &str,
    body: &[u8],
) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct AttachmentExportRequest {
        #[serde(default)]
        allow_relay: bool,
    }
    #[derive(Serialize)]
    struct AttachmentExportResponse<'a> {
        data_b64: &'a str,
    }

    let Ok(index) = index.parse::<usize>() else {
        return write_error_response(
            stream,
            &DaemonError::InvalidInput("invalid attachment index".into()),
        )
        .await;
    };
    let request = match parse_json_body::<AttachmentExportRequest>(body) {
        Ok(request) => request,
        Err(error) => return write_error_response(stream, &error).await,
    };
    let Ok(_permit) = core.attachment_transfer_slot.try_acquire() else {
        return write_error_response(
            stream,
            &DaemonError::Conflict("another attachment transfer is running".into()),
        )
        .await;
    };
    match core
        .export_dm_attachment(message_id, index, request.allow_relay)
        .await
    {
        Ok(data_b64) => {
            write_json_response(
                stream,
                200,
                "OK",
                &AttachmentExportResponse {
                    data_b64: data_b64.as_str(),
                },
            )
            .await
        }
        Err(error) => write_error_response(stream, &error).await,
    }
}

#[allow(clippy::too_many_lines)]
async fn dispatch_json_route(
    core: &Arc<DaemonCore>,
    method: &str,
    segments: &[String],
    body: &[u8],
    paired_generation: Option<u64>,
) -> Result<serde_json::Value> {
    let seg_refs: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (method, seg_refs.as_slice()) {
        ("GET", ["api", "v1", "archives", "discord"]) => core.list_discord_archives().await,
        ("POST", ["api", "v1", "archives", "discord"]) => {
            core.save_discord_archive(parse_json_body(body)?).await
        }
        ("POST", ["api", "v1", "archives", "discord", "search"]) => {
            core.search_discord_archives(parse_json_body(body)?).await
        }
        ("POST", ["api", "v1", "archives", "discord", "open-message"]) => {
            core.open_discord_message(parse_json_body(body)?).await
        }
        ("GET", ["api", "v1", "archives", "discord", guild_id, channel_id]) => {
            core.open_discord_archive(guild_id, channel_id).await
        }
        (
            "POST",
            [
                "api",
                "v1",
                "archives",
                "discord",
                guild_id,
                channel_id,
                "discrub",
            ],
        ) => {
            core.append_discrub_archive(guild_id, channel_id, parse_json_body(body)?)
                .await
        }
        (
            "POST",
            [
                "api",
                "v1",
                "archives",
                "discord",
                guild_id,
                channel_id,
                "delete",
            ],
        ) => core.delete_discord_archive(guild_id, channel_id).await,
        (
            "POST",
            [
                "api",
                "v1",
                "archives",
                "discord",
                guild_id,
                channel_id,
                "messages",
                message_id,
                "erase",
            ],
        ) => {
            core.erase_discord_message(guild_id, channel_id, message_id, parse_json_body(body)?)
                .await
        }
        ("GET", ["api", "v1", "status"]) => to_val(core.status().await),
        #[cfg(target_os = "linux")]
        ("POST", ["api", "v1", "updates", "check"]) => {
            if !crate::linux_updates::empty_request(body) {
                return Err(DaemonError::InvalidInput(
                    "Expected an empty update check request.".into(),
                ));
            }
            core.check_linux_update(paired_generation, false).await
        }
        ("GET", ["api", "v1", "storage", "usage"]) => {
            let usage = crate::disk_usage::usage(core.config.data_dir.clone()).await?;
            if paired_generation.is_some_and(|g| g != *core.subscribe_vault_locks().borrow()) {
                return Err(DaemonError::VaultLocked);
            }
            to_val(usage)
        }
        ("GET", ["api", "v1", "network"]) => core.network_status().await,
        ("POST", ["api", "v1", "network"]) => {
            core.save_network_preferences(parse_json_body(body)?).await
        }
        ("POST", ["api", "v1", "network", "scan"]) => core.request_network_scan().await,

        ("POST", ["api", "v1", "account", "create"]) => {
            let req: CreateAccountRequest = parse_json_body(body)?;
            to_val(core.create_account(req).await?)
        }
        ("POST", ["api", "v1", "account", "unlock"]) => {
            let req: PassphraseRequest = parse_json_body(body)?;
            to_val(core.unlock_account(req).await?)
        }
        ("POST", ["api", "v1", "account", "device-link"]) => {
            // A single 64 KiB padded history envelope plus base64 and authentication.
            if body.len() > 96 * 1024 {
                return Err(DaemonError::PayloadTooLarge);
            }
            core.device_link(parse_json_body(body)?, paired_generation)
                .await
        }
        ("POST", ["api", "v1", "account", "check-passphrase"]) => {
            core.check_open_passphrase(parse_json_body(body)?, paired_generation)
                .await?;
            Ok(json!({ "verified": true }))
        }
        ("GET", ["api", "v1", "account", "public-handle"]) => {
            core.public_handle_control(None, paired_generation).await
        }
        ("POST", ["api", "v1", "account", "public-handle"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Change {
                action: String,
            }
            let change: Change = parse_json_body(body)?;
            core.public_handle_control(Some(&change.action), paired_generation)
                .await
        }
        ("GET", ["api", "v1", "account", "request-limits"]) => {
            core.request_limits(None, paired_generation).await
        }
        ("POST", ["api", "v1", "account", "request-limits"]) => {
            core.request_limits(Some(parse_json_body(body)?), paired_generation)
                .await
        }
        ("POST", ["api", "v1", "account", "device-privacy"]) => {
            to_val(core.set_device_privacy(body, paired_generation).await?)
        }
        ("POST", ["api", "v1", "account", "verification-policy"]) => {
            let req: crate::types::VerificationPolicy = parse_json_body(body)?;
            to_val(core.set_verification_policy(req).await?)
        }
        ("POST", ["api", "v1", "account", "lock"]) => {
            // Check under the account transition so this request can return
            // its lock response even after advancing the generation.
            let locked = match paired_generation {
                Some(generation) => core.lock_account_for_browser(generation).await?,
                None => core.lock_account().await,
            };
            to_val(locked)
        }

        ("POST", ["api", "v1", "peers", "connect"]) => {
            let req: ConnectPeerRequest = parse_json_body(body)?;
            to_val(core.connect_peer(req).await?)
        }
        ("POST", ["api", "v1", "peers", "add-relay"]) => {
            let req: RelayPinRequest = parse_json_body(body)?;
            to_val(core.add_relay(req).await?)
        }
        (
            "POST",
            [
                "api",
                "v1",
                "peers",
                action @ ("save" | "forget" | "reconnect" | "prefer" | "disconnect" | "resume"
                | "block" | "unblock" | "deny-media" | "allow-media"),
            ],
        ) => {
            let req: RelayPinRequest = parse_json_body(body)?;
            let status = match *action {
                "forget" => core.forget_relay(req).await?,
                "reconnect" => core.reconnect_saved_relay(req).await?,
                "prefer" => core.prefer_connected_relay(req).await?,
                "disconnect" | "resume" | "block" | "unblock" | "deny-media" | "allow-media" => {
                    core.change_router_access(action, req).await?
                }
                _ => core.save_live_relay(req).await?,
            };
            to_val(status)
        }
        ("POST", ["api", "v1", "peers", "review-replacement"]) => {
            let req: RelayPinRequest = parse_json_body(body)?;
            core.review_replacement(&req.peer_spec).await
        }
        ("POST", ["api", "v1", "peers", "replace"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Replacement {
                peer_spec: String,
                replacement_spec: String,
            }
            let req: Replacement = parse_json_body(body)?;
            to_val(
                core.replace_relay(&req.peer_spec, &req.replacement_spec)
                    .await?,
            )
        }
        ("POST", ["api", "v1", "server", "preview"]) => {
            let req: SelectServerRequest = parse_json_body(body)?;
            to_val(
                crate::relay_trust::preview_with_access(
                    &req.domain,
                    Some(&core.config),
                    Some(&core.overlay),
                    core.managed_mesh(),
                )
                .await?,
            )
        }
        ("POST", ["api", "v1", "server", "select"]) => {
            let req: SelectServerRequest = parse_json_body(body)?;
            to_val(core.select_server(req).await?)
        }

        ("GET", ["api", "v1", "invites"]) => {
            Ok(json!({ "invites": core.list_active_invites().await? }))
        }
        ("POST", ["api", "v1", "invites", "create"]) => to_val(core.create_invite().await?),
        ("POST", ["api", "v1", "invites", "revoke"]) => {
            let req: RevokeContactInviteRequest = parse_json_body(body)?;
            core.revoke_contact_invite(&req.invite_id).await?;
            Ok(json!({ "revoked": true }))
        }
        ("POST", ["api", "v1", "invites", "accept"]) => {
            let req: AcceptInviteRequest = parse_json_body(body)?;
            to_val(core.accept_invite(req).await?)
        }

        ("GET", ["api", "v1", "contacts"]) => to_val(core.list_contacts().await?),
        ("POST", ["api", "v1", "contacts", "display-name"]) => to_val(
            core.set_contact_display_name(parse_json_body(body)?)
                .await?,
        ),
        ("POST", ["api", "v1", "contacts", "dm-blocks"]) => {
            to_val(core.set_dm_block(parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "contacts", "removal"]) => {
            to_val(core.set_contact_removed(parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "contacts", "dm-alerts"]) => {
            let req: DmAlertsRequest = parse_json_body(body)?;
            to_val(core.set_dm_alerts(req).await?)
        }
        ("POST", ["api", "v1", "contacts", "dm-retention"]) => {
            to_val(core.set_dm_retention(parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "contacts", "relay-copy-goal"]) => {
            let req: RelayCopyGoalRequest = parse_json_body(body)?;
            to_val(core.set_relay_copy_goal(req).await?)
        }
        ("POST", ["api", "v1", "contacts", "relay-placement"]) => {
            to_val(core.set_relay_placement(parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "contacts", "resolve"]) => {
            let req: ResolveContactRequest = parse_json_body(body)?;
            to_val(core.resolve_contact(req).await?)
        }
        ("POST", ["api", "v1", "contacts", "verify"]) => {
            let req: VerifyContactRequest = parse_json_body(body)?;
            to_val(core.verify_contact(req).await?)
        }

        ("POST", ["api", "v1", "dms", "search"]) => {
            #[derive(serde::Deserialize)]
            struct SearchRequest {
                query: String,
                contact_id: Option<String>,
                before: Option<String>,
            }
            let req: SearchRequest = parse_json_body(body)?;
            let query = Zeroizing::new(req.query);
            core.search_saved_history(
                &query,
                SavedHistorySearch::Dms(req.contact_id),
                req.before.as_deref(),
            )
            .await
        }
        ("GET", ["api", "v1", "dms", "unread"]) => {
            Ok(json!({ "unread_counts": core.unread_dm_counts().await? }))
        }
        ("GET", ["api", "v1", "dms", contact_id, "first-unread"]) => {
            core.dm_history_from(contact_id, None).await
        }
        ("GET", ["api", "v1", "dms", contact_id, "messages"]) => {
            to_val(core.list_dm_messages(contact_id).await?)
        }
        ("POST", ["api", "v1", "dms", contact_id, "messages"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct HistoryRequest {
                before: Option<String>,
                message_id: Option<String>,
                start_at: Option<String>,
            }
            let req: HistoryRequest = parse_json_body(body)?;
            if let Some(start_at) = req.start_at.as_deref() {
                if req.before.is_some() || req.message_id.is_some() {
                    return Err(DaemonError::InvalidInput(
                        "choose one history boundary".into(),
                    ));
                }
                return core.dm_history_from(contact_id, Some(start_at)).await;
            }
            core.list_dm_message_page(contact_id, req.before.as_deref(), req.message_id.as_deref())
                .await
        }
        ("POST", ["api", "v1", "dms", "attachments"]) => {
            to_val(core.list_dm_media(None, parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "dms", "storage-estimate"]) => {
            core.estimate_dm_storage(None, parse_json_body(body)?).await
        }
        ("POST", ["api", "v1", "dms", contact_id, "storage-estimate"]) => {
            core.estimate_dm_storage(Some(contact_id), parse_json_body(body)?)
                .await
        }
        ("POST", ["api", "v1", "dms", contact_id, "attachments"]) => to_val(
            core.list_dm_media(Some(contact_id), parse_json_body(body)?)
                .await?,
        ),
        (
            "POST",
            [
                "api",
                "v1",
                "dms",
                contact_id,
                action @ ("send" | "send-once"),
            ],
        ) => {
            let req: SendDmRequest = parse_json_body(body)?;
            if *action == "send-once" && req.operation_id.is_none() {
                return Err(DaemonError::InvalidInput(
                    "direct send operation ID is required".into(),
                ));
            }
            to_val(core.send_dm(contact_id, req).await?)
        }
        // A distinct route fails closed on older daemons. An unknown JSON
        // field on /read could otherwise be ignored and disclose a read.
        (
            "POST",
            [
                "api",
                "v1",
                "dms",
                contact_id,
                action @ ("read" | "read-local"),
            ],
        ) => {
            let req: MarkReadRequest = parse_json_body(body)?;
            to_val(
                core.mark_dm_read(contact_id, req, *action == "read")
                    .await?,
            )
        }

        ("POST", ["api", "v1", "spaces"] | ["api", "v1", "spaces", "create-with-rules"]) => {
            let req: CreateSpaceRequest = parse_json_body(body)?;
            // Older hosts ignore unknown JSON fields. Use a distinct endpoint
            // so creation can never quietly discard the owner's house rules.
            if (segments.len() == 4) != req.house_rules_v1.is_some() {
                return Err(DaemonError::InvalidInput(
                    "Use create-with-rules and include the Space's house rules.".into(),
                ));
            }
            to_val(core.create_space(req).await?)
        }
        ("GET", ["api", "v1", "spaces"]) => to_val(core.list_spaces().await?),
        ("POST", ["api", "v1", "spaces", "join-review"]) => {
            core.review_space_join(parse_json_body(body)?).await
        }
        ("POST", ["api", "v1", "spaces", "dismiss"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct DismissInvitation {
                pending_space_id: String,
                review: crate::types::SpaceJoinReview,
            }
            let req: DismissInvitation = parse_json_body(body)?;
            core.dismiss_space_invitation(&req.pending_space_id, &req.review)
                .await?;
            Ok(serde_json::json!({ "dismissed": true }))
        }
        ("GET", ["api", "v1", "spaces", space_id, "rules"]) => core.space_rules(space_id).await,
        ("POST", ["api", "v1", "spaces", space_id, "export-mine"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SpaceTextExport {
                #[serde(default)]
                user_consented: bool,
                #[serde(default)]
                selection: Option<String>,
            }
            let req: SpaceTextExport = parse_json_body(body)?;
            if !req.user_consented {
                return Err(DaemonError::ConsentRequired);
            }
            core.export_own_space_posts(space_id, req.selection).await
        }
        ("POST", ["api", "v1", "spaces", space_id, "remove-local"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct RemoveLocalSpace {
                confirm: bool,
                review: serde_json::Value,
            }
            let req: RemoveLocalSpace = parse_json_body(body)?;
            if !req.confirm {
                return Err(DaemonError::InvalidInput(
                    "Confirm removal from this vault first.".into(),
                ));
            }
            core.remove_local_space(space_id, &req.review).await
        }
        ("POST", ["api", "v1", "spaces", "join"]) => {
            let req: JoinSpaceRequest = parse_json_body(body)?;
            to_val(core.join_space(req).await?)
        }
        ("POST", ["api", "v1", "spaces", space_id, "channels"]) => {
            let req: CreateChannelRequest = parse_json_body(body)?;
            to_val(core.create_channel(space_id, req).await?)
        }
        ("POST", ["api", "v1", "spaces", space_id, "invite-review"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ReviewRecipient {
                contact_id: String,
            }
            let req: ReviewRecipient = parse_json_body(body)?;
            core.review_space_invitation(space_id, &req.contact_id)
                .await
        }
        ("POST", ["api", "v1", "spaces", space_id, "invite-reviewed"]) => {
            let req: InviteSpaceMemberRequest = parse_json_body(body)?;
            if !req.review.as_ref().is_some_and(|review| {
                review.space_id.is_some()
                    && review.space_name.is_some()
                    && review.legacy_record.is_some()
                    && review.contact_id.is_some()
            }) {
                return Err(DaemonError::InvalidInput(
                    "review this Space invitation first".into(),
                ));
            }
            to_val(core.invite_space_member(space_id, req).await?)
        }
        ("POST", ["api", "v1", "spaces", space_id, "revoke-review"]) => {
            let req: RevokeSpaceMemberRequest = parse_json_body(body)?;
            core.review_space_revocation(space_id, &req.member_id).await
        }
        ("POST", ["api", "v1", "spaces", space_id, "revoke-reviewed"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct ReviewedRemoval {
                member_id: String,
                review: serde_json::Value,
                confirm: bool,
            }
            let req: ReviewedRemoval = parse_json_body(body)?;
            if !req.confirm || !req.review.is_object() {
                return Err(DaemonError::InvalidInput(
                    "Review and confirm this Space member removal first.".into(),
                ));
            }
            let target = RevokeSpaceMemberRequest {
                member_id: req.member_id,
            };
            to_val(
                core.revoke_space_member(space_id, target, Some(&req.review))
                    .await?,
            )
        }
        ("POST", ["api", "v1", "spaces", space_id, "lift-revocation"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct LiftRevocation {
                member_id: String,
                expected_epoch: u64,
            }
            let req: LiftRevocation = parse_json_body(body)?;
            to_val(
                core.lift_space_revocation(space_id, &req.member_id, req.expected_epoch)
                    .await?,
            )
        }

        ("GET", ["api", "v1", "channels", channel_id, "messages"]) => {
            to_val(core.list_channel_messages(channel_id).await?)
        }
        ("POST", ["api", "v1", segment @ ("channels" | "spaces"), id, "search"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SearchRequest {
                query: String,
                before: Option<String>,
            }
            let req: SearchRequest = parse_json_body(body)?;
            let query = Zeroizing::new(req.query);
            let scope = if *segment == "channels" {
                SavedHistorySearch::Channel(id.to_string())
            } else {
                SavedHistorySearch::Space(id.to_string())
            };
            core.search_saved_history(&query, scope, req.before.as_deref())
                .await
        }
        ("POST", ["api", "v1", "channels", channel_id, "send"]) => {
            let req: SendChannelMessageRequest = parse_json_body(body)?;
            to_val(core.send_channel_message(channel_id, req).await?)
        }

        ("POST", ["api", "v1", "messages", msg_id, "react"]) => {
            let req: ReactMessageRequest = parse_json_body(body)?;
            to_val(core.react_message(msg_id, req).await?)
        }
        ("POST", ["api", "v1", "messages", msg_id, "edit"]) => {
            let req: EditMessageRequest = parse_json_body(body)?;
            to_val(core.edit_message(msg_id, req).await?)
        }
        ("POST", ["api", "v1", "messages", msg_id, "retry"]) => {
            Ok(json!({ "retry_scheduled": core.request_dm_retry(msg_id).await? }))
        }
        ("POST", ["api", "v1", "messages", msg_id, "delete"]) => {
            to_val(core.delete_message(msg_id).await?)
        }
        ("GET", ["api", "v1", "messages", msg_id, "delete-for-me"]) => {
            core.review_received_dm_removal(msg_id).await
        }
        ("POST", ["api", "v1", "messages", msg_id, "delete-for-me"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct RemoveReceivedDm {
                confirm: bool,
                review: serde_json::Value,
            }
            let req: RemoveReceivedDm = parse_json_body(body)?;
            if !req.confirm {
                return Err(DaemonError::ConsentRequired);
            }
            core.remove_received_dm(msg_id, &req.review).await
        }
        (
            "GET",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                "video-copy-status",
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            to_val(core.video_copy_status(msg_id, index).await?)
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("video-save-while-playing"
                | "start-video-save-if-idle"
                | "retry-video-save"),
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            let status = match *action {
                "retry-video-save" => core.retry_video_save(msg_id, index).await?,
                "start-video-save-if-idle" => {
                    core.set_video_retention(msg_id, index, VideoSaveAction::StartIfIdle)
                        .await?
                }
                _ => {
                    let req: VideoRetentionRequest = parse_json_body(body)?;
                    let action = if req.enabled {
                        VideoSaveAction::Start
                    } else {
                        VideoSaveAction::Cancel
                    };
                    core.set_video_retention(msg_id, index, action).await?
                }
            };
            to_val(status)
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("check-video-relays" | "check-relays"),
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            let request: RelayProbeRequest = parse_json_body(body)?;
            let status = core
                .check_attachment_relays(msg_id, index, request, *action == "check-video-relays")
                .await?;
            to_val(status)
        }
        ("GET", ["api", "v1", "offline-saves"]) => core.list_offline_saves().await,
        (
            "POST",
            [
                "api",
                "v1",
                "offline-saves",
                id,
                action @ ("retry" | "cancel"),
            ],
        ) => {
            let id = id
                .parse::<i64>()
                .map_err(|_| DaemonError::InvalidInput("invalid offline save ID".into()))?;
            core.change_offline_save(id, *action == "retry").await?;
            Ok(json!({"ok": true}))
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("keep-offline" | "queue-offline"),
            ],
        ) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct KeepOfflineRequest {
                #[serde(default)]
                user_consented: bool,
            }
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            let request: KeepOfflineRequest = parse_json_body(body)?;
            if *action == "queue-offline" {
                let id = core
                    .queue_offline_save(msg_id, index, request.user_consented)
                    .await?;
                return Ok(json!({"id":id}));
            }
            core.keep_dm_attachment_offline(msg_id, index, request.user_consented)
                .await?;
            Ok(json!({ "available_offline": true }))
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                "remove-local",
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".to_string()))?;
            let removed_chunks = core.remove_local_attachment(msg_id, index).await?;
            Ok(json!({ "removed_chunks": removed_chunks }))
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("restore-relay-copy"
                | "verify-relay-copy"
                | "seed"
                | "restore-relay-copy-to"
                | "handoff-relay-copy"
                | "repair-relay-copy"
                | "schedule-relay-repair"),
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            if *action == "verify-relay-copy" {
                return to_val(
                    core.verify_relay_copy(msg_id, index, parse_json_body(body)?)
                        .await?,
                );
            }
            if *action == "seed" {
                let id = core
                    .start_media_seed(msg_id, index, parse_json_body(body)?)
                    .await?;
                return Ok(json!({ "id": id }));
            }
            if *action == "schedule-relay-repair" {
                let id = core
                    .schedule_relay_repair(msg_id, index, parse_json_body(body)?)
                    .await?;
                return Ok(json!({ "id": id }));
            }
            let (consent, route, include_details) = match *action {
                "handoff-relay-copy" => {
                    let request: HandoffRelayCopyRequest = parse_json_body(body)?;
                    (
                        request.user_consented,
                        RelayCopyRoute::BetweenRelays {
                            source: request.source_relay,
                            destination: request.destination_relay,
                            expected_vault_lock_generation: request.expected_vault_lock_generation,
                        },
                        request.include_details,
                    )
                }
                "restore-relay-copy-to" | "repair-relay-copy" => {
                    let request: RestoreRelayCopyToRequest = parse_json_body(body)?;
                    let route = if *action == "repair-relay-copy" {
                        RelayCopyRoute::ChooseSource(request.relay_spec)
                    } else {
                        RelayCopyRoute::Local(Some(request.relay_spec))
                    };
                    (request.user_consented, route, request.include_details)
                }
                _ => {
                    let request: RestoreRelayCopyRequest = parse_json_body(body)?;
                    (
                        request.user_consented,
                        RelayCopyRoute::Local(None),
                        request.include_details,
                    )
                }
            };
            to_val(
                core.restore_relay_copy(msg_id, index, consent, route, include_details)
                    .await?,
            )
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("share-to-dm" | "share-to-dm-once"),
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            let (request, operation_id) = if *action == "share-to-dm-once" {
                let request: ShareDmAttachmentOnceRequest = parse_json_body(body)?;
                (request.share, Some(request.operation_id))
            } else {
                (parse_json_body(body)?, None)
            };
            to_val(
                core.share_dm_attachment(msg_id, index, request, operation_id.as_deref())
                    .await?,
            )
        }
        (
            "POST",
            [
                "api",
                "v1",
                "messages",
                msg_id,
                "attachments",
                index,
                action @ ("preview-saved-gif"
                | "preview-relay-gif"
                | "preview-image"
                | "stage-saved-gif"
                | "stage-saved-video"
                | "stage-saved-image"
                | "stage-saved-commons"),
            ],
        ) => {
            let index = index
                .parse::<usize>()
                .map_err(|_| DaemonError::InvalidInput("invalid attachment index".into()))?;
            let (request, commons_file, upload_cid) = match *action {
                "preview-saved-gif" => {
                    return to_val(
                        core.preview_saved_dm_image(msg_id, index, SavedDmImage::Gif, false)
                            .await?,
                    );
                }
                "preview-relay-gif" => {
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct RelayGifPreviewRequest {
                        #[serde(default)]
                        user_consented: bool,
                    }
                    let request: RelayGifPreviewRequest = parse_json_body(body)?;
                    if !request.user_consented {
                        return Err(DaemonError::ConsentRequired);
                    }
                    return to_val(
                        core.preview_saved_dm_image(msg_id, index, SavedDmImage::Gif, true)
                            .await?,
                    );
                }
                "preview-image" => {
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct ImagePreviewRequest {
                        blob_cid: String,
                        #[serde(default)]
                        allow_relay: bool,
                        #[serde(default)]
                        user_consented: bool,
                    }
                    let request: ImagePreviewRequest = parse_json_body(body)?;
                    if request.allow_relay && !request.user_consented {
                        return Err(DaemonError::ConsentRequired);
                    }
                    return to_val(
                        core.preview_saved_dm_image(
                            msg_id,
                            index,
                            SavedDmImage::Still(&request.blob_cid),
                            request.allow_relay,
                        )
                        .await?,
                    );
                }
                "stage-saved-commons" => {
                    let request: StageSavedCommonsRequest = parse_json_body(body)?;
                    (request.stage, Some(request.file), None)
                }
                "stage-saved-video" | "stage-saved-image" => {
                    let request: StageSavedUploadRequest = parse_json_body(body)?;
                    (request.stage, None, Some(request.blob_cid))
                }
                _ => (parse_json_body(body)?, None, None),
            };
            let selection = if let Some(file) = &commons_file {
                SavedDmMedia::Commons {
                    url: &file.url,
                    expected_revision: file.expected_revision.as_ref(),
                }
            } else if let Some(cid) = &upload_cid {
                if *action == "stage-saved-image" {
                    SavedDmMedia::UploadedImage(cid)
                } else {
                    SavedDmMedia::UploadedVideo(cid)
                }
            } else {
                SavedDmMedia::Gif
            };
            let read_source = if request.allow_relay {
                MediaReadSource::PreferLocal
            } else {
                MediaReadSource::Local
            };
            to_val(
                core.stage_saved_dm_attachment(
                    msg_id,
                    index,
                    request.share,
                    selection,
                    read_source,
                )
                .await?,
            )
        }

        ("POST", ["api", "v1", "typing"]) => {
            let req: TypingRequest = parse_json_body(body)?;
            to_val(core.send_typing(req).await?)
        }
        ("POST", ["api", "v1", "dms", contact_id, "watch-sync"]) => {
            let req = parse_json_body(body)?;
            core.send_watch_sync(contact_id, req).await?;
            Ok(json!({ "sent": true }))
        }
        ("POST", ["api", "v1", "channels", channel_id, "watch-sync"]) => {
            let sent = core
                .send_channel_watch(channel_id, parse_json_body(body)?)
                .await?;
            Ok(json!({ "sent": sent }))
        }

        ("GET", ["api", "v1", "media", "seeds"]) => core.list_media_seeds().await,
        ("POST", ["api", "v1", "media", "withdraw-seed"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Withdrawal {
                id: String,
            }
            let request: Withdrawal = parse_json_body(body)?;
            core.withdraw_media_seed(&request.id).await?;
            Ok(json!({ "ok": true }))
        }
        ("GET", ["api", "v1", "media", "relay-repairs"]) => {
            Ok(json!({ "jobs": core.list_relay_repairs().await? }))
        }
        ("POST", ["api", "v1", "media", "relay-repair-standby"]) => {
            core.set_repair_standby(parse_json_body(body)?).await?;
            Ok(json!({ "ok": true }))
        }
        ("POST", ["api", "v1", "media", "cancel-relay-repair"]) => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Request {
                id: i64,
            }
            let request: Request = parse_json_body(body)?;
            if request.id <= 0 {
                return Err(DaemonError::InvalidInput(
                    "invalid repair schedule ID".into(),
                ));
            }
            core.cancel_relay_repair(request.id).await?;
            Ok(json!({ "cancelled": true }))
        }
        ("POST", ["api", "v1", "media", "upload"]) => {
            let req: MediaUploadRequest = parse_json_body(body)?;
            to_val(core.upload_media(req).await?)
        }
        ("POST", ["api", "v1", "media", "download"]) => {
            let req: MediaDownloadRequest = parse_json_body(body)?;
            to_val(core.download_media(req).await?)
        }
        ("POST", ["api", "v1", "media", "local-preview"]) => {
            let mut req: MediaDownloadRequest = parse_json_body(body)?;
            req.local_only = true;
            req.cache_on_disk = false;
            match core.download_media(req).await {
                Ok(preview) => to_val(preview),
                Err(DaemonError::NotFound(_)) => Ok(json!({ "available_offline": false })),
                Err(err) => Err(err),
            }
        }
        ("POST", ["api", "v1", "media", "list-local"]) => {
            to_val(core.list_local_media(parse_json_body(body)?).await?)
        }
        ("POST", ["api", "v1", "media", "release-draft"]) => {
            let released = core.release_media_draft(parse_json_body(body)?).await?;
            Ok(json!({ "released": released }))
        }
        ("POST", ["api", "v1", "media", "cleanup-preview"]) => {
            to_val(core.cleanup_local_media(None).await?)
        }
        ("POST", ["api", "v1", "media", "reclaim-expired-relay"]) => {
            let request: RelayCleanupRequest = parse_json_body(body)?;
            let report = core.reclaim_expired_relay(request.user_consented).await?;
            Ok(json!({"replicas_removed": report.replicas_removed,
                "ciphertext_bytes_freed": report.ciphertext_bytes_freed}))
        }
        ("POST", ["api", "v1", "media", "cleanup"]) => to_val(
            core.cleanup_local_media(Some(parse_json_body(body)?))
                .await?,
        ),
        ("POST", ["api", "v1", "media", "commons", "search"]) => {
            core.search_commons_media(
                parse_json_body(body)?,
                crate::commons_media::CommonsSearchKind::Gif,
            )
            .await
        }
        (
            "POST",
            [
                "api",
                "v1",
                "media",
                "commons",
                format @ ("video" | "images"),
                "search",
            ],
        ) => {
            use crate::commons_media::CommonsSearchKind;
            let kind = if *format == "images" {
                CommonsSearchKind::Image
            } else {
                CommonsSearchKind::Video
            };
            core.search_commons_media(parse_json_body(body)?, kind)
                .await
        }
        ("POST", ["api", "v1", "media", "commons", "preview"]) => {
            core.preview_commons_file(parse_json_body(body)?, crate::commons_media::MediaKind::Gif)
                .await
        }
        ("POST", ["api", "v1", "media", "commons", "acquire"]) => to_val(
            core.acquire_commons_file(parse_json_body(body)?, crate::commons_media::MediaKind::Gif)
                .await?,
        ),
        ("POST", ["api", "v1", "media", "commons", "video", "preview"]) => {
            core.preview_commons_file(
                parse_json_body(body)?,
                crate::commons_media::MediaKind::Webm,
            )
            .await
        }
        ("POST", ["api", "v1", "media", "commons", "video", "acquire"]) => to_val(
            core.acquire_commons_file(
                parse_json_body(body)?,
                crate::commons_media::MediaKind::Webm,
            )
            .await?,
        ),
        (
            "POST",
            [
                "api",
                "v1",
                "media",
                "commons",
                format @ ("png" | "jpeg"),
                action @ ("preview" | "acquire"),
            ],
        ) => {
            use crate::commons_media::MediaKind;
            let kind = if *format == "png" {
                MediaKind::Png
            } else {
                MediaKind::Jpeg
            };
            if *action == "preview" {
                core.preview_commons_file(parse_json_body(body)?, kind)
                    .await
            } else {
                to_val(
                    core.acquire_commons_file(parse_json_body(body)?, kind)
                        .await?,
                )
            }
        }
        ("POST", ["api", "v1", "embeds", "unfurl"]) => {
            if cfg!(target_os = "android") {
                return Err(DaemonError::Forbidden(
                    "link previews are unavailable in the Android test build".into(),
                ));
            }
            let req: UnfurlRequest = parse_json_body(body)?;
            to_val(
                core.preview_in_vault(req.user_consented, crate::unfurl::unfurl_with_consent(&req))
                    .await?,
            )
        }

        ("GET", ["api", "v1", "calls", "active"]) => to_val(core.list_active_calls().await?),
        ("POST", ["api", "v1", "calls", "join"]) => {
            let req: CallRoomRequest = parse_json_body(body)?;
            to_val(core.join_call(req).await?)
        }
        ("POST", ["api", "v1", "calls", "leave"]) => {
            let req: CallRoomRequest = parse_json_body(body)?;
            to_val(core.leave_call(req).await?)
        }
        ("POST", ["api", "v1", "calls", "frame"]) => {
            let req: SendCallFrameRequest = parse_json_body(body)?;
            to_val(core.send_call_frame(req).await?)
        }

        _ => Err(DaemonError::NotFound("unknown endpoint".to_string())),
    }
}

async fn stream_ndjson_events(
    stream: &mut TcpStream,
    core: &DaemonCore,
    shutdown_rx: watch::Receiver<bool>,
    paired_generation: Option<u64>,
    registration: Option<Weak<()>>,
) -> Result<()> {
    let rx = core.subscribe_events();
    let mut vault_locks = core.subscribe_vault_locks();
    let mut initial = core.initial_peer_status_event().await;
    let current = *vault_locks.borrow_and_update();
    if paired_generation.is_some_and(|generation| generation != current) {
        return write_ui_error_response(stream, &DaemonError::VaultLocked).await;
    }
    initial.data["vault_lock_generation"] = json!(current);
    write_event_stream(
        stream,
        &initial,
        rx,
        vault_locks,
        shutdown_rx,
        paired_generation.is_some(),
        registration,
    )
    .await
}

async fn write_event_stream(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    initial: &DaemonEvent,
    mut rx: broadcast::Receiver<DaemonEvent>,
    mut vault_locks: watch::Receiver<u64>,
    mut shutdown_rx: watch::Receiver<bool>,
    close_on_vault_lock: bool,
    registration: Option<Weak<()>>,
) -> Result<()> {
    let headers = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/x-ndjson\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Cache-Control: no-store\r\n",
        "X-Content-Type-Options: nosniff\r\n",
        "Connection: close\r\n",
        "\r\n"
    );
    write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[headers.as_bytes()]).await?;
    write_ndjson_chunk(stream, initial).await?;
    // An opening or failed stream cannot vouch for the replacement browser.
    // This reference also drops on cancellation and early disconnect.
    let connected = registration.as_ref().and_then(Weak::upgrade);

    let mut disconnect_probe = [0u8; 16];
    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            Ok(()) = vault_locks.changed() => {
                let generation = *vault_locks.borrow_and_update();
                let event = DaemonEvent {
                    event: "vault_locked".into(),
                    data: json!({"vault_lock_generation": generation}),
                };
                write_ndjson_chunk(stream, &event).await?;
                if close_on_vault_lock {
                    break;
                }
            }
            read_res = stream.read(&mut disconnect_probe) => {
                match read_res {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            recv_res = rx.recv() => {
                match recv_res {
                    Ok(ev) => write_ndjson_chunk(stream, &ev).await?,
                    Err(_) => {
                        // The browser reloads authoritative snapshots on reconnect.
                        // Continuing across a gap could hide a removal or deletion.
                        break;
                    }
                }
            }
        }
    }

    drop(connected);
    write_http_parts(stream, STREAM_WRITE_TIMEOUT, &[b"0\r\n\r\n"]).await
}

async fn write_ndjson_chunk(
    stream: &mut (impl AsyncWrite + Unpin),
    ev: &DaemonEvent,
) -> Result<()> {
    let mut line = Zeroizing::new(serde_json::to_vec(ev)?);
    line.push(b'\n');
    let mut chunk_hdr = String::with_capacity(16);
    let _ = write!(chunk_hdr, "{:x}\r\n", line.len());
    write_http_parts(
        stream,
        STREAM_WRITE_TIMEOUT,
        &[chunk_hdr.as_bytes(), &line, b"\r\n"],
    )
    .await
}

async fn write_http_parts(
    stream: &mut (impl AsyncWrite + Unpin),
    timeout: Duration,
    parts: &[&[u8]],
) -> Result<()> {
    tokio::time::timeout(timeout, async {
        for part in parts {
            stream.write_all(part).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| DaemonError::RequestTimeout)??;
    Ok(())
}

async fn write_error_response(stream: &mut TcpStream, err: &DaemonError) -> Result<()> {
    let (code, reason, err_tag) = err.http_status();
    write_json_response(stream, code, reason, &json!({ "error": err_tag })).await
}

async fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    payload: &T,
) -> Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(payload)?);
    let mut head = String::with_capacity(256);
    let _ = write!(
        head,
        "HTTP/1.1 {status_code} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\
         \r\n",
        body.len()
    );
    write_http_parts(stream, RESPONSE_WRITE_TIMEOUT, &[head.as_bytes(), &body]).await
}

fn to_val<T: Serialize>(val: T) -> Result<serde_json::Value> {
    Ok(serde_json::to_value(val)?)
}

fn parse_json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T> {
    let slice = if body.iter().all(u8::is_ascii_whitespace) {
        b"{}".as_slice()
    } else {
        body
    };
    serde_json::from_slice(slice)
        .map_err(|_| DaemonError::InvalidInput("invalid JSON request body".to_string()))
}

fn contains_forbidden_query(raw_target: &str) -> bool {
    if raw_target.contains('?') {
        return true;
    }
    let bytes = raw_target.as_bytes();
    bytes
        .windows(3)
        .any(|w| w[0] == b'%' && w[1] == b'3' && (w[2] == b'f' || w[2] == b'F'))
}

fn find_header<'a>(headers: &'a [(String, String)], lower_name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == lower_name)
        .map(|(_, v)| v.as_str())
}

fn is_http_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

fn parse_http_field(line: &str) -> Result<(&str, &str)> {
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| DaemonError::InvalidInput("malformed HTTP header".into()))?;
    if !is_http_token(name)
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\t')
    {
        return Err(DaemonError::InvalidInput("malformed HTTP header".into()));
    }
    Ok((name, value.trim_matches([' ', '\t'])))
}

fn is_single_http_field(name: &str) -> bool {
    // These fields affect framing, access, origin checks, or route behavior.
    matches!(
        name,
        "content-length"
            | "transfer-encoding"
            | "host"
            | "origin"
            | "cookie"
            | "expect"
            | "content-type"
            | "range"
            | "sec-fetch-site"
            | "sec-fetch-dest"
            | "x-wbg-capability"
            | "x-wbg-ui-request"
            | "x-wbg-ui-session"
            | "x-wbg-ui-bootstrap"
    )
}

async fn read_http_headers(stream: &mut TcpStream) -> Result<Option<ParsedHttpRequest>> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        let read_limit = (MAX_HEADER_BYTES - buf.len()).min(chunk.len());
        if read_limit == 0 {
            return Err(DaemonError::InvalidInput(
                "HTTP header block too large".to_string(),
            ));
        }
        let n = stream.read(&mut chunk[..read_limit]).await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(DaemonError::InvalidInput(
                "incomplete HTTP request headers".to_string(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_bytes = &buf[..header_end];
    let body_prefix = buf[header_end + 4..].to_vec();
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| DaemonError::InvalidInput("non-UTF-8 HTTP headers".to_string()))?;

    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| DaemonError::InvalidInput("missing HTTP request line".to_string()))?;
    let mut parts = request_line.split(' ');
    let method = parts
        .next()
        .ok_or_else(|| DaemonError::InvalidInput("missing HTTP method".to_string()))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| DaemonError::InvalidInput("missing HTTP request target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| DaemonError::InvalidInput("missing HTTP version".to_string()))?;
    if !is_http_token(&method)
        || raw_target.is_empty()
        || raw_target.bytes().any(|byte| byte.is_ascii_control())
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return Err(DaemonError::InvalidInput(
            "unsupported HTTP request line".to_string(),
        ));
    }

    let mut headers = Vec::with_capacity(16);
    for line in lines {
        let (name, value) = parse_http_field(line)?;
        let name = name.to_ascii_lowercase();
        if is_single_http_field(&name) && find_header(&headers, &name).is_some() {
            return Err(DaemonError::InvalidInput(
                "duplicate HTTP request header".into(),
            ));
        }
        headers.push((name, value.to_string()));
    }
    let body_length = BodyLength::from_headers(&headers, version)?;

    Ok(Some(ParsedHttpRequest {
        method,
        raw_target,
        headers,
        body_length,
        body_prefix,
    }))
}

async fn receive_api_body<'a>(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    length: BodyLength,
    prefix: Vec<u8>,
    large_body_slots: &'a Semaphore,
) -> Result<AcceptedBody<'a>> {
    let slot = length.admit(large_body_slots)?;
    if find_header(headers, "expect")
        .is_some_and(|expect| expect.eq_ignore_ascii_case("100-continue"))
    {
        write_http_parts(
            stream,
            STREAM_WRITE_TIMEOUT,
            &[b"HTTP/1.1 100 Continue\r\n\r\n"],
        )
        .await?;
    }
    let bytes = tokio::time::timeout(BODY_READ_TIMEOUT, read_http_body(stream, length, prefix))
        .await
        .map_err(|_| DaemonError::RequestTimeout)??;
    Ok(AcceptedBody {
        bytes,
        _large_body_slot: slot,
    })
}

async fn read_http_body(
    stream: &mut TcpStream,
    length: BodyLength,
    prefix: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>> {
    let BodyLength::Fixed(content_len) = length else {
        return read_chunked_body(stream, prefix).await;
    };
    let mut prefix = Zeroizing::new(prefix);
    if prefix.len() >= content_len {
        prefix.truncate(content_len);
        return Ok(prefix);
    }

    let remaining = content_len - prefix.len();
    prefix.reserve(remaining);
    let start_pos = prefix.len();
    prefix.resize(content_len, 0);
    stream.read_exact(&mut prefix[start_pos..]).await?;
    Ok(prefix)
}

async fn read_chunked_body(stream: &mut TcpStream, prefix: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(prefix);
    let mut assembled = Zeroizing::new(Vec::new());
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = read_chunk_line(stream, &mut buf, &mut tmp, MAX_CHUNK_LINE_BYTES).await?;

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| DaemonError::InvalidInput("invalid chunk size UTF-8".into()))?;
        let hex_part = size_line
            .split_once(';')
            .map_or(size_line, |(size, _)| size.trim_end_matches([' ', '\t']));
        if !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(DaemonError::InvalidInput("invalid chunk hex size".into()));
        }
        let chunk_size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| DaemonError::InvalidInput("invalid chunk hex size".into()))?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            // Consume the terminal blank line. Trailers never change accepted request headers.
            let mut remaining = MAX_HEADER_BYTES;
            loop {
                let limit = remaining.checked_sub(2).ok_or_else(|| {
                    DaemonError::InvalidInput("HTTP trailer block too large".into())
                })?;
                let line_end = read_chunk_line(stream, &mut buf, &mut tmp, limit).await?;
                if line_end == 0 {
                    break;
                }
                let trailer = std::str::from_utf8(&buf[..line_end])
                    .map_err(|_| DaemonError::InvalidInput("non-UTF-8 HTTP trailer".into()))?;
                parse_http_field(trailer)?;
                remaining -= line_end + 2;
                buf.drain(..line_end + 2);
            }
            break;
        }
        if assembled.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(DaemonError::PayloadTooLarge);
        }

        while buf.len() < chunk_size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(DaemonError::InvalidInput("truncated chunk payload".into()));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(DaemonError::InvalidInput("missing chunk CRLF".into()));
        }
        assembled.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..chunk_size + 2);
    }

    Ok(assembled)
}

async fn read_chunk_line(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    scratch: &mut [u8],
    limit: usize,
) -> Result<usize> {
    loop {
        if let Some(end) = find_crlf(buf)
            && end <= limit
        {
            return Ok(end);
        }
        if buf.len() >= limit + 2 {
            return Err(DaemonError::InvalidInput(
                "chunked body line too large".into(),
            ));
        }
        let n = stream.read(scratch).await?;
        if n == 0 {
            return Err(DaemonError::InvalidInput("truncated chunked body".into()));
        }
        buf.extend_from_slice(&scratch[..n]);
    }
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn split_and_decode_path(raw_target: &str) -> Result<Vec<String>> {
    if !raw_target.starts_with('/') {
        return Err(DaemonError::InvalidInput(
            "HTTP target must begin with '/'".to_string(),
        ));
    }
    let mut out = Vec::new();
    for raw_seg in raw_target.split('/') {
        if raw_seg.is_empty() {
            continue;
        }
        let decoded = percent_decode_segment(raw_seg)?;
        if decoded == "." || decoded == ".." || decoded.contains('/') || decoded.contains('\0') {
            return Err(DaemonError::InvalidInput(
                "forbidden path traversal segment".to_string(),
            ));
        }
        out.push(decoded);
    }
    Ok(out)
}

pub(crate) fn percent_decode_segment(seg: &str) -> Result<String> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(DaemonError::InvalidInput(
                    "incomplete percent escape in path".to_string(),
                ));
            }
            let hi = hex_nibble(bytes[idx + 1])?;
            let lo = hex_nibble(bytes[idx + 2])?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| DaemonError::InvalidInput("non-UTF-8 percent-decoded segment".to_string()))
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(DaemonError::InvalidInput(
            "invalid hex digit in percent escape".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_media_requests_are_scoped_to_the_selected_source() {
        let gif = br#"{"url":"https://media.tenor.com/id/file.gif","user_consented":false}"#;
        let video = br#"{"video_id":"abcdefghijk","user_consented":true}"#;
        assert!(!desktop_media_request("gif", gif).unwrap().1);
        assert!(desktop_media_request("video", video).unwrap().1);
        assert!(desktop_media_request("gif", video).is_err());
        assert!(desktop_media_request("video", gif).is_err());
        let oversized = json!({"url": "a".repeat(513), "user_consented": true});
        assert!(matches!(
            desktop_media_request("gif", oversized.to_string().as_bytes()),
            Err(DaemonError::PayloadTooLarge)
        ));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn desktop_ticket_for_firefox_snap_replaces_the_inaccessible_file() {
        use std::os::unix::fs::PermissionsExt;
        let home = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let directory = firefox_snap_directory(home.path()).unwrap();
        assert!(directory.starts_with(home.path().join("snap/firefox/common")));
        assert_eq!(
            directory.metadata().unwrap().permissions().mode() & 0o077,
            0
        );
        let pairing = Arc::new(UiPairing::default());
        let addr = "127.0.0.1:18420".parse().unwrap();
        let launch = |dir: &std::path::Path| {
            let url = pairing.desktop_launch(addr, dir).unwrap();
            reqwest::Url::parse(&url).unwrap().to_file_path().unwrap()
        };
        let old = launch(home.path());
        let path = launch(&directory);
        assert!(!old.exists());
        assert_eq!(path.parent(), Some(directory.as_path()));
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        let ticket = pairing
            .state
            .lock()
            .unwrap()
            .desktop
            .as_ref()
            .unwrap()
            .0
            .clone();
        assert!(
            pairing
                .redeem(ticket.as_bytes(), None, 0, true)
                .unwrap()
                .is_some()
        );
        assert!(!path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn desktop_ticket_rejects_untrusted_firefox_snap_directories() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let home = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let snap = home.path().join("snap");
        let elsewhere = tempfile::tempdir().unwrap();
        symlink(elsewhere.path(), &snap).unwrap();
        assert!(firefox_snap_directory(home.path()).is_err());
        assert!(!elsewhere.path().join("firefox").exists());
        std::fs::remove_file(&snap).unwrap();
        std::fs::create_dir(&snap).unwrap();
        std::fs::set_permissions(&snap, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(firefox_snap_directory(home.path()).is_err());
        assert!(!snap.join("firefox").exists());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn keep_one_browser_checks_the_lock_generation_before_cancelling_both_tickets() {
        let pairing = Arc::new(UiPairing::default());
        let code = pairing.issue().unwrap();
        let (token, _) = pairing
            .redeem(code.as_bytes(), None, 7, false)
            .unwrap()
            .unwrap();
        let id = pairing.session_id(token.as_bytes()).unwrap();
        let _live = pairing
            .event_stream(token.as_bytes(), 7)
            .unwrap()
            .upgrade()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let url = pairing
            .desktop_launch("127.0.0.1:18420".parse().unwrap(), dir.path())
            .unwrap();
        let path = reqwest::Url::parse(&url).unwrap().to_file_path().unwrap();
        let pending = pairing.issue().unwrap();
        let revocations = pairing.revoked.subscribe();
        let (lifetime, _) = pairing.session_access(token.as_bytes()).unwrap();
        let exclusive = pairing.activation.write().await;
        assert!(matches!(
            pairing.revoke_others(&id, 8),
            Err(DaemonError::Conflict(_))
        ));
        let report = pairing.list_sessions(7, true);
        assert_eq!(report["manual_codes_pending"], 1);
        assert_eq!(report["desktop_codes_pending"], 1);
        assert!(path.exists());
        assert_eq!(
            pairing.revoke_others(&id.to_ascii_uppercase(), 7).unwrap(),
            (0, 2)
        );
        assert!(!path.exists());
        assert!(
            pairing
                .redeem(pending.as_bytes(), None, 7, false)
                .unwrap()
                .is_none()
        );
        assert!(!revocations.has_changed().unwrap());
        assert!(!lifetime.has_changed().unwrap());
        assert!(pairing.has_token(token.as_bytes()));
        let report = pairing.list_sessions(7, true);
        assert_eq!(report["manual_codes_pending"], 0);
        assert_eq!(report["desktop_codes_pending"], 0);
        drop(exclusive);
        let _expired = pairing.issue().unwrap();
        pairing
            .state
            .lock()
            .unwrap()
            .pending
            .as_mut()
            .unwrap()
            .expiry = Instant::now();
        assert_eq!(pairing.list_sessions(7, true)["manual_codes_pending"], 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn desktop_ticket_is_private_single_use_and_separate_from_manual_pairing() {
        use std::os::unix::fs::PermissionsExt;
        let pairing = Arc::new(UiPairing::default());
        let manual = pairing.issue().unwrap();
        assert_eq!(pairing.pairing_status(0)["desktop_pending"], false);
        let url = pairing
            .desktop_launch("127.0.0.1:18420".parse().unwrap(), &std::env::temp_dir())
            .unwrap();
        assert_eq!(pairing.pairing_status(0)["desktop_pending"], true);
        let path = reqwest::Url::parse(&url).unwrap().to_file_path().unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
        let ticket = pairing
            .state
            .lock()
            .unwrap()
            .desktop
            .as_ref()
            .unwrap()
            .0
            .clone();
        assert!(!url.contains(ticket.as_str()));
        assert!(
            pairing
                .redeem(manual.as_bytes(), None, 0, true)
                .unwrap()
                .is_none()
        );
        assert!(
            pairing
                .redeem(ticket.as_bytes(), None, 0, false)
                .unwrap()
                .is_none()
        );
        let (desktop, _) = pairing
            .redeem(ticket.as_bytes(), None, 0, true)
            .unwrap()
            .unwrap();
        assert!(pairing.desktop_access(desktop.as_bytes(), 0));
        assert!(!pairing.desktop_access(desktop.as_bytes(), 1));
        assert!(!path.exists());
        assert_eq!(pairing.pairing_status(0)["desktop_pending"], false);
        assert!(
            pairing
                .redeem(ticket.as_bytes(), None, 0, true)
                .unwrap()
                .is_none()
        );
        let (paired, _) = pairing
            .redeem(manual.as_bytes(), None, 0, false)
            .unwrap()
            .unwrap();
        assert!(!pairing.desktop_access(paired.as_bytes(), 0));
        let address = "127.0.0.1:18420".parse().unwrap();
        let temp = std::env::temp_dir();
        let handoff = pairing.desktop_launch(address, &temp).unwrap();
        let path = reqwest::Url::parse(&handoff)
            .unwrap()
            .to_file_path()
            .unwrap();
        let _manual = pairing.issue().unwrap();
        let _exclusive = pairing.activation.write().await;
        assert_eq!(pairing.revoke(), (2, 2));
        assert!(!pairing.desktop_access(desktop.as_bytes(), 0));
        assert!(!path.exists());
        assert!(matches!(
            pairing.issue(),
            Err(DaemonError::LocalRequestBusy)
        ));
        assert!(matches!(
            pairing.desktop_launch(address, &temp),
            Err(DaemonError::LocalRequestBusy)
        ));
    }

    #[tokio::test]
    async fn buffered_responses_share_capacity_and_leave_controls_available() {
        let responses = BufferedResponses::new();
        let attachment = ["api", "v1", "media", "download"];
        let archive = ["api", "v1", "archives", "discord", "10", "20"];
        let first = responses.reserve("POST", &attachment).unwrap().unwrap();
        let _second = responses.reserve("GET", &archive).unwrap().unwrap();
        assert!(matches!(
            responses.reserve("GET", &archive),
            Err(DaemonError::LocalRequestBusy)
        ));
        assert!(
            responses
                .reserve("GET", &["api", "v1", "status"])
                .unwrap()
                .is_none()
        );
        assert!(
            responses
                .reserve("POST", &["api", "v1", "account", "lock"])
                .unwrap()
                .is_none()
        );
        let (locks, session) = watch::channel(0);
        let mut waiting_first = std::pin::pin!(responses.reserve_preview(session.clone()));
        let mut waiting_second = std::pin::pin!(responses.reserve_preview(session.clone()));
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut waiting_first)
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut waiting_second)
                .await
                .is_err()
        );
        assert!(matches!(
            responses.reserve_preview(session).await,
            Err(DaemonError::LocalRequestBusy)
        ));
        drop(first);
        assert!(
            tokio::time::timeout(Duration::from_secs(1), &mut waiting_first)
                .await
                .unwrap()
                .unwrap()
                .is_some()
        );
        locks.send_replace(1);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), &mut waiting_second)
                .await
                .unwrap(),
            Err(DaemonError::VaultLocked)
        ));
        assert_eq!(
            responses.waiting_previews.available_permits(),
            WAITING_LOCAL_PREVIEWS
        );
    }

    #[tokio::test]
    async fn stalled_response_write_expires() {
        let (mut writer, _reader) = tokio::io::duplex(1);
        let result = write_http_parts(&mut writer, Duration::ZERO, &[b"H", b"body"]).await;
        assert!(matches!(result, Err(DaemonError::RequestTimeout)));
    }

    #[tokio::test]
    async fn lagged_event_stream_ends_before_forwarding_any_later_event() {
        let (tx, rx) = broadcast::channel(1);
        let (_locks, locks_rx) = watch::channel(0);
        let (_shutdown, shutdown_rx) = watch::channel(false);
        let event = |kind: &str| DaemonEvent {
            event: kind.into(),
            data: json!({}),
        };
        tx.send(event("space_removed")).unwrap();
        tx.send(event("channel_message")).unwrap();

        let (mut daemon, mut browser) = tokio::io::duplex(4096);
        tokio::time::timeout(
            Duration::from_secs(1),
            write_event_stream(
                &mut daemon,
                &event("peer_status"),
                rx,
                locks_rx,
                shutdown_rx,
                false,
                None,
            ),
        )
        .await
        .expect("lagged stream should finish without a shutdown request")
        .unwrap();
        drop(daemon);
        let mut response = String::new();
        browser.read_to_string(&mut response).await.unwrap();
        assert!(response.contains("\"event\":\"peer_status\""));
        assert!(!response.contains("space_removed"));
        assert!(!response.contains("channel_message"));
        assert!(response.ends_with("0\r\n\r\n"));
    }
}
