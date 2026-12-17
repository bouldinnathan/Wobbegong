//! Opt-in synthetic restart fixture, outside logical API 1.0.
//!
//! Stores only fixed fixture approval and unread counters, never capabilities,
//! authorization epochs, requests, content or secrets. Bytes are unauthenticated
//! synthetic test data, not a secure profile backup. Filesystem durability and
//! crash recovery belong to the subsequent core storage adapter.

use super::{ApiError, ClientCoreApi, NegotiatedApi, ProfileHandle, ProfileView};

const MAGIC: &[u8; 8] = b"WBG-SYN\0";
const INITIAL_UNREAD: [u32; 3] = [5, 2, 0];
/// Exact current snapshot size; readers must bound input before allocation.
pub const SNAPSHOT_BYTES: usize = 22;

/// Fixed failure categories; input bytes are never included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestartError {
    /// Existing core handle, negotiation or allocation check refused.
    Core(super::ErrorCode),
    /// Wrong magic, length, boolean or impossible fixture counter.
    Malformed,
    /// Unknown format; never silently downgrade or reset it.
    UnsupportedVersion,
}

impl From<ApiError> for RestartError {
    fn from(error: ApiError) -> Self {
        Self::Core(error.code())
    }
}

/// Bounded current-format fixture snapshot. Contains no executable authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot([u8; SNAPSHOT_BYTES]);

impl Snapshot {
    /// Borrows fixed synthetic bytes for the core storage adapter.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SNAPSHOT_BYTES] {
        &self.0
    }
}

/// A newly allocated core and locked profile, with no restored sessions.
pub struct Restored {
    /// Fresh instance; no old process-local capability is accepted.
    pub core: ClientCoreApi,
    /// Fresh locked profile shell.
    pub profile: ProfileView,
    /// True only when the legacy v1 fixture required migration.
    pub migrated: bool,
}

impl ClientCoreApi {
    /// Captures one live synthetic profile without mutating it.
    ///
    /// Lock state and authorization are deliberately omitted. The fixed
    /// unread counters are public fixture values, not real conversation data.
    /// # Errors
    /// Rejects foreign/stale negotiation or profile handles.
    pub fn synthetic_restart_snapshot(
        &self,
        negotiated: NegotiatedApi,
        profile: ProfileHandle,
    ) -> Result<Snapshot, RestartError> {
        self.require_negotiated(negotiated)?;
        let index = self.profile_index(profile)?;
        let state = self.profiles[index]
            .state
            .as_ref()
            .ok_or(RestartError::Malformed)?;
        let mut bytes = [0; SNAPSHOT_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8] = 2;
        bytes[9] = u8::from(state.approved);
        for (slot, value) in bytes[10..]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(state.unread)
        {
            slot.copy_from_slice(&value.to_le_bytes());
        }
        Ok(Snapshot(bytes))
    }
}

/// Restores fixed synthetic state into a fresh, locked core instance.
///
/// Legacy v1 is exactly magic/version/approval (10 bytes), with initial unread
/// counters. V2 additionally stores the three counters. Migration is explicit;
/// no disk writes occur. All parsing completes before any core is allocated.
/// # Errors
/// Refuses malformed/oversized input, unknown versions and impossible fixture
/// counters; forwards core instance-allocation failure. Never resets bad data.
pub fn restore(bytes: &[u8]) -> Result<Restored, RestartError> {
    if bytes.len() < 10 || bytes.len() > SNAPSHOT_BYTES || &bytes[..8] != MAGIC {
        return Err(RestartError::Malformed);
    }
    let migrated = match bytes[8] {
        1 if bytes.len() == 10 => true,
        2 if bytes.len() == SNAPSHOT_BYTES => false,
        1 | 2 => return Err(RestartError::Malformed),
        _ => return Err(RestartError::UnsupportedVersion),
    };
    let approved = match bytes[9] {
        0 => false,
        1 => true,
        _ => return Err(RestartError::Malformed),
    };
    let mut unread = INITIAL_UNREAD;
    if !migrated {
        for (value, chunk) in unread.iter_mut().zip(bytes[10..].as_chunks::<4>().0) {
            *value = u32::from_le_bytes(*chunk);
        }
        if unread
            .iter()
            .zip(INITIAL_UNREAD)
            .any(|(&value, initial)| value != 0 && value != initial)
        {
            return Err(RestartError::Malformed);
        }
    }
    let mut core = ClientCoreApi::new()?;
    let negotiated = core.negotiate(super::CLIENT_CORE_API_VERSION)?;
    let profile = core.create_synthetic_profile(negotiated)?.handle;
    let index = core.profile_index(profile)?;
    let state = core.profiles[index]
        .state
        .as_mut()
        .ok_or(RestartError::Malformed)?;
    state.approved = approved;
    state.unread = unread;
    let profile = core.profile_view(profile)?;
    Ok(Restored {
        core,
        profile,
        migrated,
    })
}
