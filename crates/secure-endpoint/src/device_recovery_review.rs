//! Read-only projection for a registered-device recovery review.
//!
//! This API is behind the explicit `device-recovery-review` feature, which is
//! disabled by default. Callers must load the current authenticated identity
//! history from trusted custody and invoke the review again immediately before
//! source approval. The export operation must independently revalidate all
//! inputs and expiry when it prepares the transfer. This module cannot sign,
//! export, mutate a repository, or enable a product endpoint.

use crate::EndpointError;
use core::fmt::{Debug, Formatter};
use wobbegong_secure_identity::{DeviceId, IdentityRoot, RecoveryAuthority};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1, recovery_claim_v1,
};

/// User-reviewable identity and history scope for a registered-device recovery.
///
/// This summary binds verified account history, one active recovery-capable
/// source device, a fresh target offer, and the exact selected conversations
/// and inclusive retention buckets. It is a display projection only: it neither
/// authorizes nor commits a transfer.
pub struct RegisteredRecoveryReviewV2 {
    identity_root: IdentityRoot,
    recovery_authority: RecoveryAuthority,
    source_device: DeviceId,
    target_device: DeviceId,
    conversations: Vec<[u8; 32]>,
    first_bucket: u64,
    last_bucket: u64,
    expiry_bucket: u64,
}

/// Bounded public identity metadata for one authenticated recovery offer.
///
/// This is a registration preview only. The offer remains owned by the caller,
/// and this value grants no candidate reference, approval, export or transfer
/// authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisteredRecoveryCandidateV2 {
    identity_root: IdentityRoot,
    source_device: DeviceId,
    target_device: DeviceId,
    expiry_bucket: u64,
}

impl RegisteredRecoveryCandidateV2 {
    /// Account under which the unlocked source device can authorize recovery.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Active recovery-capable device that would authorize the offer.
    #[must_use]
    pub const fn source_device(&self) -> DeviceId {
        self.source_device
    }

    /// Newly registered target device named by the signed offer.
    #[must_use]
    pub const fn target_device(&self) -> DeviceId {
        self.target_device
    }

    /// Expiry bucket authenticated by the target signature.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry_bucket
    }
}

impl RegisteredRecoveryReviewV2 {
    /// Public account identity whose device authority and selected history apply.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Separate public authority required to authorize recovery-capability changes.
    #[must_use]
    pub const fn recovery_authority(&self) -> RecoveryAuthority {
        self.recovery_authority
    }

    /// Active recovery-capable device that must approve the transfer.
    #[must_use]
    pub const fn source_device(&self) -> DeviceId {
        self.source_device
    }

    /// Newly registered target device identified by the signed offer.
    #[must_use]
    pub const fn target_device(&self) -> DeviceId {
        self.target_device
    }

    /// Exact conversation identifiers included in the requested recovery.
    #[must_use]
    pub fn conversations(&self) -> &[[u8; 32]] {
        &self.conversations
    }

    /// First inclusive history retention bucket.
    #[must_use]
    pub const fn first_bucket(&self) -> u64 {
        self.first_bucket
    }

    /// Last inclusive history retention bucket.
    #[must_use]
    pub const fn last_bucket(&self) -> u64 {
        self.last_bucket
    }

    /// Exact recovery-offer expiry bucket authenticated by the target signature.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry_bucket
    }
}

impl Debug for RegisteredRecoveryReviewV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("RegisteredRecoveryReviewV2")
            .field("identity_root", &"[redacted]")
            .field("recovery_authority", &"[redacted]")
            .field("source_device", &"[redacted]")
            .field("target_device", &"[redacted]")
            .field("conversation_count", &self.conversations.len())
            .field("bucket_range", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Validates an authenticated offer against the current source identity history.
///
/// `CanonicalRecoveryOfferV1` can only be obtained through the strict recovery
/// wire decoder/constructor, which checks canonical encoding and the pending
/// device signature. `history` must be freshly opened from trusted native
/// custody. The returned fields are safe for bounded display; callers must
/// still retain and later revalidate the exact offer and history before review
/// or export.
///
/// # Errors
///
/// Rejects a source that is missing or cannot authorize recovery, a target
/// already present in the authenticated manifest, or an offer no longer live
/// at `current_bucket`.
pub fn review_recovery_candidate_v2(
    history: &CanonicalIdentityHistoryV2,
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
) -> Result<RegisteredRecoveryCandidateV2, EndpointError> {
    let manifest = history.current_manifest().manifest();
    let target_device = offer.offer().pending_device();
    let source = manifest
        .device(source_device)
        .ok_or(EndpointError::RecoveryTransferRejected)?;
    if !source.is_recovery_capable()
        || manifest.device(target_device).is_some()
        || offer.offer().expiry() <= current_bucket
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(RegisteredRecoveryCandidateV2 {
        identity_root: manifest.identity_root(),
        source_device,
        target_device,
        expiry_bucket: offer.offer().expiry(),
    })
}

/// Validates and summarizes the exact account authority/history a V2 transfer
/// would restore, without signing or mutating either repository.
///
/// Call this after the user selects history and again immediately before source
/// approval. `history` must be the current authenticated history loaded from
/// trusted custody; the export path independently revalidates all inputs and
/// expiry at commit time.
///
/// # Errors
///
/// Rejects a wrong offer claim, expired offer, unknown or non-recovery-capable
/// source device, or a target device already present in the account manifest.
pub fn review_registered_recovery_v2(
    history: &CanonicalIdentityHistoryV2,
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
) -> Result<RegisteredRecoveryReviewV2, EndpointError> {
    let selection = selection.selection();
    let candidate = review_recovery_candidate_v2(history, source_device, current_bucket, offer)?;
    if recovery_claim_v1(offer).map_err(|_| EndpointError::RecoveryTransferRejected)?
        != selection.offer_claim()
    {
        return Err(EndpointError::RecoveryTransferRejected);
    }
    Ok(RegisteredRecoveryReviewV2 {
        identity_root: candidate.identity_root(),
        recovery_authority: history.current_manifest().manifest().recovery_authority(),
        source_device: candidate.source_device(),
        target_device: candidate.target_device(),
        conversations: selection.conversations().to_vec(),
        first_bucket: selection.first_bucket(),
        last_bucket: selection.last_bucket(),
        expiry_bucket: candidate.expiry_bucket(),
    })
}
