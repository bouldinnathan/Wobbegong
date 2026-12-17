//! Read-only native profile-custodied recovery review.
//!
//! This module is available only through the explicit
//! `native-device-recovery-review` feature, which is disabled by default. It
//! opens the current authenticated identity history while the Linux encrypted
//! repository lends its wrapping keys, checks the caller's expected store
//! anchor, and returns only the bounded display projection. It does not sign,
//! export, transfer, mutate repository state, or enable a product endpoint.

use crate::EndpointError;
use crate::device_recovery_review::{
    RegisteredRecoveryCandidateV2, RegisteredRecoveryReviewV2, review_recovery_candidate_v2,
    review_registered_recovery_v2,
};
use crate::integration_evidence::EvidenceStorageKeys;
use crate::integration_evidence::device_bound_history::open_identity_history_record_v2;
use core::fmt::{Display, Formatter};
use wobbegong_secure_identity::DeviceId;
use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};
use wobbegong_secure_repository_linux::{LinuxEncryptedRepository, LinuxStorageError};

/// Bounded failure from native custody or the read-only endpoint review.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeDeviceRecoveryReviewError {
    /// The current authenticated history or review inputs were rejected.
    Endpoint(EndpointError),
    /// Native encrypted-repository custody failed or became unavailable.
    Storage(LinuxStorageError),
}

impl NativeDeviceRecoveryReviewError {
    /// Returns the original bounded endpoint or native-storage code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Endpoint(error) => error.code(),
            Self::Storage(error) => error.code(),
        }
    }
}

impl Display for NativeDeviceRecoveryReviewError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "native recovery review failed ({})", self.code())
    }
}

impl std::error::Error for NativeDeviceRecoveryReviewError {}

/// Checks one signed target offer against the source profile's current
/// authenticated history while the native repository lends its wrapping keys.
///
/// The history and storage keys remain inside the custody closure. This read-only
/// check does not mint a client reference or authorize approval/export; callers
/// must retain the exact offer under their live resource owner and revalidate at
/// the later review/commit boundary.
///
/// # Errors
///
/// Refuses a stale anchor, unavailable custody/history, invalid source, an
/// already enrolled target, or an expired offer.
pub async fn review_recovery_candidate_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
) -> Result<RegisteredRecoveryCandidateV2, NativeDeviceRecoveryReviewError> {
    let native_anchor = repository.anchor();
    if native_anchor.as_store_anchor() != expected {
        return Err(NativeDeviceRecoveryReviewError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }

    repository
        .with_endpoint_wrapping_keys(native_anchor, |model, wrapping_keys| {
            let keys =
                EvidenceStorageKeys::new(wrapping_keys[0], wrapping_keys[1], wrapping_keys[2])?;
            let history = open_identity_history_record_v2(model, &keys)?;
            review_recovery_candidate_v2(&history, source_device, current_bucket, offer)
        })
        .await
        .map_err(NativeDeviceRecoveryReviewError::Storage)?
        .map_err(NativeDeviceRecoveryReviewError::Endpoint)
}

/// Reviews a registered source history using only the native profile's current
/// wrapping-key custody and the expected authenticated repository anchor.
///
/// The identity history is opened inside the repository custody closure, so
/// neither its storage keys nor its decoded form escape that closure. The
/// returned projection is suitable for display; a transfer operation must
/// independently reload history and revalidate its inputs at commit time.
///
/// # Errors
///
/// Refuses a stale anchor, unavailable custody or history, invalid source,
/// existing target, wrong offer claim, or expired offer.
pub async fn review_registered_recovery_v2_custodied_native(
    repository: &mut LinuxEncryptedRepository,
    expected: StoreAnchor,
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
) -> Result<RegisteredRecoveryReviewV2, NativeDeviceRecoveryReviewError> {
    let native_anchor = repository.anchor();
    if native_anchor.as_store_anchor() != expected {
        return Err(NativeDeviceRecoveryReviewError::Endpoint(
            EndpointError::RepositoryCommitFailure,
        ));
    }

    repository
        .with_endpoint_wrapping_keys(native_anchor, |model, wrapping_keys| {
            review_with_custodied_keys(
                model,
                wrapping_keys,
                source_device,
                current_bucket,
                offer,
                selection,
            )
        })
        .await
        .map_err(NativeDeviceRecoveryReviewError::Storage)?
        .map_err(NativeDeviceRecoveryReviewError::Endpoint)
}

fn review_with_custodied_keys(
    model: &RepositoryContractModel,
    wrapping_keys: [&[u8; 32]; 3],
    source_device: DeviceId,
    current_bucket: u64,
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
) -> Result<RegisteredRecoveryReviewV2, EndpointError> {
    let keys = EvidenceStorageKeys::new(wrapping_keys[0], wrapping_keys[1], wrapping_keys[2])?;
    let history = open_identity_history_record_v2(model, &keys)?;
    review_registered_recovery_v2(&history, source_device, current_bucket, offer, selection)
}
