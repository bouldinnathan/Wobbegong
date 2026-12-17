//! The replacement device's native recovery operations before account unlock.

use super::{
    NativeRecoveryDeleteEvidenceError, RegisteredRecoveryImportCommit,
    RegisteredRecoveryTargetReviewV2, confirm_recovery_transfer_v2_custodied_native,
    confirm_recovery_transfer_with_account_code_v2_custodied_native,
    register_recovery_offer_v2_custodied_native, restore_recovery_offer_v2_custodied_native,
    review_recovery_transfer_v2_custodied_native,
};
use crate::EndpointError;
use wobbegong_secure_identity::{SafetyCode, VerifiedContact};
use wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1;
use wobbegong_secure_repository_linux::{LinuxEncryptedRepository, NativeRepositoryConfig};

const OFFER_LIFETIME_BUCKETS: u64 = 3;

/// Holds one replacement-device recovery offer and its native repository.
///
/// The replacement can display the signed offer, review sealed transfer bytes,
/// and confirm after independently verifying the source account. The session
/// exposes no repository keys or account unlock authority.
pub struct NativeRecoveryTargetSessionV2 {
    repository: LinuxEncryptedRepository,
    offer: CanonicalRecoveryOfferV1,
}

impl NativeRecoveryTargetSessionV2 {
    /// Creates an empty target and registers an offer valid for up to 15 minutes.
    /// Supply the current five-minute Unix bucket from the local clock.
    ///
    /// # Errors
    /// Refuses invalid time, an existing vault, or failed native custody.
    /// If interrupted, use [`Self::resume`] with the same configuration.
    pub async fn create(
        config: NativeRepositoryConfig,
        current_bucket: u64,
    ) -> Result<Self, NativeRecoveryDeleteEvidenceError> {
        let expiry = new_expiry(current_bucket)?;
        let repository = LinuxEncryptedRepository::create_custodied(config)
            .await
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        Self::register(repository, current_bucket, expiry).await
    }

    /// Reopens the same target after interruption or lost display of its offer.
    /// A pristine store can finish registration. A committed pending offer keeps
    /// the original keys and expiry. Start a fresh target for a later attempt
    /// after the pending offer expires.
    ///
    /// # Errors
    /// Refuses missing or incompatible custody, invalid time for new registration,
    /// and stores whose offer or pending recovery roles cannot be authenticated.
    pub async fn resume(
        config: NativeRepositoryConfig,
        current_bucket: u64,
    ) -> Result<Self, NativeRecoveryDeleteEvidenceError> {
        let repository = LinuxEncryptedRepository::open(config)
            .await
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        let model = repository
            .contract_model()
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        if model.has_no_records() {
            return Self::register(repository, current_bucket, new_expiry(current_bucket)?).await;
        }
        Self::restore_pending(repository).await
    }

    /// Opens a pending offer without ever starting registration.
    ///
    /// # Errors
    /// Refuses missing custody or a store without authenticated pending roles.
    pub async fn open_pending(
        config: NativeRepositoryConfig,
    ) -> Result<Self, NativeRecoveryDeleteEvidenceError> {
        let repository = LinuxEncryptedRepository::open(config)
            .await
            .map_err(NativeRecoveryDeleteEvidenceError::Storage)?;
        Self::restore_pending(repository).await
    }

    async fn restore_pending(
        mut repository: LinuxEncryptedRepository,
    ) -> Result<Self, NativeRecoveryDeleteEvidenceError> {
        let anchor = repository.anchor().as_store_anchor();
        let offer = restore_recovery_offer_v2_custodied_native(&mut repository, anchor).await?;
        Ok(Self { repository, offer })
    }

    /// Signed offer to give the trusted device over a channel the user selects.
    #[must_use]
    pub const fn offer(&self) -> &CanonicalRecoveryOfferV1 {
        &self.offer
    }

    /// Reviews the proposed account and history before the user confirms.
    ///
    /// # Errors
    /// Refuses expired or consumed offers, invalid transfers, or lost custody.
    pub async fn review(
        &mut self,
        current_bucket: u64,
        chunks: &[Vec<u8>],
    ) -> Result<RegisteredRecoveryTargetReviewV2, NativeRecoveryDeleteEvidenceError> {
        let anchor = self.repository.anchor().as_store_anchor();
        review_recovery_transfer_v2_custodied_native(
            &mut self.repository,
            anchor,
            current_bucket,
            &self.offer,
            chunks,
        )
        .await
    }

    /// Installs the reviewed bytes for the independently verified account.
    /// Exact retries reconcile the original commit while this session is held.
    ///
    /// # Errors
    /// Refuses a changed review, account, transfer, or custody state.
    pub async fn confirm(
        &mut self,
        current_bucket: u64,
        review: &RegisteredRecoveryTargetReviewV2,
        verified_account: VerifiedContact,
        chunks: &[Vec<u8>],
    ) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
        let anchor = self.repository.anchor().as_store_anchor();
        confirm_recovery_transfer_v2_custodied_native(
            &mut self.repository,
            anchor,
            current_bucket,
            review,
            verified_account,
            &self.offer,
            chunks,
        )
        .await
    }

    /// Installs the reviewed transfer after comparison against the trusted account code.
    ///
    /// # Errors
    /// Refuses a different account code, changed transfer, or native import failure.
    pub async fn confirm_with_account_code(
        &mut self,
        current_bucket: u64,
        review: &RegisteredRecoveryTargetReviewV2,
        compared_account_code: SafetyCode,
        chunks: &[Vec<u8>],
    ) -> Result<RegisteredRecoveryImportCommit, NativeRecoveryDeleteEvidenceError> {
        let anchor = self.repository.anchor().as_store_anchor();
        confirm_recovery_transfer_with_account_code_v2_custodied_native(
            &mut self.repository,
            anchor,
            current_bucket,
            review,
            compared_account_code,
            &self.offer,
            chunks,
        )
        .await
    }

    async fn register(
        mut repository: LinuxEncryptedRepository,
        current_bucket: u64,
        expiry: u64,
    ) -> Result<Self, NativeRecoveryDeleteEvidenceError> {
        let anchor = repository.anchor().as_store_anchor();
        let registered = register_recovery_offer_v2_custodied_native(
            &mut repository,
            anchor,
            current_bucket,
            expiry,
        )
        .await?;
        Ok(Self {
            repository,
            offer: registered.offer().clone(),
        })
    }
}

fn new_expiry(current_bucket: u64) -> Result<u64, NativeRecoveryDeleteEvidenceError> {
    current_bucket
        .checked_add(OFFER_LIFETIME_BUCKETS)
        .filter(|_| current_bucket != 0)
        .ok_or(NativeRecoveryDeleteEvidenceError::Endpoint(
            EndpointError::InvalidExpiry,
        ))
}
