//! Default-disabled native operations for the device-recovery client candidate.
//!
//! This module intentionally exposes only the recovery-specific operations
//! from the native implementation. It provides no network transport, caller
//! supplied wrapping key, arbitrary signer, or default product endpoint.

pub use crate::RegisteredRecoveryReviewV2;
pub use crate::integration_evidence::{
    NativeFirstDeviceError, NativeFirstDeviceSessionV1, NativeRecoveryDeleteEvidenceError,
    NativeRecoveryTargetSessionV2, RegisteredRecoveryExportCommitV2,
    RegisteredRecoveryImportCommit, RegisteredRecoveryOfferCommit,
    RegisteredRecoveryTargetReviewV2, confirm_recovery_transfer_v2_custodied_native,
    register_recovery_offer_v2_custodied_native, restore_recovery_offer_v2_custodied_native,
    review_recovery_transfer_v2_custodied_native, review_registered_recovery_v2_custodied_native,
};
pub use wobbegong_secure_identity::VerifiedContact;
pub use wobbegong_secure_recovery_wire::{CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1};
pub use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1 as CanonicalRegisteredRecoveryOfferV1,
    CanonicalRecoverySelectionV1 as CanonicalRegisteredRecoverySelectionV1,
};
