//! Recovered-device custody, with separately confirmed recovery authority.

use super::{
    CanonicalIdentityHistoryV2, DeviceId, DeviceManifest, EvidenceDecoder, EvidenceStorageKeys,
    OpaqueStateHandle, REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC, RepositoryContractModel,
    RouteKem, StoreAnchor, TransitionAction, aead_open, device_secrets_aad, encode_strong_history,
    history_digest_handle, installed_device_authorization_statement,
    open_identity_history_record_v2, sealed_value_nonce, verify_pending_device_authorization,
};
use crate::integration_evidence::restore_identity_manifest;
use crate::integration_evidence::restored_roles::{self, RestoredHistory};
use ed25519_dalek::SigningKey;
use hpke::{Deserializable, Serializable, kem::Kem as KemTrait};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use vodozemac::olm::{Account, AccountPickle};
use zeroize::Zeroizing;

#[path = "recovered_device_route_issuance.rs"]
mod route_issuance;
#[path = "recovered_device_routes.rs"]
mod routes;

#[path = "recovered_device_authority.rs"]
mod authority;
use authority::PROMOTED_DEVICE_MAGIC;
pub use authority::PendingRecoveryAuthorityOfferV1;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovered_device.rs"]
mod native;
#[cfg(feature = "native-linux-integration-evidence")]
pub use native::*;

// Tests can exercise real borrowed restoration without exposing private roles.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_incoming_for_test(
    model: &RepositoryContractModel,
    request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<crate::integration_evidence::owned_receive::PreparedOwnedIncoming, RecoveredDeviceError>
{
    let current = native::restore_incoming_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_receive::prepare_native(
        model,
        model.anchor(),
        request,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &current.roles.route,
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_incoming_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_incoming_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

// Tests can exercise real borrowed restoration without exposing private roles.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_incoming_ack_for_test(
    model: &RepositoryContractModel,
    request: &crate::integration_evidence::OwnedIncomingAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<
    crate::integration_evidence::owned_incoming_ack::PreparedOwnedIncomingAck,
    RecoveredDeviceError,
> {
    let current = native::restore_ack_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_incoming_ack::prepare_native(
        model,
        model.anchor(),
        request,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_restored_ack_for_test(
    model: &RepositoryContractModel,
    claim: crate::integration_evidence::OpaqueStateHandle,
    at: crate::ExpiryBucket,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<
    crate::integration_evidence::owned_incoming_ack::PreparedOwnedIncomingAck,
    RecoveredDeviceError,
> {
    let current = native::restore_ack_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_incoming_ack::prepare_restored(
        model,
        model.anchor(),
        claim,
        at,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

// Tests can exercise real borrowed restoration without exposing private roles.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_received_ack_for_test(
    model: &RepositoryContractModel,
    request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<
    crate::integration_evidence::owned_received_ack::PreparedOwnedReceivedAck,
    RecoveredDeviceError,
> {
    let current = native::restore_ack_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_received_ack::prepare_native(
        model,
        model.anchor(),
        request,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &current.roles.route,
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_ack_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_ack_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_carrier_for_test(
    model: &RepositoryContractModel,
    intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
    kind: wobbegong_secure_repository::CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<crate::integration_evidence::owned_carrier_dispatch::Plan, RecoveredDeviceError> {
    let current = native::restore_carrier_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_carrier_dispatch::prepare(
        model,
        model.anchor(),
        intent,
        kind,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_carrier_file_for_test(
    model: &RepositoryContractModel,
    intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_carrier_admission::Working,
    now_ms: u64,
) -> Result<crate::integration_evidence::SealedSubmission, RecoveredDeviceError> {
    let current = native::restore_carrier_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_carrier_dispatch::prepare_file_export(
        model,
        model.anchor(),
        intent,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        now_ms,
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_carrier_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_carrier_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_route_for_test(
    model: &RepositoryContractModel,
    operation: crate::integration_evidence::owned_routes::Operation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<crate::integration_evidence::owned_routes::Prepared, RecoveredDeviceError> {
    let current = native::restore_route_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_routes::prepare(
        model,
        model.anchor(),
        operation,
        keys,
        &crate::integration_evidence::owned_routes::RouteOwner {
            history: &current.history,
            device: current.roles.device,
            route: &current.roles.route,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_route_issuance_for_test(
    model: &RepositoryContractModel,
    operation: crate::integration_evidence::owned_route_issuance::Operation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<crate::integration_evidence::owned_route_issuance::Prepared, RecoveredDeviceError> {
    let current = native::restore_route_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_route_issuance::prepare(
        model,
        model.anchor(),
        operation,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_route_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_route_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_prekey_for_test(
    model: &RepositoryContractModel,
    operation: crate::integration_evidence::owned_prekeys::PrekeyOperation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<crate::integration_evidence::owned_prekeys::PreparedPrekeyOperation, RecoveredDeviceError>
{
    let current = native::restore_prekey_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_prekeys::prepare_operation(
        model,
        model.anchor(),
        operation,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_prekey_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_prekey_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_contact_for_test(
    model: &RepositoryContractModel,
    operation: crate::integration_evidence::owned_contact::ContactOperation<'_>,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<
    crate::integration_evidence::owned_contact::PreparedContactOperation,
    RecoveredDeviceError,
> {
    let current = native::restore_contact_roles(model, model.anchor(), keys, working)?;
    let result = crate::integration_evidence::owned_contact::prepare_operation(
        model,
        model.anchor(),
        operation,
        crate::integration_evidence::owned_contact::ContactOwner {
            history: &current.history,
            device: current.roles.device,
            route_key: &current.roles.route,
            authorization: &current.roles.authorization,
        },
        keys,
    )
    .map_err(|_| RecoveredDeviceError::Fenced);
    drop(current);
    result
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_contact_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_contact_roles(model, model.anchor(), keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

/// Restoring evidence-local roles cannot unlock a production endpoint.
pub const PRODUCTION_RECOVERED_DEVICE_UNLOCK_ENABLED: bool = false;
const MAX_PRIVATE_BYTES: usize = restored_roles::MAX_PRIVATE_BYTES;

/// Content-free ordinary-device restoration errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveredDeviceError {
    /// Explicit key/custody access was not available.
    Unavailable,
    /// State or authentication failed; this handle must not retry.
    Fenced,
}
impl Display for RecoveredDeviceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "recovered-device evidence rejected: {self:?}")
    }
}
impl Error for RecoveredDeviceError {}

/// Evidence-local state; never a live assertion about OS/session locks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveredDeviceUnlockStateV1 {
    /// No roles or public projections are held.
    Locked,
    /// Authentication is in progress, without accessible roles.
    Unlocking,
    /// The ordinary device roles match complete authenticated history.
    Unlocked,
    /// No authority is retained; explicit access may be retried.
    Unavailable,
    /// No authority is retained; locking cannot clear this fence.
    Fenced,
}

// Deliberately no identity-root, recovery-authority or account-deletion key.
struct OrdinaryRoles {
    device: DeviceId,
    authorization: SigningKey,
    olm: Account,
    mls: SigningKey,
    route: <RouteKem as KemTrait>::PrivateKey,
}

struct UnlockedRecoveredRoles {
    roles: OrdinaryRoles,
    history: RestoredHistory,
    recovery_authority: Option<SigningKey>,
}

/// Owns restored roles without raw-key or arbitrary-signing access.
///
/// Ordinary enrollment grants no recovery export. A separate authenticated
/// grant can activate that role without creating a first-device key bundle.
/// The portable seam trusts the caller's wrapping-key custody and external
/// anchor. Lock and failure clear the retained role material.
pub struct RecoveredDeviceUnlockV1 {
    state: RecoveredDeviceUnlockStateV1,
    unlocked: Option<UnlockedRecoveredRoles>,
}

impl Debug for RecoveredDeviceUnlockV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecoveredDeviceUnlockV1([redacted])")
    }
}

impl RecoveredDeviceUnlockV1 {
    /// Constructs a locked evidence owner, without accessing a repository.
    #[must_use]
    pub const fn locked() -> Self {
        Self {
            state: RecoveredDeviceUnlockStateV1::Locked,
            unlocked: None,
        }
    }

    /// Returns only the last observed bounded state.
    #[must_use]
    pub const fn state(&self) -> RecoveredDeviceUnlockStateV1 {
        self.state
    }

    /// Drops private roles and projections; a fence is sticky.
    pub fn lock(&mut self) {
        self.unlocked = None;
        if self.state != RecoveredDeviceUnlockStateV1::Fenced {
            self.state = RecoveredDeviceUnlockStateV1::Locked;
        }
    }

    /// Borrows the authenticated current public manifest while unlocked.
    /// It is not proof of network freshness or a signing capability.
    #[must_use]
    pub fn manifest(&self) -> Option<&DeviceManifest> {
        self.unlocked
            .as_ref()
            .map(|value| value.history.current_manifest().manifest())
    }

    /// Borrows complete schema-26 history while unlocked.
    #[must_use]
    pub fn identity_history(&self) -> Option<&CanonicalIdentityHistoryV2> {
        self.unlocked.as_ref().map(|value| &*value.history)
    }

    /// Returns the ordinary device identity while unlocked.
    #[must_use]
    pub fn local_device(&self) -> Option<DeviceId> {
        self.unlocked.as_ref().map(|value| value.roles.device)
    }

    /// Signs and atomically retains a DM with ordinary recovered-device roles.
    ///
    /// Reauthenticates local custody, the complete known-history extension and
    /// pinned peer history. Discovers committed sessions without caller handles;
    /// returns sealed submissions only, never account administration or raw keys.
    /// This portable model seam is not native custody, receive or carrier sending.
    ///
    /// # Errors
    /// Locked/unavailable owners refuse implicit unlock. Any admitted failure
    /// drops this owner's roles and creates a sticky fence without partial writes.
    pub fn prepare_and_commit_dm_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, RecoveredDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            crate::integration_evidence::owned_dm::Preparation::Owned(request),
            keys,
        )
    }

    /// Commit only the exact immutable draft under fresh restored role/history checks.
    /// The evidence request must match its body, conversation, peer and author;
    /// current author/peer commitments must still equal the original preview.
    /// Routing, prekeys, event/time and retention remain caller-supplied evidence,
    /// not a client command or authenticated route source. No carrier is opened.
    /// # Errors
    /// Original-context drift refuses before signing, encryption or mutation and
    /// fences admitted owners. A locked owner cannot implicitly unlock.
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    pub fn prepare_and_commit_draft_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, RecoveredDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            crate::integration_evidence::owned_dm::Preparation::Draft { draft, request },
            keys,
        )
    }

    /// Resolve all active recipients from authenticated storage in the draft's
    /// exact restored snapshot. No supplied routes, prekeys, author or body.
    /// Event/time remain evidence; no core admission or transport consent.
    /// # Errors
    /// Missing/expired routes, changed context or invalid state fence this owner;
    /// no partial recipient set, older-route fallback or implicit unlock.
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    pub fn prepare_and_commit_stored_draft_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        context: &crate::integration_evidence::ClientStoredDraftSendV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, RecoveredDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            crate::integration_evidence::owned_dm::Preparation::StoredDraft { draft, context },
            keys,
        )
    }

    fn prepare_dm(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, RecoveredDeviceError> {
        use crate::integration_evidence::owned_dm;

        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let commit = owned_dm::prepare_and_commit(
            repository,
            expected,
            input,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(current);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(commit)
    }

    /// Issues persisted public bootstrap keys using only ordinary device roles.
    ///
    /// No account administration, fallback keys, native durability or carrier
    /// publication is granted. Exact latest retries do not create another batch.
    ///
    /// # Errors
    /// Locked owners refuse. Any admitted failure clears roles and fences this
    /// owner; post-commit refusal requires authenticated reopen and exact retry.
    pub fn issue_prekeys_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedPrekeyIssueRequestV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedPrekeyIssueOutcomeV1, RecoveredDeviceError> {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self.prekey_operation(repository, expected, PrekeyOperation::Issue(request), keys)? {
            PrekeyOutcome::Issued(result) => Ok(result),
            PrekeyOutcome::Inventory(_) => Err(RecoveredDeviceError::Fenced),
        }
    }

    /// Reads authenticated local issuance counters, without a store mutation.
    ///
    /// # Errors
    /// Requires explicit wrapping keys and a current, already unlocked owner.
    /// Authentication/continuity failures clear this owner and create a fence.
    pub fn prekey_inventory_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedPrekeyInventoryV1, RecoveredDeviceError> {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self.prekey_operation(repository, expected, PrekeyOperation::Inventory, keys)? {
            PrekeyOutcome::Inventory(result) => Ok(result),
            PrekeyOutcome::Issued(_) => Err(RecoveredDeviceError::Fenced),
        }
    }

    /// Authenticates an incoming sealed DM using ordinary recovered-device roles.
    /// No root/recovery/deletion authority, listener, ACK sending or durability.
    ///
    /// # Errors
    /// Locked owners refuse. Admitted failures clear roles and create a sticky
    /// fence; only explicit authenticated reopen can reconcile a committed retry.
    pub fn receive_and_commit_dm_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, RecoveredDeviceError> {
        use crate::integration_evidence::{owned_dm, owned_receive};
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        owned_receive::preflight(request, known_device, &known_history)
            .map_err(|_| RecoveredDeviceError::Fenced)?;
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let result = owned_receive::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    /// Authenticate an encrypted ACK and atomically credit its original recipient.
    /// No content, ACK-of-ACK, implicit unlock or delivery/durability promotion.
    ///
    /// # Errors
    /// Locked owners refuse; admitted authentication or commit failures fence.
    pub fn receive_and_commit_ack_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, RecoveredDeviceError> {
        use crate::integration_evidence::{owned_dm, owned_received_ack};
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let result = owned_received_ack::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    /// Atomically queues an existing signed ACK through its established session.
    /// No original carrier request, private-key argument beyond wrapping custody,
    /// implicit unlock, network dispatch or acknowledgement-of-ACK is introduced.
    ///
    /// # Errors
    /// Locked owners refuse. An admitted authentication/commit failure fences the
    /// owner; a successful exact retry returns the original sealed queue result.
    pub fn prepare_and_commit_incoming_ack_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &crate::integration_evidence::OwnedIncomingAckRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, RecoveredDeviceError> {
        use crate::integration_evidence::{owned_dm, owned_incoming_ack};
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let result = owned_incoming_ack::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    fn prekey_operation(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        operation: crate::integration_evidence::owned_prekeys::PrekeyOperation<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<crate::integration_evidence::owned_prekeys::PrekeyOutcome, RecoveredDeviceError>
    {
        use crate::integration_evidence::{owned_dm, owned_prekeys};
        if self.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == RecoveredDeviceUnlockStateV1::Fenced {
                RecoveredDeviceError::Fenced
            } else {
                RecoveredDeviceError::Unavailable
            });
        }
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(RecoveredDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        let result = owned_prekeys::execute(
            repository,
            expected,
            operation,
            keys,
            &owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(|_| RecoveredDeviceError::Fenced)?;
        self.unlocked = Some(restored);
        self.state = RecoveredDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    /// Reauthenticates retained import, full history and every private role.
    ///
    /// No state, nonce or identity is created. History may extend the original
    /// authenticated enrollment prefix; the target must still be active and
    /// non-recovery-capable. First-device and legacy formats are never tried.
    /// The content-wrap key is not needed: no account deletion secret is restored.
    ///
    /// # Errors
    /// Missing keys return `Unavailable`. Other refusals erase this handle's
    /// previous roles and create a sticky fence, without changing the repository.
    pub fn unlock(
        &mut self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: Option<&EvidenceStorageKeys<'_>>,
    ) -> Result<(), RecoveredDeviceError> {
        self.unlocked = None;
        if self.state == RecoveredDeviceUnlockStateV1::Fenced {
            return Err(RecoveredDeviceError::Fenced);
        }
        self.state = RecoveredDeviceUnlockStateV1::Unlocking;
        if repository.verify_anchor(expected).is_err() {
            return Err(self.fence());
        }
        let Some(keys) = keys else {
            self.state = RecoveredDeviceUnlockStateV1::Unavailable;
            return Err(RecoveredDeviceError::Unavailable);
        };
        match restore_roles(repository, expected, keys) {
            Ok(roles) => {
                self.unlocked = Some(roles);
                self.state = RecoveredDeviceUnlockStateV1::Unlocked;
                Ok(())
            }
            Err(_) => Err(self.fence()),
        }
    }

    fn fence(&mut self) -> RecoveredDeviceError {
        self.unlocked = None;
        self.state = RecoveredDeviceUnlockStateV1::Fenced;
        RecoveredDeviceError::Fenced
    }
}

fn restore_roles(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    restored_roles::check().map_err(|()| RecoveredDeviceError::Fenced)?;
    let refused = |_| RecoveredDeviceError::Fenced;
    repository
        .verify_anchor(expected)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    if repository.pending_recovery_offer().is_some() {
        return Err(RecoveredDeviceError::Fenced);
    }
    let restored = restore_identity_manifest(repository, expected, keys).map_err(refused)?;
    let history = open_identity_history_record_v2(repository, keys).map_err(refused)?;
    if history.current_manifest().manifest() != restored.manifest() {
        return Err(RecoveredDeviceError::Fenced);
    }
    let state = repository
        .identity_state()
        .ok_or(RecoveredDeviceError::Fenced)?;
    if [state.manifest_nonce(), state.device_secrets_nonce()]
        .into_iter()
        .any(|nonce| !repository.has_state_aead_nonce(nonce))
        || state.sealed_device_secrets().as_bytes().len() > MAX_PRIVATE_BYTES + 29
        || sealed_value_nonce(state.sealed_device_secrets()).map_err(refused)?
            != state.device_secrets_nonce()
    {
        return Err(RecoveredDeviceError::Fenced);
    }
    let plaintext = Zeroizing::new(
        aead_open(
            keys.ratchet,
            state.sealed_device_secrets().as_bytes(),
            &device_secrets_aad(
                state.identity_commitment(),
                state.local_device_commitment(),
                state.manifest_generation(),
                state.manifest_digest(),
                state.predecessor_digest(),
            ),
        )
        .map_err(refused)?,
    );
    let (roles, claim, digest, signature, recovery_authority) =
        decode_roles(&plaintext, restored.local_device(), keys)?;
    let current = history.current_manifest().manifest();
    validate_roles(&roles, current, recovery_authority.is_some())?;
    if recovery_authority.as_ref().is_some_and(|key| {
        key.verifying_key().to_bytes() != current.recovery_authority().to_bytes()
    }) {
        return Err(RecoveredDeviceError::Fenced);
    }
    let receipt = repository
        .recovery_import_history_result(claim)
        .ok_or(RecoveredDeviceError::Fenced)?;
    if !repository.has_retired_recovery_offer(claim) || receipt.transfer_set_digest() != digest {
        return Err(RecoveredDeviceError::Fenced);
    }
    // Locate the unique enrollment in already verified history, then encode its
    // prefix once. Do not scan/re-encode every prefix or silently replace a pin.
    let index = history.transitions().iter().position(|transition| {
        matches!(transition.action(), TransitionAction::Enroll(credential) if credential.device_id() == roles.device)
    }).ok_or(RecoveredDeviceError::Fenced)?;
    let enrolled =
        encode_strong_history(history.genesis_manifest(), &history.transitions()[..=index])
            .map_err(refused)?;
    if history_digest_handle(enrolled.as_bytes()).map_err(refused)?
        != receipt.successor_history_digest()
    {
        return Err(RecoveredDeviceError::Fenced);
    }
    validate_roles(&roles, enrolled.current_manifest().manifest(), false)?;
    let statement = installed_device_authorization_statement(
        enrolled.current_manifest().manifest(),
        roles.device,
        claim,
        digest,
    );
    let credential = history
        .current_manifest()
        .manifest()
        .device(roles.device)
        .ok_or(RecoveredDeviceError::Fenced)?
        .credential();
    verify_pending_device_authorization(credential, &statement, signature)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = roles;
    if let Some(account) = crate::integration_evidence::owned_prekeys::restored_account(
        repository,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &roles.olm,
            authorization: &roles.authorization,
            history: &history,
            device: roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)?
    {
        roles.olm = account;
    }
    Ok(UnlockedRecoveredRoles {
        roles,
        history: RestoredHistory::new(history),
        recovery_authority,
    })
}

type DecodedRoles = (
    OrdinaryRoles,
    OpaqueStateHandle,
    OpaqueStateHandle,
    [u8; 64],
    Option<SigningKey>,
);

fn decode_roles(
    bytes: &[u8],
    device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<DecodedRoles, RecoveredDeviceError> {
    let refused = |_| RecoveredDeviceError::Fenced;
    if bytes.len() > MAX_PRIVATE_BYTES {
        return Err(RecoveredDeviceError::Fenced);
    }
    let mut decoder = EvidenceDecoder::new(bytes);
    let magic = decoder.take(8).map_err(refused)?;
    if (magic != REGISTERED_RECOVERY_INSTALLED_DEVICE_MAGIC && magic != PROMOTED_DEVICE_MAGIC)
        || DeviceId::from_bytes(decoder.array().map_err(refused)?) != device
    {
        return Err(RecoveredDeviceError::Fenced);
    }
    let authorization_seed = Zeroizing::new(decoder.array::<32>().map_err(refused)?);
    let length = usize::try_from(decoder.u32().map_err(refused)?)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let encrypted_olm = std::str::from_utf8(decoder.take(length).map_err(refused)?)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let pickle = AccountPickle::from_encrypted(encrypted_olm, keys.pickle)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mls_seed = Zeroizing::new(decoder.array::<32>().map_err(refused)?);
    let route_seed = Zeroizing::new(decoder.array::<32>().map_err(refused)?);
    if *authorization_seed == [0; 32] || *mls_seed == [0; 32] || *route_seed == [0; 32] {
        return Err(RecoveredDeviceError::Fenced);
    }
    let claim = OpaqueStateHandle::from_opaque_bytes(decoder.array().map_err(refused)?)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let digest = OpaqueStateHandle::from_opaque_bytes(decoder.array().map_err(refused)?)
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let signature = decoder.array().map_err(refused)?;
    let recovery_authority = if magic == PROMOTED_DEVICE_MAGIC {
        let seed = Zeroizing::new(decoder.array::<32>().map_err(refused)?);
        if *seed == [0; 32] {
            return Err(RecoveredDeviceError::Fenced);
        }
        Some(SigningKey::from_bytes(&seed))
    } else {
        None
    };
    if !decoder.finished() {
        return Err(RecoveredDeviceError::Fenced);
    }
    Ok((
        OrdinaryRoles {
            device,
            authorization: SigningKey::from_bytes(&authorization_seed),
            olm: Account::from_pickle(pickle),
            mls: SigningKey::from_bytes(&mls_seed),
            route: <RouteKem as KemTrait>::PrivateKey::from_bytes(route_seed.as_slice())
                .map_err(|_| RecoveredDeviceError::Fenced)?,
        },
        claim,
        digest,
        signature,
        recovery_authority,
    ))
}

fn validate_roles(
    roles: &OrdinaryRoles,
    manifest: &DeviceManifest,
    holds_recovery_authority: bool,
) -> Result<(), RecoveredDeviceError> {
    let record = manifest
        .device(roles.device)
        .ok_or(RecoveredDeviceError::Fenced)?;
    let public = record.credential().keys();
    if record.is_revoked()
        || record.is_recovery_capable() != holds_recovery_authority
        || manifest.genesis_device() == roles.device
        || public.authorization_ed25519() != roles.authorization.verifying_key().to_bytes()
        || public.olm_curve25519() != roles.olm.curve25519_key().to_bytes()
        || public.olm_ed25519() != *roles.olm.ed25519_key().as_bytes()
        || public.mls_ed25519() != roles.mls.verifying_key().to_bytes()
        || public.route_prekey_x25519() != RouteKem::sk_to_pk(&roles.route).to_bytes().as_slice()
    {
        return Err(RecoveredDeviceError::Fenced);
    }
    Ok(())
}

// Test-only genuine role restoration; not OS custody or a production unlock.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn install_native_projection_for_test(
    owner: &mut RecoveredDeviceUnlockV1,
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_projection_admission::Working,
) -> Result<(), RecoveredDeviceError> {
    let current = native::restore_projection_roles(model, expected, keys, working)?;
    owner.unlocked = Some(current);
    owner.state = RecoveredDeviceUnlockStateV1::Unlocked;
    Ok(())
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_native_failover_for_test(
    model: &RepositoryContractModel,
    request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<crate::integration_evidence::owned_failover::Prepared, RecoveredDeviceError> {
    let current = native::restore_route_roles(model, model.anchor(), keys, working)?;
    crate::integration_evidence::owned_failover::prepare(
        model,
        model.anchor(),
        request,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &crate::integration_evidence::owned_routes::RouteOwner {
            history: &current.history,
            device: current.roles.device,
            route: &current.roles.route,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_failover_dispatch_for_test(
    model: &RepositoryContractModel,
    request: &crate::integration_evidence::OwnedRouteFailoverRequestV1,
    kind: wobbegong_secure_repository::CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<crate::integration_evidence::owned_carrier_dispatch::Plan, RecoveredDeviceError> {
    let current = restore_roles(model, model.anchor(), keys)?;
    crate::integration_evidence::owned_carrier_dispatch::prepare_failover(
        model,
        model.anchor(),
        request,
        kind,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
        &crate::integration_evidence::owned_routes::RouteOwner {
            history: &current.history,
            device: current.roles.device,
            route: &current.roles.route,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-integration-evidence"
))]
pub(in crate::integration_evidence) fn prepare_restored_dm_dispatch_for_test(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    operation: crate::integration_evidence::CarrierOperationId,
    kind: wobbegong_secure_repository::CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<crate::integration_evidence::owned_carrier_dispatch::Plan, RecoveredDeviceError> {
    let current = restore_roles(model, expected, keys)?;
    crate::integration_evidence::owned_carrier_dispatch::prepare(
        model,
        expected,
        &crate::integration_evidence::OwnedCarrierIntentV1::RestoredDm { operation },
        kind,
        keys,
        &crate::integration_evidence::owned_dm::OwnedSender {
            account: &current.roles.olm,
            authorization: &current.roles.authorization,
            history: &current.history,
            device: current.roles.device,
        },
    )
    .map_err(|_| RecoveredDeviceError::Fenced)
}
