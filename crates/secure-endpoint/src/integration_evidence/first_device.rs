//! First-device private-role evidence, never a product identity or unlock path.
//!
//! The portable seam requires caller-custodied wrapping keys and an authenticated
//! external anchor. The nondefault native child supplies OS custody and explicit
//! database creation. A selected-history recovery workflow uses held roles
//! internally; no raw key or arbitrary signer escapes. It sends nothing and
//! never reports `LocalDurable`.

use super::device_bound_history::{
    open_identity_history_record_v2, seal_identity_history_record_v2,
};
use super::recovery_delete::{
    device_commitment, device_secrets_aad, identity_commitment, seal_identity_manifest,
};
use super::restored_roles::RestoredHistory;
use super::{
    DeleteOwnedContentCapabilityCommitment, EvidenceStorageKeys, RouteKem, aead_open, aead_seal,
    cbor, restore_identity_manifest, sealed_state, sealed_value_nonce, state_aead_nonce,
};
use crate::EndpointError;
use ed25519_dalek::{Signer, SigningKey};
use hpke::{Deserializable, Serializable, kem::Kem as KemTrait};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use vodozemac::olm::Account;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys,
    DeviceTransitionV3, IdentityRoot, RecoveryAuthority, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};
#[cfg(test)]
use wobbegong_secure_repository::encode_snapshot_v1;
use wobbegong_secure_repository::{
    IdentityStateRecord, RepositoryContractModel, RepositoryMutation, RepositoryProfile,
    RepositoryTransaction, StateAeadNonce, StoreAnchor,
};
use zeroize::Zeroizing;

#[path = "first_device_route_issuance.rs"]
mod route_issuance;
#[path = "first_device_routes.rs"]
mod routes;

#[path = "first_device_revocation.rs"]
pub(super) mod revocation;

#[path = "first_device_authority.rs"]
pub(super) mod authority;
pub use authority::MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1;

#[cfg(test)]
#[path = "first_device_restore_tests.rs"]
mod restore_tests;

#[cfg(test)]
#[path = "first_device_recovery_tests.rs"]
mod recovery_tests;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_genesis_admission.rs"]
mod genesis_admission;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery_export_admission.rs"]
mod export_admission;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_custody.rs"]
mod native_custody;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(super) use native_custody::ConfirmedAbandonment;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(super) use native_custody::ConfirmedContact;
#[cfg(feature = "native-linux-integration-evidence")]
pub use native_custody::*;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(super) use native_custody::{PreparedSend, SendOrigin, SendSource};

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence"
))]
#[path = "native_profile_initialization.rs"]
mod profile_initialization;
#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence"
))]
pub use profile_initialization::{
    NativeProfileInitializationErrorV1, create_native_profile_v1, initialize_native_profile_v1,
    reconcile_native_profile_v1, resume_native_profile_creation_v1,
};

/// This evidence module cannot create a production account.
pub const PRODUCTION_FIRST_DEVICE_CREATION_ENABLED: bool = false;
/// This evidence module cannot unlock a production endpoint.
pub const PRODUCTION_PRIVATE_ROLE_UNLOCK_ENABLED: bool = false;
const PRIVATE_MAGIC: &[u8; 8] = b"WBGFDV01";
const MAX_PRIVATE_BYTES: usize = super::restored_roles::MAX_PRIVATE_BYTES;
const AUTHORITY_SEALED_BYTES: usize = 1 + 12 + 32 + 16;

/// Bounded content-free lifecycle failures. No backend error or input is retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstDeviceError {
    /// No wrapping-key access was supplied; retry requires explicit access.
    Unavailable,
    /// Anchor mismatch, invalid state, or a previously fenced handle.
    Fenced,
    /// An identity or pending recovery is already installed.
    AlreadyInitialized,
    /// Creation requires a completely pristine generation-one store.
    NotPristine,
    /// A fallible endpoint entropy request failed or returned repeated/zero data.
    EntropyUnavailable,
    /// Bounded internal state could not be constructed or authenticated.
    InvalidState,
    /// The atomic repository commit did not produce an accepted receipt.
    CommitRejected,
}
impl Display for FirstDeviceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "first-device evidence rejected: {self:?}")
    }
}
impl Error for FirstDeviceError {}

/// Explicit evidence-local state; not an OS keyring or product lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FirstDeviceUnlockStateV1 {
    /// No private-role material is retained by this handle.
    Locked,
    /// Bounded authentication is in progress; no projection is accessible.
    Unlocking,
    /// Private roles and their complete public history agree.
    Unlocked,
    /// Wrapping keys were unavailable and no private roles are retained.
    Unavailable,
    /// Authentication failed; this handle cannot retry or be reset by lock.
    Fenced,
}

struct PrivateRoles {
    root: SigningKey,
    recovery: SigningKey,
    authorization: SigningKey,
    mls: SigningKey,
    route: <RouteKem as KemTrait>::PrivateKey,
    olm: Account,
    deletion: Zeroizing<[u8; 32]>,
    device: DeviceId,
}

impl PrivateRoles {
    fn recovery_transition_proofs(&self, unsigned: &DeviceTransitionV3) -> ([u8; 64], [u8; 64]) {
        recovery_transition_proofs(&self.recovery, &self.authorization, unsigned)
    }

    fn recovery_signer(&self) -> RecoveryAuthoritySigner<'_> {
        RecoveryAuthoritySigner {
            device: self.device,
            recovery: &self.recovery,
            authorization: &self.authorization,
        }
    }
}

pub(super) struct RecoveryAuthoritySigner<'a> {
    pub(super) device: DeviceId,
    pub(super) recovery: &'a SigningKey,
    pub(super) authorization: &'a SigningKey,
}

impl RecoveryAuthoritySigner<'_> {
    fn sign_device_history_change(
        &self,
        history: &CanonicalIdentityHistoryV2,
        action: wobbegong_secure_identity::TransitionAction,
    ) -> Result<CanonicalIdentityHistoryV2, FirstDeviceError> {
        let manifest = history.current_manifest().manifest();
        let generation = manifest
            .generation()
            .checked_add(1)
            .ok_or(FirstDeviceError::InvalidState)?;
        let unsigned = DeviceTransitionV3::from_signed_parts(
            manifest.identity_root(),
            generation,
            manifest.manifest_hash(),
            self.device,
            action.clone(),
            [0; 64],
            [0; 64],
        );
        let (recovery, author) =
            recovery_transition_proofs(self.recovery, self.authorization, &unsigned);
        let mut transitions = history.transitions().to_vec();
        transitions.push(DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            generation,
            unsigned.predecessor(),
            self.device,
            action,
            recovery,
            author,
        ));
        let genesis = DeviceBoundManifestV1::from_genesis(history.genesis_manifest())
            .map_err(|_| FirstDeviceError::InvalidState)?;
        encode_identity_history_v2(&genesis, &transitions)
            .map_err(|_| FirstDeviceError::InvalidState)
    }
}

pub(super) fn recovery_transition_proofs(
    recovery_key: &SigningKey,
    authorization: &SigningKey,
    unsigned: &DeviceTransitionV3,
) -> ([u8; 64], [u8; 64]) {
    let recovery = recovery_key
        .sign(&device_transition_recovery_signing_bytes_v3(unsigned))
        .to_bytes();
    let authorized_recovery = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let author = authorization
        .sign(&device_transition_author_signing_bytes_v3(
            &authorized_recovery,
        ))
        .to_bytes();
    (recovery, author)
}

struct UnlockedRoles {
    roles: PrivateRoles,
    history: RestoredHistory,
    commitment: DeleteOwnedContentCapabilityCommitment,
}

/// Owns private roles without exposing raw keys or arbitrary signing capabilities.
///
/// Lock/failure drops this handle's roles and public projections. It cannot
/// erase caller-made copies or other handles. Fencing is sticky in this handle,
/// not a substitute for persistent native store/anchor fencing.
pub struct FirstDeviceUnlockV1 {
    state: FirstDeviceUnlockStateV1,
    unlocked: Option<UnlockedRoles>,
}
impl Debug for FirstDeviceUnlockV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FirstDeviceUnlockV1([redacted])")
    }
}
impl FirstDeviceUnlockV1 {
    /// Creates a locked evidence handle. It holds no repository or key reference.
    #[must_use]
    pub const fn locked() -> Self {
        Self {
            state: FirstDeviceUnlockStateV1::Locked,
            unlocked: None,
        }
    }
    /// Returns only the bounded evidence state.
    #[must_use]
    pub const fn state(&self) -> FirstDeviceUnlockStateV1 {
        self.state
    }
    /// Drops held private roles and history; a fence cannot be cleared by locking.
    pub fn lock(&mut self) {
        self.unlocked = None;
        if self.state != FirstDeviceUnlockStateV1::Fenced {
            self.state = FirstDeviceUnlockStateV1::Locked;
        }
    }
    /// Borrows the authenticated public manifest only while unlocked.
    /// This bare projection does not carry device-bound history provenance.
    #[must_use]
    pub fn manifest(&self) -> Option<&DeviceManifest> {
        self.unlocked
            .as_ref()
            .map(|value| value.history.current_manifest().manifest())
    }
    /// Borrows the complete schema-26 history only while unlocked.
    ///
    /// A caller-made public copy is not a live signing capability or a proof
    /// of network freshness. Lock/failure removes this handle's projection.
    #[must_use]
    pub fn identity_history(&self) -> Option<&CanonicalIdentityHistoryV2> {
        self.unlocked.as_ref().map(|value| &*value.history)
    }
    /// Returns the authenticated local device only while unlocked.
    #[must_use]
    pub fn local_device(&self) -> Option<DeviceId> {
        self.unlocked.as_ref().map(|value| value.roles.device)
    }

    /// Signs and atomically retains an outbound DM using this owner's restored roles.
    ///
    /// Reauthenticates the exact anchor and full local/peer histories. Ratchets
    /// are discovered only inside the endpoint; no key/account/session is returned.
    /// This caller-custodied reference-model seam sends nothing and cannot report
    /// native durability. Compose generation is immutable across exact retries.
    ///
    /// # Errors
    /// A locked owner cannot implicitly unlock from supplied keys. Any admitted
    /// operation failure clears roles and fences this owner, with no partial
    /// repository commit. Successful DM mutations do not change identity history.
    pub fn prepare_and_commit_dm_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &super::OwnedDmRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::AtomicDmEvidenceCommit, FirstDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            super::owned_dm::Preparation::Owned(request),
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
        draft: &super::ClientMessageDraftV1,
        request: &super::OwnedDmRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::AtomicDmEvidenceCommit, FirstDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            super::owned_dm::Preparation::Draft { draft, request },
            keys,
        )
    }

    /// Resolve every active recipient from authenticated stored routes and commit
    /// the exact draft in one restored snapshot. No caller routes or prekeys.
    /// Event/time remain evidence; no core admission, transport consent or sending.
    /// # Errors
    /// Missing/expired routes, changed draft context or invalid state fence this
    /// owner. Existing ratchets consume no additional stored bootstrap key.
    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    pub fn prepare_and_commit_stored_draft_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        draft: &super::ClientMessageDraftV1,
        context: &super::ClientStoredDraftSendV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::AtomicDmEvidenceCommit, FirstDeviceError> {
        self.prepare_dm(
            repository,
            expected,
            super::owned_dm::Preparation::StoredDraft { draft, context },
            keys,
        )
    }

    fn prepare_dm(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        input: super::owned_dm::Preparation<'_, '_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::AtomicDmEvidenceCommit, FirstDeviceError> {
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == FirstDeviceUnlockStateV1::Fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::Unavailable
            });
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(|_| FirstDeviceError::Fenced)?;
        let commit = super::owned_dm::prepare_and_commit(
            repository,
            expected,
            input,
            keys,
            &super::owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(|_| FirstDeviceError::InvalidState)?;
        self.unlocked = Some(current);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(commit)
    }
    /// Issues a persisted, device-authorized public OTK batch, never a private key.
    ///
    /// Exact latest retries return unchanged bundles without another write.
    /// There is no native durability, publication, fallback or receive claim.
    ///
    /// # Errors
    /// Locked owners refuse implicit unlock. Any admitted failure clears roles
    /// and fences this owner. A post-commit failure requires authenticated reopen.
    pub fn issue_prekeys_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &super::OwnedPrekeyIssueRequestV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::OwnedPrekeyIssueOutcomeV1, FirstDeviceError> {
        match self.prekey_operation(
            repository,
            expected,
            super::owned_prekeys::PrekeyOperation::Issue(request),
            keys,
        )? {
            super::owned_prekeys::PrekeyOutcome::Issued(result) => Ok(result),
            super::owned_prekeys::PrekeyOutcome::Inventory(_) => {
                Err(FirstDeviceError::InvalidState)
            }
        }
    }

    /// Reads authenticated local issuance counters without changing the store.
    ///
    /// # Errors
    /// Requires an already unlocked owner, current anchor and explicit wrapping
    /// keys. Any admitted authentication/continuity failure fences the owner.
    pub fn prekey_inventory_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::OwnedPrekeyInventoryV1, FirstDeviceError> {
        match self.prekey_operation(
            repository,
            expected,
            super::owned_prekeys::PrekeyOperation::Inventory,
            keys,
        )? {
            super::owned_prekeys::PrekeyOutcome::Inventory(result) => Ok(result),
            super::owned_prekeys::PrekeyOutcome::Issued(_) => Err(FirstDeviceError::InvalidState),
        }
    }

    /// Authenticates and atomically retains an incoming sealed DM.
    ///
    /// Portable evidence only: no listener, carrier submission, ACK sending or
    /// durability claim. Keys remain held by this owner; staging never mutates
    /// its live private account or an already committed session.
    ///
    /// # Errors
    /// Locked owners refuse implicit unlock. An admitted failure clears roles
    /// and fences this owner; ambiguous completion requires authenticated reopen.
    pub fn receive_and_commit_dm_v1(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &super::OwnedIncomingRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::OwnedIncomingOutcomeV1, FirstDeviceError> {
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == FirstDeviceUnlockStateV1::Fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::Unavailable
            });
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        super::owned_receive::preflight(request, known_device, &known_history)
            .map_err(map_endpoint)?;
        let current = restore_roles(repository, expected, keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(map_endpoint)?;
        let result = super::owned_receive::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &super::owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(map_endpoint)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(map_endpoint)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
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
        request: &super::OwnedReceivedAckRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::OwnedReceivedAckOutcomeV1, FirstDeviceError> {
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == FirstDeviceUnlockStateV1::Fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::Unavailable
            });
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(map_endpoint)?;
        let result = super::owned_received_ack::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &super::owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
            &current.roles.route,
        )
        .map_err(map_endpoint)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(map_endpoint)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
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
        request: &super::OwnedIncomingAckRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::OwnedIncomingAckOutcomeV1, FirstDeviceError> {
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == FirstDeviceUnlockStateV1::Fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::Unavailable
            });
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(map_endpoint)?;
        let result = super::owned_incoming_ack::prepare_and_commit(
            repository,
            expected,
            request,
            keys,
            &super::owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(map_endpoint)?;
        drop(current);
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(map_endpoint)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    fn prekey_operation(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        operation: super::owned_prekeys::PrekeyOperation<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::owned_prekeys::PrekeyOutcome, FirstDeviceError> {
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(if self.state == FirstDeviceUnlockStateV1::Fenced {
                FirstDeviceError::Fenced
            } else {
                FirstDeviceError::Unavailable
            });
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let current = restore_roles(repository, expected, keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &current.history,
            current.roles.device,
        )
        .map_err(map_endpoint)?;
        let result = super::owned_prekeys::execute(
            repository,
            expected,
            operation,
            keys,
            &super::owned_dm::OwnedSender {
                account: &current.roles.olm,
                authorization: &current.roles.authorization,
                history: &current.history,
                device: current.roles.device,
            },
        )
        .map_err(map_endpoint)?;
        drop(current);
        // Restore the committed mutable account, never the stale prepared copy.
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        super::owned_dm::require_continuation(
            &known_history,
            known_device,
            &restored.history,
            restored.roles.device,
        )
        .map_err(map_endpoint)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    /// Returns a commitment, never the private account deletion authority.
    #[must_use]
    pub fn deletion_commitment(&self) -> Option<DeleteOwnedContentCapabilityCommitment> {
        self.unlocked.as_ref().map(|value| value.commitment)
    }
    /// Reauthenticates the exact anchor, full history, and every private role.
    ///
    /// # Errors
    /// Missing wrapping keys returns `Unavailable`; any store/authentication
    /// failure drops previous roles and fences this handle. No fallback, state
    /// mutation, new identity, or key generation is attempted on this path.
    pub fn unlock(
        &mut self,
        repository: &RepositoryContractModel,
        expected: StoreAnchor,
        keys: Option<&EvidenceStorageKeys<'_>>,
    ) -> Result<(), FirstDeviceError> {
        self.unlocked = None;
        if self.state == FirstDeviceUnlockStateV1::Fenced {
            return Err(FirstDeviceError::Fenced);
        }
        self.state = FirstDeviceUnlockStateV1::Unlocking;
        if repository.verify_anchor(expected).is_err() {
            self.state = FirstDeviceUnlockStateV1::Fenced;
            return Err(FirstDeviceError::Fenced);
        }
        let Some(keys) = keys else {
            self.state = FirstDeviceUnlockStateV1::Unavailable;
            return Err(FirstDeviceError::Unavailable);
        };
        if let Ok(unlocked) = restore_roles(repository, expected, keys) {
            self.unlocked = Some(unlocked);
            self.state = FirstDeviceUnlockStateV1::Unlocked;
            Ok(())
        } else {
            self.state = FirstDeviceUnlockStateV1::Fenced;
            Err(FirstDeviceError::Fenced)
        }
    }

    /// Authorizes selected-history recovery with this unlocked source's real roles.
    ///
    /// Reauthenticates the exact repository anchor and a complete extension of
    /// this handle's known history. The endpoint alone chooses the offered
    /// enrollment and signature statements. Exact retries use retained bytes
    /// without signing or committing again. Success restores every source role
    /// under the new anchor; it is not recovered-target unlock or native custody.
    ///
    /// # Errors
    /// A locked/unavailable handle cannot implicitly unlock by supplying keys.
    /// Any authentication, input, export or post-commit restore failure fences
    /// this handle and drops its roles. A post-commit failure must be reconciled
    /// by authenticated reopen, not by creating another identity.
    #[allow(clippy::too_many_arguments)]
    pub fn export_selected_history_v2(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: &wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::RegisteredRecoveryExportCommitV2, FirstDeviceError> {
        self.export_recovery_v2(
            repository,
            expected,
            current_bucket,
            offer,
            Some(selection),
            keys,
        )
    }

    /// Enrolls the replacement using the unlocked source's recovery authority,
    /// without transferring contacts or message history.
    ///
    /// # Errors
    /// The same account, offer and store checks apply as for selected history.
    pub fn export_account_only_v2(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::RegisteredRecoveryExportCommitV2, FirstDeviceError> {
        self.export_recovery_v2(repository, expected, current_bucket, offer, None, keys)
    }

    fn export_recovery_v2(
        &mut self,
        repository: &mut RepositoryContractModel,
        expected: StoreAnchor,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: Option<&wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<super::RegisteredRecoveryExportCommitV2, FirstDeviceError> {
        let known = self.begin_recovery_export()?;
        let prepared = prepare_source_recovery_export(
            repository,
            expected,
            current_bucket,
            offer,
            selection,
            keys,
            &known,
        )?;
        let result = prepared
            .apply_to_model(repository)
            .map_err(|_| FirstDeviceError::CommitRejected)?;
        let restored = restore_roles(repository, repository.anchor(), keys)?;
        self.unlocked = Some(restored);
        self.state = FirstDeviceUnlockStateV1::Unlocked;
        Ok(result)
    }

    fn begin_recovery_export(&mut self) -> Result<SourceRecoveryViewV2, FirstDeviceError> {
        if self.state == FirstDeviceUnlockStateV1::Fenced {
            return Err(FirstDeviceError::Fenced);
        }
        if self.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(FirstDeviceError::Unavailable);
        }
        self.state = FirstDeviceUnlockStateV1::Fenced;
        let previous = self.unlocked.take().ok_or(FirstDeviceError::Fenced)?;
        let known = SourceRecoveryViewV2 {
            history: previous.history,
            device: previous.roles.device,
        };
        drop(previous.roles);
        Ok(known)
    }
}

struct SourceRecoveryViewV2 {
    history: RestoredHistory,
    device: DeviceId,
}

fn restore_recovery_source(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    known: &SourceRecoveryViewV2,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let current = restore_roles(repository, expected, keys)?;
    let prefix_len = known.history.transitions().len();
    if current.roles.device != known.device
        || current.history.genesis_manifest() != known.history.genesis_manifest()
        || current.history.transitions().get(..prefix_len) != Some(known.history.transitions())
    {
        return Err(FirstDeviceError::Fenced);
    }
    Ok(current)
}

/// Shared preparation only: all private roles die before any native await.
fn prepare_source_recovery_export(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    current_bucket: u64,
    offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
    selection: Option<&wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1>,
    keys: &EvidenceStorageKeys<'_>,
    known: &SourceRecoveryViewV2,
) -> Result<
    super::recovery_delete::device_bound_recovery::PreparedRegisteredRecoveryExportV2,
    FirstDeviceError,
> {
    let current = restore_recovery_source(repository, expected, keys, known)?;
    let request = super::RegisteredRecoveryExportRequestV2::with_scope(
        expected,
        current_bucket,
        current.roles.device,
        offer,
        selection,
        keys,
    );
    super::recovery_delete::device_bound_recovery::prepare_registered_recovery_export_transaction_v2(
        repository,
        &request,
        |unsigned| current.roles.recovery_transition_proofs(unsigned),
        |statement| current.roles.authorization.sign(statement).to_bytes(),
    ).map_err(|_| FirstDeviceError::InvalidState)
}

/// Public identity projection returned only after one successful atomic commit.
pub struct FirstDeviceInitializationV1 {
    identity: IdentityRoot,
    device: DeviceId,
    anchor: StoreAnchor,
}
impl Debug for FirstDeviceInitializationV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FirstDeviceInitializationV1([redacted])")
    }
}
impl FirstDeviceInitializationV1 {
    /// Returns the newly committed public identity root explicitly.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity
    }
    /// Returns the newly committed first device explicitly.
    #[must_use]
    pub const fn local_device(&self) -> DeviceId {
        self.device
    }
    /// Returns the exact committed contract anchor, not native durability proof.
    #[must_use]
    pub const fn anchor(&self) -> StoreAnchor {
        self.anchor
    }
    /// Evidence commits are never product durability claims.
    #[must_use]
    pub const fn may_report_local_durable(&self) -> bool {
        false
    }
}

/// Generates and atomically installs real first-device private roles and history.
///
/// Only a pristine generation-one store is accepted. Keys are supplied by the
/// evidence caller, not retrieved from a product keyring. No successful public
/// identity projection escapes before the transaction commits. Native Olm's
/// infallible RNG APIs can terminate/panic on entropy failure; this work occurs
/// before any repository mutation and is not advertised as a fallible RNG API.
///
/// # Errors
/// Rejects stale anchors, any existing state, entropy/key-role failures, and
/// failed atomic commits. Retry after an uncertain native commit is an explicit
/// authenticated reopen, never another genesis over existing data.
/// Fresh stores use schema-26/profile-6 history; legacy histories are not
/// migrated or accepted by the corresponding private-role unlock path.
pub fn initialize_first_device_v1(
    repository: &mut RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<FirstDeviceInitializationV1, FirstDeviceError> {
    let prepared = prepare_first_device(repository, expected, keys, &mut os_entropy)?;
    let committed = repository
        .transact(prepared.transaction)
        .map_err(|_| FirstDeviceError::CommitRejected)?;
    Ok(FirstDeviceInitializationV1 {
        identity: prepared.identity,
        device: prepared.device,
        anchor: committed.anchor(),
    })
}

struct PreparedFirstDevice {
    identity: IdentityRoot,
    device: DeviceId,
    transaction: RepositoryTransaction,
}

fn require_pristine(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
) -> Result<(), FirstDeviceError> {
    repository
        .verify_anchor(expected)
        .map_err(|_| FirstDeviceError::Fenced)?;
    if repository.identity_state().is_some()
        || repository.identity_history_state().is_some()
        || repository.pending_recovery_offer().is_some()
    {
        return Err(FirstDeviceError::AlreadyInitialized);
    }
    if expected.generation().get() != 1
        || repository.profile()
            != RepositoryProfile::new(1, 1).map_err(|_| FirstDeviceError::NotPristine)?
    {
        return Err(FirstDeviceError::NotPristine);
    }
    if !repository.has_no_records() {
        return Err(FirstDeviceError::NotPristine);
    }
    Ok(())
}

fn os_entropy(bytes: &mut [u8]) -> Result<(), FirstDeviceError> {
    getrandom::fill(bytes).map_err(|_| FirstDeviceError::EntropyUnavailable)
}

fn generate_roles(
    fill: &mut impl FnMut(&mut [u8]) -> Result<(), FirstDeviceError>,
) -> Result<PrivateRoles, FirstDeviceError> {
    // Separate OS requests and explicit distinctness. Deterministic injection is
    // private test-only call structure, never a public identity constructor.
    let mut seeds = Zeroizing::new([[0_u8; 32]; 7]);
    for index in 0..seeds.len() {
        fill(&mut seeds[index])?;
        if seeds[index] == [0; 32] || seeds[..index].contains(&seeds[index]) {
            return Err(FirstDeviceError::EntropyUnavailable);
        }
    }
    Ok(PrivateRoles {
        root: SigningKey::from_bytes(&seeds[0]),
        recovery: SigningKey::from_bytes(&seeds[1]),
        authorization: SigningKey::from_bytes(&seeds[2]),
        mls: SigningKey::from_bytes(&seeds[3]),
        route: <RouteKem as KemTrait>::PrivateKey::from_bytes(&seeds[4])
            .map_err(|_| FirstDeviceError::InvalidState)?,
        deletion: Zeroizing::new(seeds[5]),
        device: DeviceId::from_bytes(seeds[6]),
        olm: Account::new(),
    })
}

fn genesis(roles: &PrivateRoles) -> Result<CanonicalIdentityHistoryV2, FirstDeviceError> {
    let public = DevicePublicKeys::from_bytes(
        roles.authorization.verifying_key().to_bytes(),
        roles.olm.curve25519_key().to_bytes(),
        *roles.olm.ed25519_key().as_bytes(),
        roles.mls.verifying_key().to_bytes(),
        RouteKem::sk_to_pk(&roles.route)
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&roles.device.to_bytes());
    for value in [
        public.authorization_ed25519(),
        public.olm_curve25519(),
        public.olm_ed25519(),
        public.mls_ed25519(),
        public.route_prekey_x25519(),
    ] {
        statement.extend_from_slice(&value);
    }
    let credential = DeviceCredential::from_signed_parts(
        roles.device,
        public,
        roles.authorization.sign(&statement).to_bytes(),
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let root = IdentityRoot::from_bytes(roles.root.verifying_key().to_bytes())
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let recovery = RecoveryAuthority::from_bytes(roles.recovery.verifying_key().to_bytes())
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut genesis_statement = b"wobbegong.secure-v1.identity-genesis\0".to_vec();
    genesis_statement.extend_from_slice(&recovery.to_bytes());
    genesis_statement
        .extend_from_slice(&statement[b"wobbegong.secure-v1.device-credential\0".len()..]);
    genesis_statement.extend_from_slice(&credential.proof_of_possession());
    genesis_statement.push(1);
    let manifest = DeviceManifest::from_genesis_parts(
        root,
        recovery,
        credential,
        roles.root.sign(&genesis_statement).to_bytes(),
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let strong = DeviceBoundManifestV1::from_genesis(&manifest)
        .map_err(|_| FirstDeviceError::InvalidState)?;
    encode_identity_history_v2(&strong, &[]).map_err(|_| FirstDeviceError::InvalidState)
}

fn authority_aad(epoch: &[u8; 16], identity: IdentityRoot, device: DeviceId) -> Vec<u8> {
    let mut bytes = b"wobbegong.secure-v1.first-device-deletion-authority\0".to_vec();
    bytes.extend_from_slice(epoch);
    bytes.extend_from_slice(&identity.to_bytes());
    bytes.extend_from_slice(&device.to_bytes());
    bytes
}

fn map_endpoint(error: EndpointError) -> FirstDeviceError {
    if error == EndpointError::EntropyUnavailable {
        FirstDeviceError::EntropyUnavailable
    } else {
        FirstDeviceError::InvalidState
    }
}

fn encode_private(
    roles: &PrivateRoles,
    epoch: &[u8; 16],
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(Zeroizing<Vec<u8>>, StateAeadNonce), FirstDeviceError> {
    let root = IdentityRoot::from_bytes(roles.root.verifying_key().to_bytes())
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let authority_nonce = state_aead_nonce().map_err(map_endpoint)?;
    let authority = aead_seal(
        keys.content_wrap,
        authority_nonce.as_bytes(),
        roles.deletion.as_slice(),
        &authority_aad(epoch, root, roles.device),
    )
    .map_err(map_endpoint)?;
    let olm = roles.olm.pickle().encrypt(keys.pickle);
    if olm.len() > MAX_PRIVATE_BYTES - 512 {
        return Err(FirstDeviceError::InvalidState);
    }
    let mut output = Zeroizing::new(Vec::with_capacity(512 + olm.len()));
    output.extend_from_slice(PRIVATE_MAGIC);
    output.extend_from_slice(epoch);
    output.extend_from_slice(&roles.device.to_bytes());
    for key in [
        &roles.root,
        &roles.recovery,
        &roles.authorization,
        &roles.mls,
    ] {
        let bytes = Zeroizing::new(key.to_bytes());
        output.extend_from_slice(bytes.as_slice());
    }
    let route: Zeroizing<[u8; 32]> = Zeroizing::new(
        roles
            .route
            .to_bytes()
            .as_slice()
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    );
    output.extend_from_slice(route.as_slice());
    output.extend_from_slice(&authority);
    output.extend_from_slice(
        &u32::try_from(olm.len())
            .map_err(|_| FirstDeviceError::InvalidState)?
            .to_be_bytes(),
    );
    output.extend_from_slice(olm.as_bytes());
    Ok((output, authority_nonce))
}

fn prepare_first_device(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    fill: &mut impl FnMut(&mut [u8]) -> Result<(), FirstDeviceError>,
) -> Result<PreparedFirstDevice, FirstDeviceError> {
    require_pristine(repository, expected)?;
    super::restored_roles::check_genesis().map_err(|()| FirstDeviceError::InvalidState)?;
    let roles = generate_roles(fill)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::RolesGenerated);
    let history = genesis(&roles)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::GenesisPrepared);
    let manifest = history.current_manifest().manifest();
    let (sealed_manifest, manifest_nonce, digest) =
        seal_identity_manifest(manifest, None, roles.device, keys).map_err(map_endpoint)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::ManifestSealed);
    let identity = identity_commitment(manifest.identity_root()).map_err(map_endpoint)?;
    let device = device_commitment(roles.device).map_err(map_endpoint)?;
    let (plaintext, authority_nonce) =
        encode_private(&roles, &expected.writer_epoch().as_bytes(), keys)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::PrivateEncoded);
    let private_nonce = state_aead_nonce().map_err(map_endpoint)?;
    let sealed_private = sealed_state(
        &aead_seal(
            keys.ratchet,
            private_nonce.as_bytes(),
            &plaintext,
            &device_secrets_aad(identity, device, 1, digest, None),
        )
        .map_err(map_endpoint)?,
    )
    .map_err(map_endpoint)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::PrivateSealed);
    let identity_state = IdentityStateRecord::new(
        identity,
        device,
        1,
        digest,
        None,
        sealed_manifest,
        sealed_private,
        manifest_nonce,
        private_nonce,
    )
    .map_err(|_| FirstDeviceError::InvalidState)?;
    let history_state = seal_identity_history_record_v2(&history, keys).map_err(map_endpoint)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::HistorySealed);
    let mut mutations = [
        manifest_nonce,
        private_nonce,
        history_state.history_nonce(),
        authority_nonce,
    ]
    .into_iter()
    .map(RepositoryMutation::ClaimStateAeadNonce)
    .collect::<Vec<_>>();
    mutations.push(RepositoryMutation::InitializeIdentityWithHistory {
        identity: identity_state,
        history: history_state,
    });
    let transaction =
        RepositoryTransaction::new_canonical(repository.profile(), expected, mutations)
            .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(PreparedFirstDevice {
        identity: manifest.identity_root(),
        device: roles.device,
        transaction,
    })
}

#[allow(clippy::too_many_lines)]
fn restore_roles(
    repository: &RepositoryContractModel,
    expected: StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<UnlockedRoles, FirstDeviceError> {
    super::restored_roles::check().map_err(|()| FirstDeviceError::InvalidState)?;
    let restored = restore_identity_manifest(repository, expected, keys).map_err(map_endpoint)?;
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::ManifestRestored);
    let history_state = repository
        .identity_history_state()
        .ok_or(FirstDeviceError::InvalidState)?;
    if sealed_value_nonce(history_state.sealed_history()).map_err(map_endpoint)?
        != history_state.history_nonce()
    {
        return Err(FirstDeviceError::InvalidState);
    }
    let history = open_identity_history_record_v2(repository, keys).map_err(map_endpoint)?;
    if history.current_manifest().manifest() != restored.manifest() {
        return Err(FirstDeviceError::InvalidState);
    }
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::HistoryRestored);
    let state = repository
        .identity_state()
        .ok_or(FirstDeviceError::InvalidState)?;
    for nonce in [
        state.manifest_nonce(),
        state.device_secrets_nonce(),
        history_state.history_nonce(),
    ] {
        if !repository.has_state_aead_nonce(nonce) {
            return Err(FirstDeviceError::InvalidState);
        }
    }
    if state.sealed_device_secrets().as_bytes().len() > MAX_PRIVATE_BYTES + 29 {
        return Err(FirstDeviceError::InvalidState);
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
        .map_err(map_endpoint)?,
    );
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::PrivateOpened);
    let mut roles = decode_private(
        &plaintext,
        repository,
        history.current_manifest().manifest(),
        restored.local_device(),
        keys,
    )?;
    if let Some(account) = super::owned_prekeys::restored_account(
        repository,
        keys,
        &super::owned_dm::OwnedSender {
            account: &roles.olm,
            authorization: &roles.authorization,
            history: &history,
            device: roles.device,
        },
    )
    .map_err(map_endpoint)?
    {
        roles.olm = account;
    }
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    native_custody::crash_tests::checkpoint(native_custody::crash_tests::Cut::PrivateRolesRestored);
    let mut digest = Sha256::new();
    digest.update(b"wobbegong.secure-v1.first-device-deletion-commitment\0");
    digest.update(
        history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes(),
    );
    digest.update(roles.deletion.as_slice());
    let commitment = DeleteOwnedContentCapabilityCommitment::from_bytes(digest.finalize().into())
        .map_err(map_endpoint)?;
    Ok(UnlockedRoles {
        history: RestoredHistory::new(history),
        roles,
        commitment,
    })
}

fn decode_private(
    bytes: &[u8],
    repository: &RepositoryContractModel,
    manifest: &DeviceManifest,
    local_device: DeviceId,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<PrivateRoles, FirstDeviceError> {
    if bytes.len() > MAX_PRIVATE_BYTES {
        return Err(FirstDeviceError::InvalidState);
    }
    let mut input = cbor::Decoder::new(bytes);
    let mut take = |length| {
        input
            .take(length)
            .map_err(|_| FirstDeviceError::InvalidState)
    };
    if take(8)? != PRIVATE_MAGIC
        || take(16)? != repository.anchor().writer_epoch().as_bytes()
        || take(32)? != local_device.to_bytes()
    {
        return Err(FirstDeviceError::InvalidState);
    }
    let mut signing = || -> Result<SigningKey, FirstDeviceError> {
        let seed: Zeroizing<[u8; 32]> = Zeroizing::new(
            take(32)?
                .try_into()
                .map_err(|_| FirstDeviceError::InvalidState)?,
        );
        if *seed == [0; 32] {
            return Err(FirstDeviceError::InvalidState);
        }
        Ok(SigningKey::from_bytes(&seed))
    };
    let root = signing()?;
    let recovery = signing()?;
    let authorization = signing()?;
    let mls = signing()?;
    let route = <RouteKem as KemTrait>::PrivateKey::from_bytes(take(32)?)
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let authority = sealed_state(take(AUTHORITY_SEALED_BYTES)?).map_err(map_endpoint)?;
    if !repository.has_state_aead_nonce(sealed_value_nonce(&authority).map_err(map_endpoint)?) {
        return Err(FirstDeviceError::InvalidState);
    }
    let deletion = Zeroizing::new(
        aead_open(
            keys.content_wrap,
            authority.as_bytes(),
            &authority_aad(
                &repository.anchor().writer_epoch().as_bytes(),
                manifest.identity_root(),
                local_device,
            ),
        )
        .map_err(map_endpoint)?,
    );
    let deletion: Zeroizing<[u8; 32]> = Zeroizing::new(
        deletion
            .as_slice()
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    );
    let length = u32::from_be_bytes(
        take(4)?
            .try_into()
            .map_err(|_| FirstDeviceError::InvalidState)?,
    );
    let olm_bytes = take(usize::try_from(length).map_err(|_| FirstDeviceError::InvalidState)?)?;
    input.finish().map_err(|_| FirstDeviceError::InvalidState)?;
    let encrypted = std::str::from_utf8(olm_bytes).map_err(|_| FirstDeviceError::InvalidState)?;
    let pickle = vodozemac::olm::AccountPickle::from_encrypted(encrypted, keys.pickle)
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let roles = PrivateRoles {
        root,
        recovery,
        authorization,
        mls,
        route,
        olm: Account::from_pickle(pickle),
        deletion,
        device: local_device,
    };
    validate_private_roles(&roles, manifest)?;
    Ok(roles)
}

fn validate_private_roles(
    roles: &PrivateRoles,
    manifest: &DeviceManifest,
) -> Result<(), FirstDeviceError> {
    let record = manifest
        .device(roles.device)
        .ok_or(FirstDeviceError::InvalidState)?;
    let keys = record.credential().keys();
    if record.is_revoked()
        || !record.is_recovery_capable()
        || manifest.genesis_device() != roles.device
        || manifest.identity_root().to_bytes() != roles.root.verifying_key().to_bytes()
        || manifest.recovery_authority().to_bytes() != roles.recovery.verifying_key().to_bytes()
        || keys.authorization_ed25519() != roles.authorization.verifying_key().to_bytes()
        || keys.olm_curve25519() != roles.olm.curve25519_key().to_bytes()
        || keys.olm_ed25519() != *roles.olm.ed25519_key().as_bytes()
        || keys.mls_ed25519() != roles.mls.verifying_key().to_bytes()
        || keys.route_prekey_x25519() != RouteKem::sk_to_pk(&roles.route).to_bytes().as_slice()
        || *roles.deletion == [0; 32]
    {
        return Err(FirstDeviceError::InvalidState);
    }
    Ok(())
}

/// Bounded native storage or first-device evidence rejection.
#[cfg(feature = "native-linux-integration-evidence")]
#[derive(Debug)]
pub enum NativeFirstDeviceError {
    /// Portable lifecycle/authorization validation failed.
    Endpoint(FirstDeviceError),
    /// Native storage rejected the operation; details remain bounded/redacted.
    Storage(wobbegong_secure_repository_linux::LinuxStorageError),
}
#[cfg(feature = "native-linux-integration-evidence")]
impl Display for NativeFirstDeviceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Endpoint(error) => Display::fmt(error, f),
            Self::Storage(error) => Display::fmt(error, f),
        }
    }
}
#[cfg(feature = "native-linux-integration-evidence")]
impl Error for NativeFirstDeviceError {}

/// Commits the same first-device transaction to an already opened native store.
///
/// This does not create/reconcile a Secret Service item, obtain wrapping keys,
/// or authorize product unlock. The result appears only after the native commit
/// returns successfully. An uncertain commit requires authenticated reopening.
///
/// # Errors
/// Rejects stale/nonpristine/fenced stores, endpoint validation, or native failure.
#[cfg(feature = "native-linux-integration-evidence")]
pub async fn initialize_first_device_v1_native(
    repository: &mut wobbegong_secure_repository_linux::LinuxEncryptedRepository,
    expected: wobbegong_secure_repository_linux::EvidenceAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<FirstDeviceInitializationV1, NativeFirstDeviceError> {
    let prepared = genesis_admission::prepare(
        repository
            .contract_model()
            .map_err(NativeFirstDeviceError::Storage)?,
        expected.as_store_anchor(),
        keys,
    )
    .map_err(NativeFirstDeviceError::Endpoint)?;
    prepared.commit_native(repository, expected).await
}

#[cfg(feature = "native-linux-integration-evidence")]
impl FirstDeviceUnlockV1 {
    /// Restores from an already opened native store using caller-custodied keys.
    ///
    /// # Errors
    /// Native failure drops held roles and fences this handle. This is not an
    /// OS collection-unlock API or a substitute for native Secret Service policy.
    pub fn unlock_native(
        &mut self,
        repository: &wobbegong_secure_repository_linux::LinuxEncryptedRepository,
        expected: wobbegong_secure_repository_linux::EvidenceAnchor,
        keys: Option<&EvidenceStorageKeys<'_>>,
    ) -> Result<(), NativeFirstDeviceError> {
        self.unlocked = None;
        match repository.contract_model() {
            Ok(model) => self
                .unlock(model, expected.as_store_anchor(), keys)
                .map_err(NativeFirstDeviceError::Endpoint),
            Err(error) => {
                self.state = FirstDeviceUnlockStateV1::Fenced;
                Err(NativeFirstDeviceError::Storage(error))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{repository, storage_keys};
    use super::*;
    use wobbegong_secure_identity::verify_device_authorization;
    use wobbegong_secure_repository::{IdentityHistoryStateRecord, RepositoryError};

    #[test]
    fn missing_wrapping_keys_clear_authority_and_allow_explicit_retry() {
        let (repository, _, _) = initialized();
        let mut unlock = FirstDeviceUnlockV1::locked();
        assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Locked);

        assert_eq!(
            unlock.unlock(&repository, repository.anchor(), None),
            Err(FirstDeviceError::Unavailable)
        );
        assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(unlock.identity_history().is_none());
        assert!(unlock.manifest().is_none());
        assert!(unlock.local_device().is_none());
        assert!(unlock.deletion_commitment().is_none());

        unlock
            .unlock(&repository, repository.anchor(), Some(&storage_keys()))
            .unwrap();
        assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Unlocked);
        assert!(unlock.identity_history().is_some());
        assert!(unlock.manifest().is_some());
        assert!(unlock.local_device().is_some());
        assert!(unlock.deletion_commitment().is_some());

        unlock.lock();
        assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Locked);
        assert!(unlock.identity_history().is_none());
        assert!(unlock.manifest().is_none());
        assert!(unlock.local_device().is_none());
        assert!(unlock.deletion_commitment().is_none());
    }

    #[test]
    fn authentic_legacy_genesis_never_upgrades_and_clears_held_private_authority() {
        use super::super::recovery_delete::{
            open_identity_history_record_v1, seal_identity_history_record_v1,
        };
        use wobbegong_secure_identity_wire::encode_identity_history_v1;

        let (strong_store, strong_history, private) = initialized();
        let keys = storage_keys();
        let legacy_history =
            encode_identity_history_v1(strong_history.genesis_manifest(), &[]).unwrap();
        let legacy_record = seal_identity_history_record_v1(&legacy_history, &keys).unwrap();
        let identity = strong_store.identity_state().unwrap().clone();
        // Keep the identical real private bundle and account, including the
        // nested deletion-authority claim. A missing claim must not make this
        // legacy-admission adversary pass for an unrelated reason.
        let authority_start = 8 + 16 + 32 + 4 * 32 + 32;
        let authority = sealed_value_nonce(
            &sealed_state(&private[authority_start..authority_start + AUTHORITY_SEALED_BYTES])
                .unwrap(),
        )
        .unwrap();
        let mut legacy_store = repository();
        let transaction = RepositoryTransaction::new_canonical(
            legacy_store.profile(),
            legacy_store.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(authority),
                RepositoryMutation::ClaimStateAeadNonce(legacy_record.history_nonce()),
                RepositoryMutation::InitializeIdentityWithHistory {
                    identity,
                    history: legacy_record,
                },
            ],
        )
        .unwrap();
        legacy_store.transact(transaction).unwrap();
        let old = open_identity_history_record_v1(&legacy_store, &keys).unwrap();
        let bare = restore_identity_manifest(&legacy_store, legacy_store.anchor(), &keys).unwrap();
        assert_eq!(
            old.current_manifest(),
            strong_history.current_manifest().manifest()
        );
        assert_eq!(bare.manifest(), old.current_manifest());
        assert_ne!(old.as_bytes(), strong_history.as_bytes());
        assert!(
            decode_private(
                &private,
                &legacy_store,
                old.current_manifest(),
                bare.local_device(),
                &keys,
            )
            .is_ok(),
            "legacy fixture must authenticate every original private role"
        );

        let before = encode_snapshot_v1(&legacy_store).unwrap();
        let strong_before = encode_snapshot_v1(&strong_store).unwrap();
        let mut unlock = FirstDeviceUnlockV1::locked();
        unlock
            .unlock(&strong_store, strong_store.anchor(), Some(&keys))
            .unwrap();
        assert!(unlock.identity_history().is_some());
        assert_eq!(
            unlock.unlock(&legacy_store, legacy_store.anchor(), Some(&keys)),
            Err(FirstDeviceError::Fenced)
        );
        assert_eq!(unlock.state(), FirstDeviceUnlockStateV1::Fenced);
        assert!(unlock.identity_history().is_none());
        assert!(unlock.manifest().is_none());
        assert!(unlock.local_device().is_none());
        assert!(unlock.deletion_commitment().is_none());
        unlock.lock();
        assert_eq!(
            unlock.unlock(&strong_store, strong_store.anchor(), Some(&keys)),
            Err(FirstDeviceError::Fenced)
        );
        let legacy_anchor = legacy_store.anchor();
        assert!(matches!(
            initialize_first_device_v1(&mut legacy_store, legacy_anchor, &keys),
            Err(FirstDeviceError::AlreadyInitialized)
        ));
        assert_eq!(encode_snapshot_v1(&legacy_store).unwrap(), before);
        assert_eq!(encode_snapshot_v1(&strong_store).unwrap(), strong_before);
    }

    #[test]
    fn every_controlled_entropy_failure_is_inert_and_no_rng_is_public() {
        let repository = repository();
        let before = encode_snapshot_v1(&repository).unwrap();
        for fail_at in 0..7 {
            let mut calls = 0;
            let mut entropy = |bytes: &mut [u8]| {
                if calls == fail_at {
                    return Err(FirstDeviceError::EntropyUnavailable);
                }
                calls += 1;
                bytes.fill(u8::try_from(calls).unwrap());
                Ok(())
            };
            assert!(matches!(
                prepare_first_device(
                    &repository,
                    repository.anchor(),
                    &storage_keys(),
                    &mut entropy
                ),
                Err(FirstDeviceError::EntropyUnavailable)
            ));
            assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
        }
        for value in [0, 1] {
            assert!(matches!(
                prepare_first_device(
                    &repository,
                    repository.anchor(),
                    &storage_keys(),
                    &mut |bytes| {
                        bytes.fill(value);
                        Ok(())
                    }
                ),
                Err(FirstDeviceError::EntropyUnavailable)
            ));
        }
    }

    #[test]
    fn abandoned_preparation_and_racing_commit_never_install_partial_identity() {
        let mut repository = repository();
        let before = encode_snapshot_v1(&repository).unwrap();
        let abandoned = prepare_first_device(
            &repository,
            repository.anchor(),
            &storage_keys(),
            &mut os_entropy,
        )
        .unwrap();
        drop(abandoned);
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
        let stale = prepare_first_device(
            &repository,
            repository.anchor(),
            &storage_keys(),
            &mut os_entropy,
        )
        .unwrap();
        let nonce = StateAeadNonce::from_opaque_bytes([91; 12]).unwrap();
        let race = RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            vec![RepositoryMutation::ClaimStateAeadNonce(nonce)],
        )
        .unwrap();
        repository.transact(race).unwrap();
        let after_race = encode_snapshot_v1(&repository).unwrap();
        assert!(repository.transact(stale.transaction).is_err());
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), after_race);
        assert!(repository.identity_state().is_none());
        assert!(repository.identity_history_state().is_none());
        assert!(matches!(
            prepare_first_device(
                &repository,
                repository.anchor(),
                &storage_keys(),
                &mut |_| panic!("nonpristine store must reject before entropy")
            ),
            Err(FirstDeviceError::NotPristine)
        ));
    }

    #[test]
    fn duplicate_nonce_inside_initial_transaction_rolls_back_every_record() {
        let mut repository = repository();
        let prepared = prepare_first_device(
            &repository,
            repository.anchor(),
            &storage_keys(),
            &mut os_entropy,
        )
        .unwrap();
        let before = encode_snapshot_v1(&repository).unwrap();
        let mut staged = repository.clone();
        staged.transact(prepared.transaction.clone()).unwrap();
        let identity = staged.identity_state().unwrap().clone();
        let history = staged.identity_history_state().unwrap().clone();
        let failed = RepositoryTransaction::new_canonical(
            repository.profile(),
            repository.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(history.history_nonce()),
                RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                RepositoryMutation::InitializeIdentityWithHistory { identity, history },
            ],
        )
        .unwrap();
        assert_eq!(
            repository.transact(failed),
            Err(RepositoryError::StateAeadNonceReuse)
        );
        assert_eq!(encode_snapshot_v1(&repository).unwrap(), before);
        repository.transact(prepared.transaction).unwrap();
        assert!(repository.identity_state().is_some());
        assert!(repository.identity_history_state().is_some());
    }

    fn initialized() -> (
        RepositoryContractModel,
        CanonicalIdentityHistoryV2,
        Zeroizing<Vec<u8>>,
    ) {
        let mut repository = repository();
        let expected = repository.anchor();
        initialize_first_device_v1(&mut repository, expected, &storage_keys()).unwrap();
        let history = open_identity_history_record_v2(&repository, &storage_keys()).unwrap();
        let state = repository.identity_state().unwrap();
        let plaintext = Zeroizing::new(
            aead_open(
                storage_keys().ratchet,
                state.sealed_device_secrets().as_bytes(),
                &device_secrets_aad(
                    state.identity_commitment(),
                    state.local_device_commitment(),
                    state.manifest_generation(),
                    state.manifest_digest(),
                    state.predecessor_digest(),
                ),
            )
            .unwrap(),
        );
        (repository, history, plaintext)
    }

    #[test]
    fn private_bundle_truncation_bounds_wrong_epoch_and_role_substitution_reject() {
        let (repository, history, plaintext) = initialized();
        let manifest = history.current_manifest().manifest();
        let device = manifest.genesis_device();
        assert!(decode_private(&plaintext, &repository, manifest, device, &storage_keys()).is_ok());
        for end in 0..plaintext.len() {
            assert!(
                decode_private(
                    &plaintext[..end],
                    &repository,
                    manifest,
                    device,
                    &storage_keys()
                )
                .is_err()
            );
        }
        for offset in [0, 8, 24, 56, 88, 120, 152, 184, 216] {
            let mut changed = Zeroizing::new(plaintext.to_vec());
            changed[offset] ^= 0x40;
            assert!(
                decode_private(&changed, &repository, manifest, device, &storage_keys()).is_err()
            );
        }
        let mut trailing = Zeroizing::new(plaintext.to_vec());
        trailing.push(0);
        assert!(decode_private(&trailing, &repository, manifest, device, &storage_keys()).is_err());
        assert!(
            decode_private(
                &vec![0; MAX_PRIVATE_BYTES + 1],
                &repository,
                manifest,
                device,
                &storage_keys()
            )
            .is_err()
        );
        // The final four-byte length follows the fixed-size authority ciphertext.
        let mut declared_huge = Zeroizing::new(plaintext.to_vec());
        declared_huge[277..281].fill(255);
        assert!(
            decode_private(
                &declared_huge,
                &repository,
                manifest,
                device,
                &storage_keys()
            )
            .is_err()
        );
    }

    #[test]
    fn private_roles_really_restore_and_sign_only_inside_the_test_boundary() {
        let (repository, history, _) = initialized();
        let unlocked = restore_roles(&repository, repository.anchor(), &storage_keys()).unwrap();
        let statement = b"synthetic first-device restore proof";
        verify_device_authorization(
            history.current_manifest().manifest(),
            unlocked.roles.device,
            statement,
            unlocked.roles.authorization.sign(statement).to_bytes(),
        )
        .unwrap();
        let canonical_genesis = genesis(&unlocked.roles).unwrap();
        assert_eq!(
            canonical_genesis.genesis_manifest(),
            history.genesis_manifest()
        );
        let expected_root = history
            .current_manifest()
            .manifest()
            .identity_root()
            .to_bytes();
        let snapshot = encode_snapshot_v1(&repository).unwrap();
        assert!(
            !snapshot
                .as_bytes()
                .windows(32)
                .any(|window| window == expected_root)
        );
        for seed in [
            &unlocked.roles.root,
            &unlocked.roles.recovery,
            &unlocked.roles.authorization,
            &unlocked.roles.mls,
        ] {
            let secret = Zeroizing::new(seed.to_bytes());
            assert!(
                !snapshot
                    .as_bytes()
                    .windows(32)
                    .any(|window| window == secret.as_slice())
            );
        }
    }

    #[test]
    fn partial_identity_and_incorrect_history_nonce_metadata_cannot_unlock() {
        let (complete, _, _) = initialized();
        let identity = complete.identity_state().unwrap().clone();
        let mut partial = repository();
        partial
            .transact(
                RepositoryTransaction::new_canonical(
                    partial.profile(),
                    partial.anchor(),
                    vec![
                        RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                        RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                        RepositoryMutation::InitializeIdentityState(identity.clone()),
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        let mut unlock = FirstDeviceUnlockV1::locked();
        assert_eq!(
            unlock.unlock(&partial, partial.anchor(), Some(&storage_keys())),
            Err(FirstDeviceError::Fenced)
        );
        assert!(unlock.manifest().is_none());
        let history = complete.identity_history_state().unwrap();
        let wrong_nonce = StateAeadNonce::from_opaque_bytes([0xe1; 12]).unwrap();
        let inconsistent = IdentityHistoryStateRecord::new(
            history.identity_commitment(),
            history.current_generation(),
            history.current_manifest_digest(),
            history.history_digest(),
            history.sealed_history().clone(),
            wrong_nonce,
        )
        .unwrap();
        let mut changed = repository();
        changed
            .transact(
                RepositoryTransaction::new_canonical(
                    changed.profile(),
                    changed.anchor(),
                    vec![
                        RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
                        RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
                        RepositoryMutation::ClaimStateAeadNonce(wrong_nonce),
                        RepositoryMutation::InitializeIdentityWithHistory {
                            identity,
                            history: inconsistent,
                        },
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        let mut unlock = FirstDeviceUnlockV1::locked();
        assert_eq!(
            unlock.unlock(&changed, changed.anchor(), Some(&storage_keys())),
            Err(FirstDeviceError::Fenced)
        );
        assert!(unlock.manifest().is_none());
    }
}
