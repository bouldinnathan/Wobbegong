//! Explicit native custody for recovered device roles and approved recovery grants.

#[path = "native_recovered_ack_restore.rs"]
mod ack_restore;

use super::{
    CanonicalIdentityHistoryV2, DeviceId, DeviceManifest, EvidenceStorageKeys,
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, RecoveredDeviceUnlockV1,
    UnlockedRecoveredRoles,
};
use crate::integration_evidence::{native_role_admission, restored_roles::RestoredHistory};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, LinuxStorageError, NativeRepositoryConfig,
};

#[cfg(test)]
use crate::integration_evidence::recovery_faults::{Point, checkpoint};

#[cfg(target_os = "linux")]
#[path = "native_recovered_file_package.rs"]
mod file_package;

#[path = "native_recovered_route_issuance.rs"]
mod route_issuance;
#[path = "native_recovered_routes.rs"]
mod routes;

#[path = "native_recovered_delivery_receipt.rs"]
mod delivery_receipt;

/// Bounded native/role refusal; no paths, keys or input payloads are retained.
#[derive(Debug)]
pub enum NativeRecoveredDeviceError {
    /// The ordinary-role restoration contract refused the operation.
    Endpoint(RecoveredDeviceError),
    /// Native custody/storage refused the operation with bounded diagnostics.
    Storage(LinuxStorageError),
}
impl Display for NativeRecoveredDeviceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Endpoint(error) => Display::fmt(error, formatter),
            Self::Storage(error) => Display::fmt(error, formatter),
        }
    }
}
impl Error for NativeRecoveredDeviceError {}

/// Owns a native handle and authenticated ordinary recovered-device roles.
///
/// This type cannot create an identity, export recovery, supply root/recovery/
/// account-deletion authority, become a first-device owner, or enable production sending.
/// Every public projection refreshes custody before returning. No caller keys,
/// raw repository, signing callback or boolean unlock permit is accepted.
/// This is local OS custody, not physical key/data separation. The separate
/// restricted recovered lifecycle controller owns this evidence type.
pub struct NativeRecoveredDeviceSessionV1 {
    roles: RecoveredDeviceUnlockV1,
    repository: Option<LinuxEncryptedRepository>,
}
impl Debug for NativeRecoveredDeviceSessionV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NativeRecoveredDeviceSessionV1([redacted])")
    }
}

impl NativeRecoveredDeviceSessionV1 {
    /// Enumerate authenticated persisted contact pins under fresh native custody.
    /// No caller-selected peer or new verification token, GUI ref or output permit.
    /// Direct use has no OS fence; lifecycle-controller publication is separate.
    ///
    /// # Errors
    /// Refuses stale cursors/custody, corrupt pins or roles. Polled cancellation
    /// clears roles and leaves a sticky fence; no partial catalogue is returned.
    pub async fn list_client_conversations_v1(
        &mut self,
        request: &crate::integration_evidence::ClientConversationListRequestV1,
    ) -> Result<crate::integration_evidence::ClientConversationListV1, NativeRecoveredDeviceError>
    {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_conversation, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        expected.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = client_conversation::list(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = working
                        .bind_catalogue(page)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                page.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Discover bounded opaque DM operation locators under fresh native custody.
    /// No source contents or dispatch authority leave this read. Continuations
    /// are snapshot-bound; every dispatch reauthenticates the retained source.
    /// Direct use still requires separate lifecycle publication fencing.
    /// # Errors
    /// Lost custody or changed owner continuity refuse. An authenticated stale
    /// continuation returns an empty restart-required page without fencing.
    /// Polled cancellation fences the owner and returns no partial page.
    pub async fn scan_outbox_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OutboxDmScanV1,
    ) -> Result<crate::integration_evidence::OutboxDmPageV1, NativeRecoveredDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{owned_dm, owned_outbox};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        expected.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = owned_outbox::scan(model, expected.as_store_anchor(), request)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = working
                        .bind_outbox(page)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                page.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Resolve a stable single-DM context from current native roles and a
    /// verified, encrypted contact pin. No GUI reference or output permission.
    /// Direct access has no OS fence; use the lifecycle controller for publication.
    ///
    /// # Errors
    /// Locked/stale custody, missing pins, self contacts or role mismatch refuse
    /// resolution. Cancellation after polling clears roles and leaves a fence.
    pub async fn resolve_client_conversation_v1(
        &mut self,
        peer: wobbegong_secure_identity::VerifiedContact,
    ) -> Result<crate::integration_evidence::ClientConversationV1, NativeRecoveredDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_conversation, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
            #[cfg(test)]
            checkpoint(Point::ClientConversationBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        expected.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let conversation = client_conversation::resolve(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        peer,
                        &keys,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let conversation = working
                        .bind_conversation(conversation)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((current, conversation))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientConversationChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, conversation)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                conversation.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Prepare immutable literal text under current custody, local roles and
    /// the exact authenticated conversation/pin. No persistence or sending.
    /// The lifecycle controller additionally fences OS state and publication;
    /// direct access supplies no GUI admission or live output permission.
    /// # Errors
    /// Locked/stale custody or mismatched conversation/history refuses. Once
    /// polled, cancellation clears roles and leaves this owner fenced.
    pub async fn prepare_client_message_draft_v1(
        &mut self,
        request: crate::integration_evidence::ClientMessageDraftRequestV1,
    ) -> Result<crate::integration_evidence::ClientMessageDraftV1, NativeRecoveredDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_message_draft, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
            #[cfg(test)]
            checkpoint(Point::ClientMessageDraftBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        expected.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let draft = client_message_draft::prepare(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let draft = working
                        .bind_draft(draft)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((current, draft))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientMessageDraftChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, draft)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                draft.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Reads a bounded private-message snapshot using only ordinary recovered
    /// roles. Same limits/authentication as the first-device reader; no account
    /// authority, implicit unlock, mutation, GUI permission or time-order claim.
    /// Direct session access is not an OS fence; use the restricted lifecycle API.
    ///
    /// # Errors
    /// Stale custody/cursors, corrupt catalogue/content or failed authorship
    /// refuse the whole result. Polled cancellation clears authority and fences.
    pub async fn read_message_page_v1(
        &mut self,
        request: &crate::integration_evidence::MessagePageRequestV1,
    ) -> Result<crate::integration_evidence::MessagePageV1, NativeRecoveredDeviceError> {
        use crate::integration_evidence::{message_page, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
            #[cfg(test)]
            checkpoint(Point::MessagePageBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        expected.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = message_page::read(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let page = working
                        .bind_messages(page)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::MessagePageChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                page.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    #[cfg(test)]
    pub(crate) fn test_with_roles(roles: RecoveredDeviceUnlockV1) -> Self {
        Self {
            roles,
            repository: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn test_has_no_held_state(&self) -> bool {
        self.roles.unlocked.is_none() && self.repository.is_none()
    }

    /// Constructs an empty evidence owner without contacting the OS.
    #[must_use]
    pub const fn locked() -> Self {
        Self {
            roles: RecoveredDeviceUnlockV1::locked(),
            repository: None,
        }
    }

    /// Last observed state, not a continuous assertion about OS/keyring locks.
    #[must_use]
    pub const fn state(&self) -> RecoveredDeviceUnlockStateV1 {
        self.roles.state()
    }

    /// Drops held roles, history and repository; a fence remains sticky.
    pub fn lock(&mut self) {
        self.roles.lock();
        self.repository = None;
    }

    fn begin(&mut self) -> Result<(), NativeRecoveredDeviceError> {
        self.lock();
        if self.state() == RecoveredDeviceUnlockStateV1::Fenced {
            return Err(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ));
        }
        self.roles.state = RecoveredDeviceUnlockStateV1::Unlocking;
        Ok(())
    }

    fn reject(&mut self, error: NativeRecoveredDeviceError) -> NativeRecoveredDeviceError {
        self.repository = None;
        self.roles.unlocked = None;
        self.roles.state = match &error {
            NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable) => {
                RecoveredDeviceUnlockStateV1::Unavailable
            }
            NativeRecoveredDeviceError::Storage(error)
                if matches!(error.code(), "WB-LNX-004" | "WB-LNX-005" | "WB-LNX-006") =>
            {
                RecoveredDeviceUnlockStateV1::Unavailable
            }
            _ => RecoveredDeviceUnlockStateV1::Fenced,
        };
        error
    }

    #[cfg(feature = "native-linux-selected-unlock-evidence")]
    pub(in crate::integration_evidence) fn begin_selected(
        &mut self,
    ) -> Result<SelectedAttempt<'_>, NativeRecoveredDeviceError> {
        self.begin()?;
        Ok(SelectedAttempt {
            restored: None,
            attempt: Attempt {
                owner: self,
                pending: true,
            },
        })
    }

    /// Opens only existing imported state and restores its ordinary roles.
    ///
    /// Once polled, cancellation clears this owner's authority and fences it.
    /// Dropping an unpolled future does not begin the operation or change state.
    /// No identity, key, nonce or repository transaction is created here.
    ///
    /// # Errors
    /// Refuses missing/locked/replaced custody, ambiguous state, legacy/private
    /// format mismatch, revoked/promoted devices and every failed role binding.
    pub async fn unlock(
        &mut self,
        config: NativeRepositoryConfig,
    ) -> Result<(), NativeRecoveredDeviceError> {
        self.begin()?;
        let attempt = Attempt {
            owner: self,
            pending: true,
        };
        let result = async {
            #[cfg(test)]
            checkpoint(Point::RecoveredUnlockBegun).await;
            let mut repository = LinuxEncryptedRepository::open(config)
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?;
            #[cfg(test)]
            checkpoint(Point::RecoveredUnlockOpened).await;
            let roles = restore_custodied(&mut repository).await?;
            #[cfg(test)]
            checkpoint(Point::RecoveredUnlockChecked).await;
            Ok((repository, roles))
        }
        .await;
        attempt.finish(result)
    }

    /// Reauthenticates custody and roles, dropping old roles before awaiting.
    ///
    /// # Errors
    /// Requires an existing explicitly unlocked native handle. Failure or
    /// cancellation clears authority; cancellation leaves a sticky fence.
    pub async fn refresh(&mut self) -> Result<(), NativeRecoveredDeviceError> {
        let repository = self.repository.take();
        self.begin()?;
        let attempt = Attempt {
            owner: self,
            pending: true,
        };
        let result = async {
            #[cfg(test)]
            checkpoint(Point::RecoveredRefreshBegun).await;
            let mut repository = repository.ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            ))?;
            let roles = restore_custodied(&mut repository).await?;
            #[cfg(test)]
            checkpoint(Point::RecoveredRefreshChecked).await;
            Ok((repository, roles))
        }
        .await;
        attempt.finish(result)
    }

    /// Returns the current public manifest only after fresh custody validation.
    ///
    /// # Errors
    /// Refuses unavailable or invalid custody, without returning cached history.
    pub async fn manifest(&mut self) -> Result<DeviceManifest, NativeRecoveredDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let result = self
            .roles
            .manifest()
            .ok_or(crate::EndpointError::EnvelopeBounds)
            .and_then(|value| working.copy_manifest(value))
            .and_then(
                crate::integration_evidence::native_projection_admission::ReadOutput::publish,
            );
        result.map_err(|_| {
            self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))
        })
    }

    /// Returns complete authenticated history after fresh custody validation.
    /// This public snapshot is not a network-freshness or signing capability.
    ///
    /// # Errors
    /// Refuses unavailable or invalid custody, without returning cached history.
    pub async fn identity_history(
        &mut self,
    ) -> Result<CanonicalIdentityHistoryV2, NativeRecoveredDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let result = self
            .roles
            .identity_history()
            .ok_or(crate::EndpointError::EnvelopeBounds)
            .and_then(|value| working.copy_history(value))
            .and_then(
                crate::integration_evidence::native_projection_admission::ReadOutput::publish,
            );
        result.map_err(|_| {
            self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))
        })
    }

    async fn refresh_public_snapshot(
        &mut self,
    ) -> Result<
        crate::integration_evidence::native_projection_admission::Working,
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::native_projection_admission::Working;
        let repository = self.repository.take();
        self.begin()?;
        let attempt = Attempt {
            owner: self,
            pending: true,
        };
        let result = async {
            #[cfg(test)]
            checkpoint(Point::RecoveredRefreshBegun).await;
            let mut repository = repository.ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            ))?;
            let working = Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(expected, |model, keys| {
                    let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    restore_projection_roles(model, expected.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::RecoveredRefreshChecked).await;
            working
                .check()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            Ok((repository, roles, working))
        }
        .await;
        let mut completed_work = None;
        attempt.finish(result.map(|(repository, roles, working)| {
            completed_work = Some(working);
            (repository, roles)
        }))?;
        completed_work.ok_or_else(|| {
            self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))
        })
    }

    /// Returns the ordinary device ID after fresh custody validation.
    ///
    /// # Errors
    /// Refuses unavailable or invalid custody, without returning a cached ID.
    pub async fn local_device(&mut self) -> Result<DeviceId, NativeRecoveredDeviceError> {
        self.refresh().await?;
        self.roles
            .local_device()
            .ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))
    }

    /// Creates a one-use authority request under current native custody.
    ///
    /// # Errors
    /// Refuses unavailable custody or a device already holding authority.
    pub async fn begin_recovery_authority_offer_v1(
        &mut self,
        current_bucket: u64,
    ) -> Result<super::PendingRecoveryAuthorityOfferV1, NativeRecoveredDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let fenced = || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced);
        let current = self.roles.unlocked.as_ref().ok_or_else(fenced)?;
        let pending = super::authority::prepare_offer(current, current_bucket)
            .map_err(NativeRecoveredDeviceError::Endpoint)?;
        working.check().map_err(|_| fenced())?;
        Ok(pending)
    }

    /// Validates a sealed authority grant and returns the digest for confirmation.
    ///
    /// # Errors
    /// Refuses invalid custody or a grant for different or expired request.
    pub async fn review_recovery_authority_grant_v1(
        &mut self,
        pending: &super::PendingRecoveryAuthorityOfferV1,
        file: &[u8],
        current_bucket: u64,
    ) -> Result<[u8; 32], NativeRecoveredDeviceError> {
        use sha2::{Digest, Sha256};
        let working = self.refresh_public_snapshot().await?;
        let fenced = || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced);
        let current = self.roles.unlocked.as_ref().ok_or_else(fenced)?;
        super::authority::validate_grant(current, pending, file, current_bucket)
            .map_err(NativeRecoveredDeviceError::Endpoint)?;
        working.check().map_err(|_| fenced())?;
        Ok(Sha256::digest(file).into())
    }

    /// Commits exactly the reviewed grant to this native profile.
    ///
    /// # Errors
    /// Refuses changed input and unavailable or invalid custody. A failed or
    /// interrupted write needs an explicit reopen to reconcile durable state.
    pub async fn confirm_recovery_authority_grant_v1(
        &mut self,
        pending: super::PendingRecoveryAuthorityOfferV1,
        file: &[u8],
        approved_sha256: [u8; 32],
        current_bucket: u64,
    ) -> Result<(), NativeRecoveredDeviceError> {
        use crate::integration_evidence::{
            first_device::authority::MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1,
            native_projection_admission::Working, owned_dm,
        };
        use sha2::{Digest, Sha256};
        let fenced = || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced);
        if file.len() > MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1
            || <[u8; 32]>::from(Sha256::digest(file)) != approved_sha256
        {
            return Err(fenced());
        }
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working = Working::begin().map_err(|_| fenced())?;
            let anchor = repository.anchor();
            let (transaction, history_digest) = repository
                .with_endpoint_wrapping_keys(anchor, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_projection_roles(model, anchor.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let grant =
                        super::authority::validate_grant(&current, &pending, file, current_bucket)?;
                    let transaction = super::authority::prepare_installation(
                        model,
                        anchor.as_store_anchor(),
                        &keys,
                        &current,
                        &grant,
                    )?;
                    Ok((
                        transaction,
                        <[u8; 32]>::from(Sha256::digest(grant.history.as_bytes())),
                    ))
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            drop(pending);
            working.check().map_err(|_| fenced())?;
            repository
                .commit_transaction(anchor, transaction)
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?;
            let committed = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(committed, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    restore_projection_roles(model, committed.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if roles.recovery_authority.is_none()
                || <[u8; 32]>::from(Sha256::digest(roles.history.as_bytes())) != history_digest
            {
                return Err(fenced());
            }
            Ok(roles)
        }
        .await;
        match result {
            Ok(roles) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                Ok(())
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Uses a separately granted native recovery role to enroll a replacement.
    ///
    /// # Errors
    /// Refuses an ordinary device, invalid custody, and invalid offers. A failed
    /// or interrupted operation must be reconciled by an explicit reopen.
    pub async fn export_recovery_with_authority_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: Option<&wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1>,
    ) -> Result<
        crate::integration_evidence::RegisteredRecoveryExportCommitV2,
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::{
            native_projection_admission::Working, owned_dm, restored_roles::check_recovery_export,
        };
        if !self.roles.holds_recovery_authority() {
            return Err(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            ));
        }
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let fenced = || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced);
        let result = async {
            let working = Working::begin().map_err(|_| fenced())?;
            check_recovery_export().map_err(|()| fenced())?;
            let anchor = repository.anchor();
            let mut prepared = repository
                .with_endpoint_wrapping_keys(anchor, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_projection_roles(model, anchor.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    super::authority::prepare_recovery(
                        model,
                        anchor.as_store_anchor(),
                        &current,
                        current_bucket,
                        offer,
                        selection,
                        &keys,
                    )
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            prepared.check_native_preparation().map_err(|_| fenced())?;
            let commit = if let Some(tx) = prepared.take_transaction().map_err(|_| fenced())? {
                Some(
                    repository
                        .commit_transaction(anchor, tx)
                        .await
                        .map_err(NativeRecoveredDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            let committed = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(committed, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    restore_projection_roles(model, committed.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if roles.recovery_authority.is_none() {
                return Err(fenced());
            }
            let result = prepared.into_native_commit(commit).map_err(|_| fenced())?;
            Ok((roles, result))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                Ok(receipt)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Revokes another account device using the recovery role held in this profile.
    /// It returns the signed history after native storage commits and reopens.
    ///
    /// # Errors
    /// Refuses unavailable authority, invalid custody, unknown devices and
    /// self-revocation. After an interrupted write, explicitly reopen this profile.
    pub async fn revoke_lost_device_v2(
        &mut self,
        lost_device: DeviceId,
    ) -> Result<CanonicalIdentityHistoryV2, NativeRecoveredDeviceError> {
        use crate::integration_evidence::first_device::revocation::prepare_revocation_for_signer;
        self.commit_authority_change(
            |model, anchor, current, signer, keys| {
                let (history, transaction) = prepare_revocation_for_signer(
                    model,
                    anchor,
                    &current.history,
                    signer,
                    lost_device,
                    keys,
                )
                .map_err(|_| RecoveredDeviceError::Fenced)?;
                Ok((transaction, history))
            },
            |history, reopened| {
                if history == reopened {
                    Ok(())
                } else {
                    Err(RecoveredDeviceError::Fenced)
                }
            },
        )
        .await
    }

    /// Approves a separately signed recovery-authority request from this profile.
    /// It returns only the recipient's sealed grant after durable verification.
    ///
    /// # Errors
    /// Refuses stale custody, unavailable authority and invalid approval. Reopen
    /// after any interruption before retrying.
    pub async fn approve_recovery_authority_v1(
        &mut self,
        offer: &[u8],
        approved_device: DeviceId,
        current_bucket: u64,
    ) -> Result<Vec<u8>, NativeRecoveredDeviceError> {
        use crate::integration_evidence::first_device::authority::prepare_grant_for_signer;
        let prepared = self
            .commit_authority_change(
                |model, anchor, current, signer, keys| {
                    let mut prepared = prepare_grant_for_signer(
                        model,
                        anchor,
                        &current.history,
                        signer,
                        offer,
                        approved_device,
                        current_bucket,
                        keys,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    Ok((prepared.transaction.take(), prepared))
                },
                |prepared, reopened| {
                    prepared
                        .verify_reopen(reopened)
                        .map_err(|_| RecoveredDeviceError::Fenced)
                },
            )
            .await?;
        Ok(prepared.file)
    }

    async fn commit_authority_change<T>(
        &mut self,
        prepare: impl FnOnce(
            &super::RepositoryContractModel,
            super::StoreAnchor,
            &UnlockedRecoveredRoles,
            crate::integration_evidence::first_device::RecoveryAuthoritySigner<'_>,
            &EvidenceStorageKeys<'_>,
        ) -> Result<
            (
                Option<wobbegong_secure_repository::RepositoryTransaction>,
                T,
            ),
            RecoveredDeviceError,
        >,
        verify: impl FnOnce(&T, &CanonicalIdentityHistoryV2) -> Result<(), RecoveredDeviceError>,
    ) -> Result<T, NativeRecoveredDeviceError> {
        use crate::integration_evidence::{
            first_device::RecoveryAuthoritySigner, native_projection_admission::Working, owned_dm,
            restored_roles::check_recovery_export,
        };

        if !self.roles.holds_recovery_authority() {
            return Err(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            ));
        }
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let fenced = || NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced);
        let result = async {
            let working = Working::begin().map_err(|_| fenced())?;
            check_recovery_export().map_err(|()| fenced())?;
            let anchor = repository.anchor();
            let (transaction, output) = repository
                .with_endpoint_wrapping_keys(anchor, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_projection_roles(model, anchor.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let signer = RecoveryAuthoritySigner {
                        device: current.roles.device,
                        recovery: current
                            .recovery_authority
                            .as_ref()
                            .ok_or(RecoveredDeviceError::Unavailable)?,
                        authorization: &current.roles.authorization,
                    };
                    prepare(model, anchor.as_store_anchor(), &current, signer, &keys)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if let Some(transaction) = transaction {
                repository
                    .commit_transaction(anchor, transaction)
                    .await
                    .map_err(NativeRecoveredDeviceError::Storage)?;
            }
            let committed = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(committed, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    restore_projection_roles(model, committed.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            verify(&output, &roles.history).map_err(NativeRecoveredDeviceError::Endpoint)?;
            Ok((roles, output))
        }
        .await;
        match result {
            Ok((roles, output)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                Ok(output)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Signs and atomically retains a DM using ordinary native-custodied roles.
    ///
    /// Requires explicit unlock and a pinned strong peer history. No account
    /// administration, caller key/anchor, raw signer or ratchet handle is exposed.
    /// Only sealed preparation crosses custody awaits; even exact retries pass
    /// final custody/role restoration before returning. No carrier is opened.
    ///
    /// # Errors
    /// Failure clears authority. A polled cancellation fences this owner; an
    /// uncertain or completed transaction is reconciled after fresh unlock with
    /// the exact immutable request, never inferred to have rolled back.
    pub async fn prepare_and_commit_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeRecoveredDeviceError>
    {
        self.prepare_dm(crate::integration_evidence::owned_dm::Preparation::Owned(
            request,
        ))
        .await
    }

    /// Sign, encrypt and atomically retain only the original authenticated draft.
    /// Draft validation occurs inside the same custody callback and snapshot as
    /// DM preparation, before entropy or mutations; final custody still fences
    /// result publication. Only sealed preparation leaves the custody callback;
    /// the caller still owns the borrowed draft and request across awaits.
    /// The separate evidence request still supplies route/prekey/event/time data;
    /// this does not implement a trusted route resolver or ordinary client send.
    /// # Errors
    /// Lost/locked custody, changed preview context or invalid delivery inputs
    /// refuse. Once polled, cancellation remains uncertain and fences the owner;
    /// reconcile through fresh unlock, never infer rollback or retry as a new event.
    pub async fn prepare_and_commit_draft_v1(
        &mut self,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeRecoveredDeviceError>
    {
        self.prepare_dm(crate::integration_evidence::owned_dm::Preparation::Draft {
            draft,
            request,
        })
        .await
    }

    /// Resolve stored authenticated routes and commit the immutable draft inside
    /// one native custody snapshot. No caller route, prekey, peer or body enters.
    /// Event/time are still evidence data; core and transport authority are separate.
    /// # Errors
    /// Any missing/expired route or context loss refuses the whole operation.
    /// Polled cancellation fences this owner; a commit may exist. Reopen and
    /// reconcile the original event, never infer rollback or report success early.
    pub async fn prepare_and_commit_stored_draft_v1(
        &mut self,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        context: &crate::integration_evidence::ClientStoredDraftSendV1,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeRecoveredDeviceError>
    {
        self.prepare_dm(
            crate::integration_evidence::owned_dm::Preparation::StoredDraft { draft, context },
        )
        .await
    }

    /// Commit the immutable draft using authenticated stored routes and retain
    /// only compact client evidence. Per-recipient payloads stay in the encrypted
    /// store; their returned copies are destroyed inside preparation, before
    /// the commit await. Transaction/backend scratch still needs its own bounds.
    /// This does not supply core admission, fresh trusted time, a live result
    /// guard, physical durability, output authority or permission to transmit.
    /// # Errors
    /// Original custody/draft/route failures retain the existing fencing rules.
    /// Polled cancellation remains uncertain; a commit may exist. Never infer
    /// rollback or retry under a new event. Reopen and reconcile the original.
    pub async fn prepare_and_commit_stored_draft_receipt_v1(
        &mut self,
        draft: &crate::integration_evidence::ClientMessageDraftV1,
        context: &crate::integration_evidence::ClientStoredDraftSendV1,
    ) -> Result<crate::integration_evidence::ClientDmCommitEvidenceV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_dm::{DmOutput, Preparation};
        self.prepare_dm_output(
            Preparation::StoredDraft { draft, context },
            DmOutput::Client,
        )
        .await?
        .into_client()
        .map_err(|_| {
            self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))
        })
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(in crate::integration_evidence) async fn commit_prepared_send(
        &mut self,
        guard: &crate::integration_evidence::PreparedSend,
    ) -> Result<crate::integration_evidence::ClientDmCommitEvidenceV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_dm::{DmOutput, Preparation};
        self.prepare_dm_output(Preparation::GuardedStored(guard), DmOutput::Client)
            .await?
            .into_client()
            .map_err(|_| {
                self.reject(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced,
                ))
            })
    }

    async fn prepare_dm(
        &mut self,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeRecoveredDeviceError>
    {
        self.prepare_dm_output(input, crate::integration_evidence::owned_dm::DmOutput::Full)
            .await?
            .into_full()
            .map_err(|_| {
                self.reject(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced,
                ))
            })
    }

    async fn prepare_dm_output(
        &mut self,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
        output: crate::integration_evidence::owned_dm::DmOutput,
    ) -> Result<crate::integration_evidence::owned_dm::DmCommitOutput, NativeRecoveredDeviceError>
    {
        Box::pin(self.prepare_dm_output_inner(input, output)).await
    }

    // Charge the actual boxed body as well as the caller future. The box uses
    // the existing operation backing ceiling; it does not create free storage.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(in crate::integration_evidence) fn dm_preparation_heap_bytes() -> usize {
        fn size<'a, O: 'a, F: std::future::Future>(
            _: impl FnOnce(
                &'a mut O,
                crate::integration_evidence::owned_dm::Preparation<'a, 'a>,
                crate::integration_evidence::owned_dm::DmOutput,
            ) -> F,
        ) -> usize {
            std::mem::size_of::<F>()
        }
        size(Self::prepare_dm_output_inner)
    }

    #[allow(clippy::too_many_lines)] // Keep original custody/fencing and effect checks in one scope.
    async fn prepare_dm_output_inner(
        &mut self,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
        output: crate::integration_evidence::owned_dm::DmOutput,
    ) -> Result<crate::integration_evidence::owned_dm::DmCommitOutput, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::{native_dm_admission::Working, owned_dm};
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let guard = match &input {
            owned_dm::Preparation::GuardedStored(guard) => Some(*guard),
            _ => None,
        };
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Some(guard) = guard {
            guard
                .check()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
        }

        if self.roles.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(NativeRecoveredDeviceError::Endpoint(
                if self.roles.state == RecoveredDeviceUnlockStateV1::Fenced {
                    RecoveredDeviceError::Fenced
                } else {
                    RecoveredDeviceError::Unavailable
                },
            ));
        }
        let repository = self.repository.take();
        self.roles.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self
            .roles
            .unlocked
            .take()
            .ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let Some(mut repository) = repository else {
            return Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            )));
        };
        let result = async {
            #[cfg(test)]
            checkpoint(Point::DmBegun).await;
            let working = Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_dm_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let sender = owned_dm::OwnedSender {
                        account: &current.roles.olm,
                        authorization: &current.roles.authorization,
                        history: &current.history,
                        device: current.roles.device,
                    };
                    input
                        .check_native(model, expected.as_store_anchor(), &keys, &sender)
                        .map_err(|_| RecoveredDeviceError::Fenced)?;
                    input
                        .prepare(
                            model,
                            expected.as_store_anchor(),
                            &keys,
                            &sender,
                            &current.roles.route,
                        )
                        .and_then(|prepared| output.prepare(prepared))
                        .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::DmPrepared).await;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(guard) = guard {
                guard.check_effect().map_err(|_| {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })?;
            }
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            {
                let operation = repository.commit_transaction(expected, transaction);
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                let commit =
                    crate::integration_evidence::PreparedSend::during_effect(guard, operation)
                        .await
                        .map_err(|_| {
                            NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                        })?;
                #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
                let commit = operation.await;
                let commit = commit
                    .map_err(NativeRecoveredDeviceError::Storage)?
                    .contract_commit();
                #[cfg(test)]
                checkpoint(Point::DmCommitted).await;
                Some(commit)
            } else {
                None
            };
            let roles = restore_dm_custodied(&mut repository, prepared.working()).await?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::DmChecked).await;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(guard) = guard {
                guard.check_effect().map_err(|_| {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })?;
            }
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
    /// Pins or extends a verified contact through native custody, never caller keys.
    ///
    /// Exact authenticated state returns an unchanged outcome without generating
    /// ciphertext or fabricating its original commit. A write requires the exact
    /// current expected history and a strict complete-prefix extension.
    /// # Errors
    /// Requires explicit unlock. Refusal clears authority; polled cancellation
    /// fences the handle. A commit may exist: fresh unlock and exact read/retry
    /// reconcile it. This is not network freshness, sending or physical durability.
    pub async fn pin_contact_history_v2(
        &mut self,
        request: &crate::integration_evidence::OwnedContactPinRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Pin(request))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Applies a signed revocation to an already verified contact's local pin.
    ///
    /// # Errors
    /// Refuses missing pins, rollback, forks, invalid proofs, and any change
    /// that does not revoke the named device. A failure requires a fresh unlock.
    pub async fn apply_contact_device_revocation_v2(
        &mut self,
        lost_device: DeviceId,
        history: &CanonicalIdentityHistoryV2,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::RevokeDevice(history, lost_device))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Encrypts an already committed local revocation for one active device of a verified contact.
    /// # Errors
    /// Refuses missing pins, inactive recipients, unauthorized history, or unavailable custody.
    pub async fn seal_contact_revocation_notice_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<Vec<u8>, NativeRecoveredDeviceError> {
        self.seal_contact_revocation_notice(contact, recipient, lost, false)
            .await
    }

    /// Retains and exports an encrypted revocation with a reply route to this device.
    /// Repeating this operation reuses the exact notice while its receipt is pending.
    /// # Errors
    /// Refuses missing pins, inactive devices, invalid history, or unavailable custody.
    pub async fn seal_contact_revocation_notice_v2(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<Vec<u8>, NativeRecoveredDeviceError> {
        self.seal_contact_revocation_notice(contact, recipient, lost, true)
            .await
    }

    async fn seal_contact_revocation_notice(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
        request_receipt: bool,
    ) -> Result<Vec<u8>, NativeRecoveredDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::SealRevocation {
                contact,
                recipient,
                lost,
                request_receipt,
            })
            .await?
        {
            ContactOperationResult::RevocationNotice(bytes) => Ok(bytes),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Opens an encrypted notice and applies its signed revocation to an existing pin.
    /// # Errors
    /// Refuses misaddressed, invalid, forked, or stale notices and unknown contacts.
    pub async fn receive_contact_revocation_notice_v1(
        &mut self,
        notice: &[u8],
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ReceiveRevocation {
                notice,
                return_receipt: false,
            })
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Applies a reply-capable notice to an existing pin and seals the receipt for its exporter.
    /// An exact repeat can produce a new receipt without changing the pin.
    /// # Errors
    /// Refuses notices without a valid reply route or whose signed history cannot be applied.
    pub async fn receive_contact_revocation_with_receipt_v1(
        &mut self,
        notice: &[u8],
    ) -> Result<
        (
            crate::integration_evidence::OwnedContactPinOutcomeV1,
            Vec<u8>,
        ),
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ReceiveRevocation {
                notice,
                return_receipt: true,
            })
            .await?
        {
            ContactOperationResult::ReceivedRevocation { outcome, receipt } => {
                Ok((outcome, receipt))
            }
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Verifies application of one exact notice and clears its matching pending entry.
    /// # Errors
    /// Refuses altered or misaddressed receipts, unknown or revoked devices, and unavailable custody.
    pub async fn verify_contact_revocation_receipt_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: DeviceId,
        notice_digest: [u8; 32],
        receipt: &[u8],
    ) -> Result<(), NativeRecoveredDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::VerifyRevocationReceipt {
                contact,
                recipient,
                notice_digest,
                receipt,
            })
            .await?
        {
            ContactOperationResult::VerifiedRevocationReceipt => Ok(()),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Runs one explicit operation for an already provisioned private revocation path.
    /// # Errors
    /// Refuses invalid route, pin, notice, or receipt state and unavailable native custody.
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    pub async fn private_contact_revocation_path_v1(
        &mut self,
        request: crate::integration_evidence::ContactRevocationPathRequestV1<'_>,
    ) -> Result<
        crate::integration_evidence::ContactRevocationPathResultV1,
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::PrivateRevocationPath(request))
            .await?
        {
            ContactOperationResult::PrivateRevocationPath(result) => Ok(*result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Lists the pending notices retained in this device's unlocked vault.
    /// # Errors
    /// Refuses unavailable custody and invalid or mismatched retained records.
    pub async fn pending_contact_revocations_v1(
        &mut self,
    ) -> Result<Vec<crate::integration_evidence::PendingRevocationV1>, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ListPendingRevocations)
            .await?
        {
            ContactOperationResult::PendingRevocations(entries) => Ok(entries),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Drops a selected operation from the local outbox. Copies already sent stay valid.
    /// # Errors
    /// Refuses unavailable custody and invalid or mismatched retained records.
    pub async fn cancel_pending_contact_revocation_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    ) -> Result<bool, NativeRecoveredDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::CancelPendingRevocation {
                contact,
                recipient,
                lost,
            })
            .await?
        {
            ContactOperationResult::CancelledPendingRevocation(removed) => Ok(removed),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    pub(in crate::integration_evidence) async fn abandon_confirmed_contact(
        &mut self,
        confirmed: &crate::integration_evidence::ConfirmedAbandonment,
    ) -> Result<crate::integration_evidence::ContactJournalEntryV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ConfirmedAbandonment(confirmed))
            .await?
        {
            ContactOperationResult::Abandoned(result) => Ok(*result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Reauthenticate the exact Prepared record at its original store snapshot.
    /// Read-only custody operation: no transaction or activity renewal. Returned
    /// snapshot data needs a retained client scope and fresh confirmation before use.
    /// # Errors
    /// Locked/uncertain custody, changed snapshot, foreign/terminal entry or bad intent.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub async fn check_contact_abandonment_v1(
        &mut self,
        entry: &crate::integration_evidence::ContactJournalEntryV1,
    ) -> Result<crate::integration_evidence::ContactAbandonmentCheckV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::CheckAbandonment(entry))
            .await?
        {
            ContactOperationResult::AbandonmentChecked(checked) => Ok(*checked),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(in crate::integration_evidence) async fn pin_confirmed_contact(
        &mut self,
        confirmed: &crate::integration_evidence::ConfirmedContact,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Confirmed(confirmed))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Read at most 32 authenticated historical contact operations under custody.
    /// Requires explicit unlock; no GUI view, retry or current pin authority.
    /// Use the lifecycle controller for original source/deadline/publication checks.
    /// # Errors
    /// Locked or ambiguous storage, foreign/stale cursor or failed intent authentication.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub async fn list_contact_confirmations_v1(
        &mut self,
        request: &crate::integration_evidence::ContactJournalRequestV1,
    ) -> Result<crate::integration_evidence::ContactJournalPageV1, NativeRecoveredDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Journal(request))
            .await?
        {
            ContactOperationResult::Journal(page) => Ok(*page),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Retire one exact still-Prepared journal entry; never apply its old ceremony.
    ///
    /// Native repository ownership serializes the operation and excludes other
    /// writers. Lost native work fences this owner and drops that ownership;
    /// reopening must resolve every persisted external-write uncertainty before
    /// this method can run. Reauthenticate the exact snapshot/intent before the
    /// singleton abandonment commit. A late effect may suppress the result:
    /// explicitly unlock and enumerate again, never reset or replay the old entry.
    /// This is native custody evidence, not fresh human or GUI admission.
    /// # Errors
    /// Locked/uncertain custody, changed snapshot, foreign/terminal entry or cancellation.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub async fn abandon_contact_confirmation_v1(
        &mut self,
        entry: &crate::integration_evidence::ContactJournalEntryV1,
    ) -> Result<crate::integration_evidence::ContactJournalEntryV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Abandon(entry))
            .await?
        {
            ContactOperationResult::Abandoned(entry) => Ok(*entry),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Reads an authenticated strong peer history; genuine absence returns None.
    ///
    /// Requires explicit unlock and fresh custody before returning public history.
    /// No cached plaintext view, original commit receipt or network freshness is asserted.
    /// # Errors
    /// Rejects self-pins, legacy/corrupt state, stale custody and cancellation.
    /// Present unauthenticated state is never interpreted as absence.
    pub async fn pinned_contact_history_v2(
        &mut self,
        contact: wobbegong_secure_identity::VerifiedContact,
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeRecoveredDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Read(contact))
            .await?
        {
            ContactOperationResult::History(history) => Ok(*history),
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Prepare the same immutable contact comparison using ordinary recovered roles.
    ///
    /// Reads authenticated local state and an exact existing pin without writing
    /// or gaining root/recovery authority. Core-selected direction/time are data
    /// checks; this is not human comparison, GUI ingress or contact confirmation.
    /// # Errors
    /// Locked/lost custody, expired/reflected/self candidate, rollback/fork or
    /// malformed current pin. Refusal/cancellation fences the direct session.
    pub async fn prepare_client_contact_comparison_v1(
        &mut self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
        direction: wobbegong_secure_identity::InviteDirectionV1,
        current_bucket: u64,
    ) -> Result<crate::integration_evidence::ClientContactComparisonV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::{
            ClientContactComparisonV1,
            owned_contact::{ContactOperation, ContactOperationResult},
        };
        match self
            .contact_operation(ContactOperation::Compare(
                &candidate,
                direction,
                current_bucket,
            ))
            .await?
        {
            ContactOperationResult::Comparison(current) => {
                Ok(ClientContactComparisonV1::from_current(candidate, *current))
            }
            _ => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Issues signed bootstrap keys only after native encrypted-state commit.
    ///
    /// Accepts bounded public intent, not wrapping keys, a signer or a raw store.
    /// Exact latest retry reauthenticates retained state without a new commit.
    /// This does not publish keys to a carrier or claim physical separation.
    /// # Errors
    /// Requires explicit unlock. Refusal or polled cancellation fences this
    /// handle; a commit may already exist. Reopen and reconcile the exact request.
    /// Direct session access supplies custody, not an OS observation fence.
    pub async fn issue_prekeys_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedPrekeyIssueRequestV1,
    ) -> Result<crate::integration_evidence::OwnedPrekeyIssueOutcomeV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self
            .prekey_operation(PrekeyOperation::Issue(request))
            .await?
        {
            PrekeyOutcome::Issued(result) => Ok(result),
            PrekeyOutcome::Inventory(_) => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Reads the authenticated retained key count under fresh native custody.
    ///
    /// Includes expired keys; never retires private keys or implicitly unlocks.
    /// Use the lifecycle facade for OS observation and publication fencing.
    /// # Errors
    /// Refuses locked, fenced, cancelled, corrupt or failed-custody state.
    pub async fn prekey_inventory_v1(
        &mut self,
    ) -> Result<crate::integration_evidence::OwnedPrekeyInventoryV1, NativeRecoveredDeviceError>
    {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self.prekey_operation(PrekeyOperation::Inventory).await? {
            PrekeyOutcome::Inventory(result) => Ok(result),
            PrekeyOutcome::Issued(_) => Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))),
        }
    }

    /// Authenticates sealed incoming bytes with ordinary recovered-device roles
    /// and atomically commits receive state under native custody. No root signer,
    /// plaintext return, listener, ACK sending or `LocalDurable` claim is added.
    /// Direct session access does not supply an OS observation/publication fence;
    /// use the lifecycle facade for that boundary.
    ///
    /// # Errors
    /// Requires explicit unlock. Refusal or polled cancellation clears authority
    /// and fences this handle. Reopen and reconcile exact input after ambiguity.
    pub async fn receive_and_commit_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeRecoveredDeviceError>
    {
        self.receive_dm_operation(
            request,
            #[cfg(all(
                target_os = "linux",
                feature = "native-linux-supervised-carrier-evidence"
            ))]
            None,
        )
        .await
    }

    /// Internal imported-file receive; publication requires the lifecycle facade.
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(in crate::integration_evidence) async fn import_file_and_commit_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeRecoveredDeviceError>
    {
        self.receive_dm_operation(request, Some(proxy)).await
    }

    #[allow(clippy::too_many_lines)] // Keep custody, work and commit/publication fences ordered together.
    async fn receive_dm_operation(
        &mut self,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
        #[cfg(all(
            target_os = "linux",
            feature = "native-linux-supervised-carrier-evidence"
        ))]
        file: Option<&mut crate::integration_evidence::ManagedCarrierProxyV1>,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeRecoveredDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_incoming_admission, owned_dm, owned_receive};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingBegun).await;
            let working = native_incoming_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            owned_receive::preflight(request, known_device, &known_history)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_incoming_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_receive::prepare_native(
                        model,
                        expected.as_store_anchor(),
                        request,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                        &current.roles.route,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            // Only sealed prepared state survives this IPC. The worker must
            // return the exact authenticated candidate before any commit, and
            // fresh native root/custody verification is required afterward.
            #[cfg(all(
                target_os = "linux",
                feature = "native-linux-supervised-carrier-evidence"
            ))]
            if let Some(proxy) = file {
                crate::integration_evidence::native_file_import::exchange(proxy, request)
                    .await
                    .map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })?;
                repository
                    .verify_secure_state(expected)
                    .await
                    .map_err(NativeRecoveredDeviceError::Storage)?;
            }
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeRecoveredDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingCommitResolved).await;
            let roles = restore_incoming_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Authenticates a received ACK against its original sent event and commits
    /// ratchet, replay and once-only recipient credit under scoped native custody.
    /// Only sealed prepared state crosses awaits; exact retries retain the first
    /// commit. No plaintext, implicit unlock, ACK loop or durability claim.
    /// Direct session access is not an OS publication fence; use the lifecycle API.
    ///
    /// # Errors
    /// Refusal or polled cancellation clears authority and fences this handle.
    /// A commit may exist: explicitly reopen and reconcile the exact inner input.
    pub async fn receive_and_commit_ack_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeRecoveredDeviceError>
    {
        self.receive_ack_operation(
            request,
            #[cfg(all(
                target_os = "linux",
                feature = "native-linux-supervised-carrier-evidence"
            ))]
            None,
        )
        .await
    }

    /// Internal imported-file receive; publication requires the lifecycle facade.
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    pub(in crate::integration_evidence) async fn import_file_and_commit_ack_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeRecoveredDeviceError>
    {
        self.receive_ack_operation(request, Some(proxy)).await
    }

    #[allow(clippy::too_many_lines)] // Keep custody, commit, restoration and publication in one fenced flow.
    async fn receive_ack_operation(
        &mut self,
        request: &crate::integration_evidence::OwnedReceivedAckRequestV1<'_>,
        #[cfg(all(
            target_os = "linux",
            feature = "native-linux-supervised-carrier-evidence"
        ))]
        file: Option<&mut crate::integration_evidence::ManagedCarrierProxyV1>,
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeRecoveredDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_ack_admission, owned_dm, owned_received_ack};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckBegun).await;
            let working = native_ack_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_ack_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_received_ack::prepare_native(
                        model,
                        expected.as_store_anchor(),
                        request,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                        &current.roles.route,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind_received(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            // Only sealed prepared state survives this IPC. The worker must
            // return the exact authenticated candidate before any commit, and
            // fresh native root/custody verification is required afterward.
            #[cfg(all(
                target_os = "linux",
                feature = "native-linux-supervised-carrier-evidence"
            ))]
            if let Some(proxy) = file {
                crate::integration_evidence::native_file_import::exchange(
                    proxy,
                    request.sealed_input(),
                )
                .await
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
                repository
                    .verify_secure_state(expected)
                    .await
                    .map_err(NativeRecoveredDeviceError::Storage)?;
            }
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeRecoveredDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckCommitResolved).await;
            let roles = restore_ack_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Queues an existing signed ACK under native custody and reauthenticates
    /// the owner before returning sealed bytes. No original carrier input,
    /// implicit unlock, network dispatch, ACK loop or `LocalDurable` claim.
    /// Direct session calls do not supply lifecycle publication fencing; use
    /// the lifecycle facade for observation, cancellation and deadline checks.
    ///
    /// # Errors
    /// Requires explicit unlock. Refusal or polled cancellation fences this
    /// handle. A commit may exist: reopen and reconcile the exact receipt/route.
    pub async fn prepare_and_commit_incoming_ack_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedIncomingAckRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, NativeRecoveredDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_ack_admission, owned_dm, owned_incoming_ack};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckBegun).await;
            let working = native_ack_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_ack_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_incoming_ack::prepare_native(
                        model,
                        expected.as_store_anchor(),
                        request,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind_incoming(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeRecoveredDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckCommitResolved).await;
            let roles = restore_ack_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Internal read-only export: authenticated retained source, exact worker
    /// comparison and fresh custody. No claim recovery, restaging or receipt
    /// promotion. The lifecycle facade is required for result publication.
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    #[allow(clippy::too_many_lines)] // Keep original export, custody and publication fences in one flow.
    pub(in crate::integration_evidence) async fn export_retained_file_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeRecoveredDeviceError> {
        use crate::integration_evidence::{
            TrustedCarrierCallV1, native_carrier_admission, owned_carrier_dispatch, owned_dm,
        };
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working = native_carrier_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let submission = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_carrier_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_carrier_dispatch::prepare_file_export(
                        model,
                        expected.as_store_anchor(),
                        intent,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                        now_ms,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let prepared = working
                .bind_file(submission)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::FileExportPrepared,
            )
            .await;
            if !matches!(
                proxy
                    .export_file_exact_v1(
                        prepared
                            .submission()
                            .map_err(|_| NativeRecoveredDeviceError::Endpoint(
                                RecoveredDeviceError::Fenced
                            ))?,
                        now_ms
                    )
                    .await,
                TrustedCarrierCallV1::Completed(Ok(()))
            ) {
                return Err(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced,
                ));
            }
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::FileExportCalled,
            )
            .await;
            repository
                .verify_secure_state(expected)
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?;
            let roles = restore_carrier_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::FileExportChecked,
            )
            .await;
            Ok((roles, prepared))
        }
        .await;
        match result {
            Ok((roles, prepared)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                prepared.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Dispatches an already retained, owner-authenticated original DM or ACK.
    /// Keys and repository state never reach the trusted asynchronous proxy.
    /// Private roles drop before claim/call/completion awaits; final custody and
    /// identity continuity must succeed before any result is published.
    ///
    /// This direct evidence method does not provide lifecycle publication fencing,
    /// process supervision, authenticated IPC or a production send constructor.
    /// The caller supplies trusted coarse time. Carrier evidence is neither a
    /// recipient acknowledgement nor `LocalDurable`.
    ///
    /// # Errors
    /// Locked owners, unauthenticated sources, later attempts or custody failure
    /// refuse. Polled cancellation fences this owner and retains any `InFlight`
    /// journal record; reopening does not authorize a replacement invocation.
    #[cfg(target_os = "linux")]
    pub async fn dispatch_retained_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        kind: wobbegong_secure_repository::CarrierCallKind,
        proxy: &mut impl crate::integration_evidence::TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeRecoveredDeviceError> {
        self.dispatch_carrier_impl(intent, Some(kind), proxy, now_ms)
            .await
    }

    /// Reserve one due automatic action for a retained original DM, then use a
    /// fresh carrier claim. Budget/backoff survive cancellation and restart.
    /// This is not a background worker or permission to recover an in-flight call.
    /// # Errors
    /// Refuses unauthenticated/lost source or custody, stale scheduling state,
    /// and original call fences. Backoff/budget exhaustion return deferred states;
    /// in-flight and terminal attempts return their existing cached states.
    #[cfg(target_os = "linux")]
    pub async fn dispatch_due_restored_dm_v1(
        &mut self,
        operation: wobbegong_carrier_api::DurableOperationId,
        proxy: &mut impl crate::integration_evidence::TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeRecoveredDeviceError> {
        let intent = crate::integration_evidence::OwnedCarrierIntentV1::RestoredDm { operation };
        self.dispatch_carrier_impl(&intent, None, proxy, now_ms)
            .await
    }

    #[cfg(target_os = "linux")]
    async fn dispatch_carrier_impl(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        kind: Option<wobbegong_secure_repository::CarrierCallKind>,
        proxy: &mut impl crate::integration_evidence::TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeRecoveredDeviceError> {
        use crate::integration_evidence::{
            native_carrier_admission, owned_carrier_dispatch, owned_dm,
        };
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working = native_carrier_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let plan = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_carrier_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let source_owner = owned_dm::OwnedSender {
                        account: &current.roles.olm,
                        authorization: &current.roles.authorization,
                        history: &current.history,
                        device: current.roles.device,
                    };
                    match kind {
                        Some(kind) => owned_carrier_dispatch::prepare(
                            model,
                            expected.as_store_anchor(),
                            intent,
                            kind,
                            &keys,
                            &source_owner,
                        ),
                        None => owned_carrier_dispatch::prepare_automatic(
                            model,
                            expected.as_store_anchor(),
                            intent,
                            &keys,
                            &source_owner,
                            now_ms,
                        ),
                    }
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let prepared = working
                .bind_plan(plan)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let receipt = prepared
                .execute(&mut repository, proxy, now_ms)
                .await
                .map_err(|error| match error {
                    owned_carrier_dispatch::DispatchError::Storage(error) => {
                        NativeRecoveredDeviceError::Storage(error)
                    }
                    owned_carrier_dispatch::DispatchError::Refused => {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    }
                })?;
            let roles = restore_carrier_custodied(&mut repository, receipt.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::CarrierChecked,
            )
            .await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                receipt.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    #[allow(clippy::too_many_lines)] // Keep original custody, work, commit and publication fences ordered together.
    async fn prekey_operation(
        &mut self,
        operation: crate::integration_evidence::owned_prekeys::PrekeyOperation<'_>,
    ) -> Result<crate::integration_evidence::owned_prekeys::PrekeyOutcome, NativeRecoveredDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{owned_dm, owned_prekeys};
        #[cfg(all(test, target_os = "linux"))]
        let issuing = matches!(operation, owned_prekeys::PrekeyOperation::Issue(_));

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(if issuing {
                Point::PrekeyIssueBegun
            } else {
                Point::PrekeyReadBegun
            })
            .await;
            let working = crate::integration_evidence::native_prekey_admission::Working::begin()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| RecoveredDeviceError::Fenced)?;
                    let current =
                        restore_prekey_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                    owned_prekeys::prepare_operation(
                        model,
                        expected.as_store_anchor(),
                        operation,
                        &keys,
                        &owned_dm::OwnedSender {
                            account: &current.roles.olm,
                            authorization: &current.roles.authorization,
                            history: &current.history,
                            device: current.roles.device,
                        },
                    )
                    .map_err(|_| RecoveredDeviceError::Fenced)
                })
                .await
                .map_err(NativeRecoveredDeviceError::Storage)?
                .map_err(NativeRecoveredDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            if issuing {
                checkpoint(Point::PrekeyIssuePrepared).await;
            }
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            {
                let commit = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeRecoveredDeviceError::Storage)?
                    .contract_commit();
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(Point::PrekeyIssueCommitted).await;
                Some(commit)
            } else {
                None
            };
            let roles = restore_prekey_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            let result = prepared
                .finish(commit)
                .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(if issuing {
                Point::PrekeyIssueChecked
            } else {
                Point::PrekeyReadChecked
            })
            .await;
            Ok((roles, result))
        }
        .await;
        match result {
            Ok((roles, result)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                result.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    // Strip held authority synchronously before the operation's first await.
    // Only repository ownership and known public identity continuity escape.
    fn begin_owned_operation(
        &mut self,
    ) -> Result<
        (
            LinuxEncryptedRepository,
            wobbegong_secure_identity::DeviceId,
            RestoredHistory,
        ),
        NativeRecoveredDeviceError,
    > {
        if self.roles.state != RecoveredDeviceUnlockStateV1::Unlocked {
            return Err(NativeRecoveredDeviceError::Endpoint(
                if self.roles.state == RecoveredDeviceUnlockStateV1::Fenced {
                    RecoveredDeviceError::Fenced
                } else {
                    RecoveredDeviceError::Unavailable
                },
            ));
        }
        let repository = self.repository.take();
        self.roles.state = RecoveredDeviceUnlockStateV1::Fenced;
        let old = self
            .roles
            .unlocked
            .take()
            .ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let Some(repository) = repository else {
            return Err(self.reject(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable,
            )));
        };
        Ok((repository, known_device, known_history))
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    async fn apply_confirmed_contact(
        repository: &mut LinuxEncryptedRepository,
        known_history: &CanonicalIdentityHistoryV2,
        known_device: wobbegong_secure_identity::DeviceId,
        operation: crate::integration_evidence::owned_contact::ContactOperation<'_>,
        mut prepared: crate::integration_evidence::native_contact_admission::Prepared,
        begin: crate::integration_evidence::ContractCommit,
    ) -> Result<
        (
            crate::integration_evidence::native_contact_admission::Prepared,
            crate::integration_evidence::ContractCommit,
        ),
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::owned_dm;
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let application_anchor = repository.anchor();
        prepared = repository
            .with_endpoint_wrapping_keys(application_anchor, |model, native_keys| {
                let keys = EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                let current = restore_contact_roles(
                    model,
                    application_anchor.as_store_anchor(),
                    &keys,
                    prepared.working(),
                )?;
                owned_dm::require_continuation(
                    known_history,
                    known_device,
                    &current.history,
                    current.roles.device,
                )
                .map_err(|_| RecoveredDeviceError::Fenced)?;
                prepared
                    .advance_contact_application(begin, model, &current.history, operation, &keys)
                    .map_err(|_| RecoveredDeviceError::Fenced)
            })
            .await
            .map_err(NativeRecoveredDeviceError::Storage)?
            .map_err(NativeRecoveredDeviceError::Endpoint)?;
        operation
            .check_current()
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
        let transaction = prepared
            .take_transaction()
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?
            .ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ))?;
        let applied = repository
            .commit_transaction(application_anchor, transaction)
            .await
            .map_err(NativeRecoveredDeviceError::Storage)?
            .contract_commit();
        #[cfg(all(test, target_os = "linux"))]
        checkpoint(Point::ContactPinCommitted).await;
        Ok((prepared, applied))
    }

    async fn prepare_contact_operation(
        repository: &mut LinuxEncryptedRepository,
        expected: wobbegong_secure_repository_linux::EvidenceAnchor,
        known_history: &CanonicalIdentityHistoryV2,
        known_device: wobbegong_secure_identity::DeviceId,
        operation: crate::integration_evidence::owned_contact::ContactOperation<'_>,
        working: crate::integration_evidence::native_contact_admission::Working,
    ) -> Result<
        crate::integration_evidence::native_contact_admission::Prepared,
        NativeRecoveredDeviceError,
    > {
        use crate::integration_evidence::{owned_contact, owned_dm};
        let prepared = repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                    .map_err(|_| RecoveredDeviceError::Fenced)?;
                let current =
                    restore_contact_roles(model, expected.as_store_anchor(), &keys, &working)?;
                owned_dm::require_continuation(
                    known_history,
                    known_device,
                    &current.history,
                    current.roles.device,
                )
                .map_err(|_| RecoveredDeviceError::Fenced)?;
                owned_contact::prepare_operation(
                    model,
                    expected.as_store_anchor(),
                    operation,
                    owned_contact::ContactOwner {
                        history: &current.history,
                        device: current.roles.device,
                        route_key: &current.roles.route,
                        authorization: &current.roles.authorization,
                    },
                    &keys,
                )
                .map_err(|_| RecoveredDeviceError::Fenced)
            })
            .await
            .map_err(NativeRecoveredDeviceError::Storage)?
            .map_err(NativeRecoveredDeviceError::Endpoint)?;
        working
            .bind(prepared)
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))
    }

    #[allow(clippy::too_many_lines)] // Keep original custody, confirmation commits and publication fences ordered together.
    async fn contact_operation(
        &mut self,
        operation: crate::integration_evidence::owned_contact::ContactOperation<'_>,
    ) -> Result<
        crate::integration_evidence::owned_contact::ContactOperationResult,
        NativeRecoveredDeviceError,
    > {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        #[cfg(all(test, target_os = "linux"))]
        let pinning = operation.pinning();

        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        operation
            .check_current()
            .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = {
            let mut work = std::pin::pin!(async {
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(if pinning {
                    Point::ContactPinBegun
                } else {
                    Point::ContactReadBegun
                })
                .await;
                let working =
                    crate::integration_evidence::native_contact_admission::Working::begin()
                        .map_err(|_| {
                            NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                        })?;
                let expected = repository.anchor();
                let mut prepared = Self::prepare_contact_operation(
                    &mut repository,
                    expected,
                    &known_history,
                    known_device,
                    operation,
                    working,
                )
                .await?;
                #[cfg(all(test, target_os = "linux"))]
                if pinning {
                    checkpoint(Point::ContactPinPrepared).await;
                }
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                operation.check_current().map_err(|_| {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })?;
                let commit = if let Some(transaction) =
                    prepared.take_transaction().map_err(|_| {
                        NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                    })? {
                    let commit = repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeRecoveredDeviceError::Storage)?
                        .contract_commit();
                    #[cfg(all(test, target_os = "linux"))]
                    if !prepared.needs_contact_application() {
                        checkpoint(Point::ContactPinCommitted).await;
                    }
                    Some(commit)
                } else {
                    None
                };
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                let commit = if prepared.needs_contact_application() {
                    #[cfg(all(test, target_os = "linux"))]
                    checkpoint(Point::ContactIntentCommitted).await;
                    let begin = commit.ok_or(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))?;
                    let (next, applied) = Self::apply_confirmed_contact(
                        &mut repository,
                        &known_history,
                        known_device,
                        operation,
                        prepared,
                        begin,
                    )
                    .await?;
                    prepared = next;
                    Some(applied)
                } else {
                    commit
                };
                let roles = restore_contact_custodied(&mut repository, prepared.working()).await?;
                let result = prepared.finish(commit).map_err(|_| {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })?;
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(if pinning {
                    Point::ContactPinChecked
                } else {
                    Point::ContactReadChecked
                })
                .await;
                Ok((roles, result))
            });
            operation
                .drive(work.as_mut(), || {
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
                })
                .await
        };
        match result {
            Ok((roles, result)) => {
                self.repository = Some(repository);
                self.roles.unlocked = Some(roles);
                self.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                result.publish().map_err(|_| {
                    self.reject(NativeRecoveredDeviceError::Endpoint(
                        RecoveredDeviceError::Fenced,
                    ))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}

// A polled operation cannot leave Unlocking or old authority behind if dropped.
// The repository lives in the operation's local future, never in this guard.
struct Attempt<'a> {
    owner: &'a mut NativeRecoveredDeviceSessionV1,
    pending: bool,
}
impl Attempt<'_> {
    fn finish(
        mut self,
        result: Result<
            (LinuxEncryptedRepository, UnlockedRecoveredRoles),
            NativeRecoveredDeviceError,
        >,
    ) -> Result<(), NativeRecoveredDeviceError> {
        let result = match result {
            Ok((repository, roles)) => {
                self.owner.repository = Some(repository);
                self.owner.roles.unlocked = Some(roles);
                self.owner.roles.state = RecoveredDeviceUnlockStateV1::Unlocked;
                Ok(())
            }
            Err(error) => Err(self.owner.reject(error)),
        };
        self.pending = false;
        result
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if self.pending {
            self.owner.repository = None;
            self.owner.roles.fence();
        }
    }
}

// Concrete staged native restoration; private roles never leave this module.
// Selected ownership and original clocks must be rechecked by the adapter before
// complete. Dropping at any stage uses the same cancellation guard as unlock.
#[cfg(feature = "native-linux-selected-unlock-evidence")]
pub(in crate::integration_evidence) struct SelectedAttempt<'a> {
    restored: Option<(LinuxEncryptedRepository, UnlockedRecoveredRoles)>,
    attempt: Attempt<'a>,
}

#[cfg(feature = "native-linux-selected-unlock-evidence")]
impl SelectedAttempt<'_> {
    pub(in crate::integration_evidence) async fn restore(
        &mut self,
        mut repository: LinuxEncryptedRepository,
    ) -> Result<(), NativeRecoveredDeviceError> {
        if self.restored.is_some() {
            return Err(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            ));
        }
        let roles = restore_custodied(&mut repository).await?;
        self.restored = Some((repository, roles));
        Ok(())
    }

    pub(in crate::integration_evidence) fn complete(
        self,
    ) -> Result<(), NativeRecoveredDeviceError> {
        self.attempt
            .finish(self.restored.ok_or(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Fenced,
            )))
    }

    pub(in crate::integration_evidence) fn refuse(
        self,
        error: NativeRecoveredDeviceError,
    ) -> Result<(), NativeRecoveredDeviceError> {
        drop(self.restored);
        self.attempt.finish(Err(error))
    }
}

fn restore_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let opening = native_role_admission::opening().map_err(|()| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(opening.retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

// Fixed read restoration borrows the original projection work.
pub(super) fn restore_projection_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_projection_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

// DM restoration borrows the original workspace; it still takes a separate
// retained-role slot before decoding and keeps it on the actual restored owner.
fn restore_dm_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_dm_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_dm_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_dm_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_dm_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

// Incoming restoration borrows the original workspace; it still takes a separate
// retained-role slot before decoding and keeps it on the actual restored owner.
pub(super) fn restore_incoming_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_incoming_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_incoming_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

// Borrow ACK work and independently retain restored roles.
pub(super) fn restore_ack_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_ack_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_ack_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

pub(super) fn restore_carrier_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_carrier_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_carrier_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

// Borrow the original route work; restored roles retain independent capacity.
pub(super) fn restore_route_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_route_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_route_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

// Borrow the original prekey work; restored roles retain independent capacity.
pub(super) fn restore_prekey_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_prekey_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_prekey_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

// Borrow the original contact work; restored roles retain independent capacity.
pub(super) fn restore_contact_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<UnlockedRecoveredRoles, RecoveredDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| RecoveredDeviceError::Fenced)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| RecoveredDeviceError::Fenced)?;
    working.check().map_err(|_| RecoveredDeviceError::Fenced)?;
    Ok(roles)
}

async fn restore_contact_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_contact_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| RecoveredDeviceError::Fenced)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced))?;
    Ok(roles)
}

async fn restore_custodied(
    repository: &mut LinuxEncryptedRepository,
) -> Result<UnlockedRecoveredRoles, NativeRecoveredDeviceError> {
    let expected = repository.anchor();
    repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| RecoveredDeviceError::Fenced)?;
            restore_roles(model, expected.as_store_anchor(), &keys)
        })
        .await
        .map_err(NativeRecoveredDeviceError::Storage)?
        .map_err(NativeRecoveredDeviceError::Endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "native-linux-selected-unlock-evidence")]
    #[test]
    fn selected_completion_without_actual_restored_roles_refuses_and_fences() {
        let mut owner = NativeRecoveredDeviceSessionV1::locked();
        assert!(owner.begin_selected().unwrap().complete().is_err());
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert!(owner.test_has_no_held_state());
        owner.lock();
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert!(owner.begin_selected().is_err());
    }

    #[test]
    fn dropped_attempt_clears_authority_and_preserves_fence_after_lock() {
        let mut owner = NativeRecoveredDeviceSessionV1::locked();
        owner.begin().unwrap();
        drop(Attempt {
            owner: &mut owner,
            pending: true,
        });
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert!(owner.repository.is_none() && owner.roles.unlocked.is_none());
        owner.lock();
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        assert!(owner.begin().is_err());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn locked_projections_do_not_open_or_create_native_state() {
        let mut owner = NativeRecoveredDeviceSessionV1::locked();
        assert!(matches!(
            owner.local_device().await,
            Err(NativeRecoveredDeviceError::Endpoint(
                RecoveredDeviceError::Unavailable
            ))
        ));
        assert!(owner.repository.is_none() && owner.roles.unlocked.is_none());
        assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unavailable);
        assert_eq!(
            format!("{owner:?}"),
            "NativeRecoveredDeviceSessionV1([redacted])"
        );
    }
}
