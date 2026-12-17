//! Native custodied lifecycle evidence. No production constructor or enabled product sending.
#[path = "native_first_ack_restore.rs"]
mod ack_restore;

use super::{
    EvidenceStorageKeys, FirstDeviceError, FirstDeviceInitializationV1, FirstDeviceUnlockStateV1,
    FirstDeviceUnlockV1, NativeFirstDeviceError, UnlockedRoles, genesis_admission, os_entropy,
};
use crate::integration_evidence::{native_role_admission, restored_roles::RestoredHistory};
use std::fmt::{Debug, Formatter};
use wobbegong_secure_identity::DeviceManifest;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository_linux::{LinuxEncryptedRepository, NativeRepositoryConfig};

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
fn diagnostic_file_prepare_fence(stage: &'static str) {
    if std::env::var_os("WOBBEGONG_DIAG_NATIVE_FILE_PREPARE_FENCE").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        panic!("NATIVE_FILE_PREPARE_FENCE_AT_{stage}");
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
fn diagnostic_file_export_outcome(outcome: &crate::integration_evidence::TrustedCarrierCallV1<()>) {
    if std::env::var_os("WOBBEGONG_DIAG_NATIVE_FILE_EXPORT_OUTCOME").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let category = match outcome {
        crate::integration_evidence::TrustedCarrierCallV1::Unresolved => "UNRESOLVED",
        crate::integration_evidence::TrustedCarrierCallV1::Completed(Ok(())) => "COMPLETED_OK",
        crate::integration_evidence::TrustedCarrierCallV1::Completed(Err(error)) => match error {
            wobbegong_carrier_api::CarrierError::InvalidOperationId => "ERROR_INVALID_OPERATION_ID",
            wobbegong_carrier_api::CarrierError::InvalidRouteHandle => "ERROR_INVALID_ROUTE_HANDLE",
            wobbegong_carrier_api::CarrierError::InvalidReceiptId => "ERROR_INVALID_RECEIPT_ID",
            wobbegong_carrier_api::CarrierError::InvalidDeleteCapability => {
                "ERROR_INVALID_DELETE_CAPABILITY"
            }
            wobbegong_carrier_api::CarrierError::InvalidLane => "ERROR_INVALID_LANE",
            wobbegong_carrier_api::CarrierError::InvalidExpiry => "ERROR_INVALID_EXPIRY",
            wobbegong_carrier_api::CarrierError::InvalidCapabilities => {
                "ERROR_INVALID_CAPABILITIES"
            }
            wobbegong_carrier_api::CarrierError::UnsupportedOperation => {
                "ERROR_UNSUPPORTED_OPERATION"
            }
            wobbegong_carrier_api::CarrierError::UnsupportedLane => "ERROR_UNSUPPORTED_LANE",
            wobbegong_carrier_api::CarrierError::LimitExceeded => "ERROR_LIMIT_EXCEEDED",
            wobbegong_carrier_api::CarrierError::Expired => "ERROR_EXPIRED",
            wobbegong_carrier_api::CarrierError::Closed => "ERROR_CLOSED",
            wobbegong_carrier_api::CarrierError::OperationCollision => "ERROR_OPERATION_COLLISION",
            wobbegong_carrier_api::CarrierError::Ambiguous => "ERROR_AMBIGUOUS",
            wobbegong_carrier_api::CarrierError::AuthenticationFailed => {
                "ERROR_AUTHENTICATION_FAILED"
            }
            wobbegong_carrier_api::CarrierError::Malformed => "ERROR_MALFORMED",
            wobbegong_carrier_api::CarrierError::EnvelopeFieldMismatch => {
                "ERROR_ENVELOPE_FIELD_MISMATCH"
            }
            wobbegong_carrier_api::CarrierError::CapacityExceeded => "ERROR_CAPACITY_EXCEEDED",
            wobbegong_carrier_api::CarrierError::SecureBackendUnavailable => {
                "ERROR_SECURE_BACKEND_UNAVAILABLE"
            }
            wobbegong_carrier_api::CarrierError::InvariantViolation => "ERROR_INVARIANT_VIOLATION",
        },
    };
    eprintln!("NATIVE_FILE_EXPORT_OUTCOME_{category}");
}

#[path = "native_contact_invite.rs"]
mod contact_invite;

#[path = "native_first_delivery_receipt.rs"]
mod delivery_receipt;

#[path = "native_first_route_issuance.rs"]
mod route_issuance;
#[path = "native_first_routes.rs"]
mod routes;

#[cfg(target_os = "linux")]
#[path = "native_custody/file_package.rs"]
mod file_package;

#[cfg(all(test, target_os = "linux"))]
#[path = "native_custody/crash_tests.rs"]
pub(super) mod crash_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "native_recovery_tests.rs"]
mod recovery_tests;

#[cfg(target_os = "linux")]
#[path = "native_lifecycle.rs"]
mod lifecycle;
#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(in crate::integration_evidence) use lifecycle::ConfirmedAbandonment;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(in crate::integration_evidence) use lifecycle::ConfirmedContact;
#[cfg(all(test, target_os = "linux"))]
pub(super) use lifecycle::check_restored_ack_publication_for_test;
#[cfg(all(test, feature = "native-device-recovery-operations"))]
pub(super) use lifecycle::review_recovery_for_test;
#[cfg(target_os = "linux")]
pub use lifecycle::*;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(in crate::integration_evidence) use lifecycle::{PreparedSend, SendOrigin, SendSource};

/// Owns a native repository and its checked private roles while explicitly
/// unlocked. No private key, arbitrary signing, carrier, or raw repository getter exists.
///
/// Each public projection reauthenticates custody; lock/error/cancelled async
/// operations drop roles and the repository. The Linux evidence lifecycle
/// controller adds cooperative cancellation, idle locking and a separate login1
/// adapter. Native desktop lock/suspend acceptance is still unverified.
/// `state` is the last observed state, not a
/// continuous assertion about the keyring. This is local OS custody, not
/// physical separation of keys and data onto different machines.
pub struct NativeFirstDeviceSessionV1 {
    roles: FirstDeviceUnlockV1,
    repository: Option<LinuxEncryptedRepository>,
}

impl Debug for NativeFirstDeviceSessionV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeFirstDeviceSessionV1([redacted])")
    }
}

impl NativeFirstDeviceSessionV1 {
    /// Constructs a locked evidence-only handle, without contacting the OS.
    #[must_use]
    pub const fn locked() -> Self {
        Self {
            roles: FirstDeviceUnlockV1::locked(),
            repository: None,
        }
    }

    /// Returns the last observed bounded state, not a live OS-lock assertion.
    #[must_use]
    pub const fn state(&self) -> FirstDeviceUnlockStateV1 {
        self.roles.state()
    }

    /// Drops this session's roles and database handle; a fence stays sticky.
    pub fn lock(&mut self) {
        self.roles.lock();
        self.repository = None;
    }

    fn begin(&mut self) -> Result<(), NativeFirstDeviceError> {
        self.lock();
        if self.roles.state == FirstDeviceUnlockStateV1::Fenced {
            return Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced));
        }
        self.roles.state = FirstDeviceUnlockStateV1::Unlocking;
        Ok(())
    }

    fn reject(&mut self, error: NativeFirstDeviceError) -> NativeFirstDeviceError {
        self.repository = None;
        self.roles.unlocked = None;
        self.roles.state = match &error {
            NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable) => {
                FirstDeviceUnlockStateV1::Unavailable
            }
            NativeFirstDeviceError::Storage(value)
                if matches!(value.code(), "WB-LNX-004" | "WB-LNX-005" | "WB-LNX-006") =>
            {
                FirstDeviceUnlockStateV1::Unavailable
            }
            _ => FirstDeviceUnlockStateV1::Fenced,
        };
        error
    }

    fn install(&mut self, repository: LinuxEncryptedRepository, roles: UnlockedRoles) {
        self.repository = Some(repository);
        self.roles.unlocked = Some(roles);
        self.roles.state = FirstDeviceUnlockStateV1::Unlocked;
    }

    /// Creates a new custodied repository and installs first-device identity.
    /// No caller-provided wrapping keys are accepted. An uncertain commit is
    /// inspected with a fresh handle's `unlock`, never a new genesis retry.
    ///
    /// # Errors
    /// Existing/partial stores, refused custody, entropy or authentication
    /// failures, and uncertain commits refuse a successful identity receipt.
    pub async fn create(
        &mut self,
        config: NativeRepositoryConfig,
    ) -> Result<FirstDeviceInitializationV1, NativeFirstDeviceError> {
        self.initialize(config, false).await
    }

    /// Explicitly continues first-device installation in an already ready,
    /// pristine custodied store. Existing wrapping keys are reused, never
    /// replaced. Pending repository creation first requires its separate resume.
    ///
    /// # Errors
    /// Any installed identity, nonpristine state or missing custody is refused;
    /// an interrupted successful identity commit must use fresh `unlock`.
    pub async fn resume_initialization(
        &mut self,
        config: NativeRepositoryConfig,
    ) -> Result<FirstDeviceInitializationV1, NativeFirstDeviceError> {
        self.initialize(config, true).await
    }

    async fn initialize(
        &mut self,
        config: NativeRepositoryConfig,
        resume: bool,
    ) -> Result<FirstDeviceInitializationV1, NativeFirstDeviceError> {
        self.begin()?;
        #[cfg(all(test, target_os = "linux"))]
        crash_tests::checkpoint(crash_tests::Cut::Initializing);
        let result = async {
            let mut repository = if resume {
                LinuxEncryptedRepository::open(config).await
            } else {
                LinuxEncryptedRepository::create_custodied(config).await
            }
            .map_err(NativeFirstDeviceError::Storage)?;
            #[cfg(all(test, target_os = "linux"))]
            crash_tests::checkpoint(crash_tests::Cut::RepositoryReady);
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, keys| {
                    let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                        .map_err(|_| FirstDeviceError::InvalidState)?;
                    #[cfg(all(test, target_os = "linux"))]
                    crash_tests::checkpoint(crash_tests::Cut::PreparingRoles);
                    genesis_admission::prepare(model, expected.as_store_anchor(), &keys)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(all(test, target_os = "linux"))]
            {
                let (identity, device) = prepared.test_identity();
                crash_tests::remember_identity(identity, device);
                crash_tests::checkpoint(crash_tests::Cut::Prepared);
            }
            let receipt = prepared.commit_native(&mut repository, expected).await?;
            #[cfg(all(test, target_os = "linux"))]
            crash_tests::checkpoint(crash_tests::Cut::Committed);
            let roles = restore_custodied(&mut repository).await?;
            #[cfg(all(test, target_os = "linux"))]
            crash_tests::checkpoint(crash_tests::Cut::Restored);
            Ok((repository, roles, receipt))
        }
        .await;
        match result {
            Ok((repository, roles, receipt)) => {
                self.install(repository, roles);
                #[cfg(all(test, target_os = "linux"))]
                crash_tests::checkpoint(crash_tests::Cut::Installed);
                Ok(receipt)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Opens existing state and restores the same identity using native custody.
    /// This never creates a store, identity, or replacement key material.
    ///
    /// # Errors
    /// Missing, locked, unavailable, substituted, legacy-without-custody or
    /// ambiguous state clears held authority and refuses unlock.
    pub async fn unlock(
        &mut self,
        config: NativeRepositoryConfig,
    ) -> Result<(), NativeFirstDeviceError> {
        self.begin()?;
        #[cfg(all(test, target_os = "linux"))]
        crash_tests::checkpoint(crash_tests::Cut::Unlocking);
        let result = async {
            let mut repository = LinuxEncryptedRepository::open(config)
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            #[cfg(all(test, target_os = "linux"))]
            crash_tests::checkpoint(crash_tests::Cut::UnlockOpened);
            let roles = restore_custodied(&mut repository).await?;
            #[cfg(all(test, target_os = "linux"))]
            crash_tests::checkpoint(crash_tests::Cut::UnlockRestored);
            Ok((repository, roles))
        }
        .await;
        match result {
            Ok((repository, roles)) => {
                self.install(repository, roles);
                #[cfg(all(test, target_os = "linux"))]
                crash_tests::checkpoint(crash_tests::Cut::UnlockInstalled);
                Ok(())
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Reauthenticates custody and roles, dropping old authority before awaiting.
    /// Cancellation cannot leave the old repository or roles in this session.
    ///
    /// # Errors
    /// Requires explicit unlock; any observed custody failure clears authority.
    pub async fn refresh(&mut self) -> Result<(), NativeFirstDeviceError> {
        let repository = self.repository.take();
        self.begin()?;
        let Some(mut repository) = repository else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        match restore_custodied(&mut repository).await {
            Ok(roles) => {
                self.install(repository, roles);
                Ok(())
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Returns only the checked public manifest after fresh custody validation.
    ///
    /// # Errors
    /// Refuses stale/locked/missing custody rather than returning a cached view.
    pub async fn manifest(&mut self) -> Result<DeviceManifest, NativeFirstDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let result = self
            .roles
            .manifest()
            .ok_or(crate::EndpointError::EnvelopeBounds)
            .and_then(|value| working.copy_manifest(value))
            .and_then(
                crate::integration_evidence::native_projection_admission::ReadOutput::publish,
            );
        result.map_err(|_| self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))
    }

    /// Returns complete schema-26 history after fresh custody validation.
    ///
    /// This public snapshot is not signing authority or network freshness.
    ///
    /// # Errors
    /// Refuses stale/locked/missing custody and legacy history; failure clears
    /// held private roles instead of returning a cached or converted history.
    pub async fn identity_history(
        &mut self,
    ) -> Result<CanonicalIdentityHistoryV2, NativeFirstDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let result = self
            .roles
            .identity_history()
            .ok_or(crate::EndpointError::EnvelopeBounds)
            .and_then(|value| working.copy_history(value))
            .and_then(
                crate::integration_evidence::native_projection_admission::ReadOutput::publish,
            );
        result.map_err(|_| self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))
    }

    // Same fresh-custody flow as refresh(), but its original work survives until
    // the typed public copy is published. Never nest a second global reservation.
    async fn refresh_public_snapshot(
        &mut self,
    ) -> Result<
        crate::integration_evidence::native_projection_admission::Working,
        NativeFirstDeviceError,
    > {
        use crate::integration_evidence::native_projection_admission::Working;
        let repository = self.repository.take();
        self.begin()?;
        let Some(mut repository) = repository else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        let working = Working::begin()
            .map_err(|_| self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))?;
        let expected = repository.anchor();
        let result = repository
            .with_endpoint_wrapping_keys(expected, |model, keys| {
                let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                    .map_err(|_| FirstDeviceError::Fenced)?;
                restore_projection_roles(model, expected.as_store_anchor(), &keys, &working)
                    .map_err(|_| FirstDeviceError::Fenced)
            })
            .await
            .map_err(NativeFirstDeviceError::Storage)
            .and_then(|result| result.map_err(NativeFirstDeviceError::Endpoint));
        match result {
            Ok(roles) => {
                working.check().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })?;
                self.install(repository, roles);
                Ok(working)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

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
    ) -> Result<crate::integration_evidence::ClientConversationListV1, NativeFirstDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_conversation, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = client_conversation::list(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = working
                        .bind_catalogue(page)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.install(repository, roles);
                page.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    ) -> Result<crate::integration_evidence::OutboxDmPageV1, NativeFirstDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{owned_dm, owned_outbox};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = owned_outbox::scan(model, expected.as_store_anchor(), request)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = working
                        .bind_outbox(page)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientCatalogueChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.install(repository, roles);
                page.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    ) -> Result<crate::integration_evidence::ClientConversationV1, NativeFirstDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_conversation, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::ClientConversationBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let conversation = client_conversation::resolve(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        peer,
                        &keys,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let conversation = working
                        .bind_conversation(conversation)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok((current, conversation))
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientConversationChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, conversation)) => {
                self.install(repository, roles);
                conversation.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    ) -> Result<crate::integration_evidence::ClientMessageDraftV1, NativeFirstDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{client_message_draft, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::ClientMessageDraftBegun).await;
            let expected = repository.anchor();
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let draft = client_message_draft::prepare(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let draft = working
                        .bind_draft(draft)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok((current, draft))
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::ClientMessageDraftChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, draft)) => {
                self.install(repository, roles);
                draft.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Reads one bounded, authenticated private-message snapshot from native custody.
    ///
    /// The caller is trusted core code, not a GUI. This direct session method
    /// supplies no OS/publication fence; use the lifecycle controller for that
    /// boundary. Neither method grants private-output or conversation admission.
    /// No mutation, implicit unlock, cached plaintext or chronological index.
    ///
    /// # Errors
    /// Missing/stale custody, invalid cursors, incomplete/corrupt catalogues or
    /// unverified authorship refuse the whole page. Polled cancellation clears
    /// roles and leaves a sticky fence; no partial page survives an error.
    pub async fn read_message_page_v1(
        &mut self,
        request: &crate::integration_evidence::MessagePageRequestV1,
    ) -> Result<crate::integration_evidence::MessagePageV1, NativeFirstDeviceError> {
        #[cfg(test)]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{message_page, owned_dm};
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(test)]
            checkpoint(Point::MessagePageBegun).await;
            let expected = repository.anchor();
            // Native wrapping-key access rechecks custody after this closure.
            // Its owned result clears private bodies/roles if that await fails.
            let result = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = message_page::read(
                        model,
                        expected.as_store_anchor(),
                        &current.history,
                        current.roles.device,
                        request,
                        &keys,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let page = working
                        .bind_messages(page)
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok((current, page))
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(test)]
            checkpoint(Point::MessagePageChecked).await;
            Ok(result)
        }
        .await;
        match result {
            Ok((roles, page)) => {
                self.install(repository, roles);
                page.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Exports explicitly selected history using only native-custodied source roles.
    ///
    /// The session must already be unlocked. Cached roles and the owned native
    /// handle leave the session before the first await. Both signature statements
    /// are endpoint-fixed; no caller key or signing callback is accepted. Exact
    /// retries reauthenticate custody and return retained bytes without a commit.
    /// Output escapes only after post-commit custody and private-role restoration.
    ///
    /// # Errors
    /// Refuses locked/fenced state, malformed inputs, rollback/forks, missing
    /// custody and uncertain commits. Cancellation drops the local repository
    /// and leaves this handle fenced; reconcile with a fresh explicit unlock.
    pub async fn export_selected_history_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: &wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1,
    ) -> Result<crate::integration_evidence::RegisteredRecoveryExportCommitV2, NativeFirstDeviceError>
    {
        self.export_recovery_v2(current_bucket, offer, Some(selection))
            .await
    }

    /// Authorizes a fresh replacement device from this unlocked native session
    /// without transferring contacts or message history.
    ///
    /// # Errors
    /// The same custody, offer and commit checks apply as for selected history.
    pub async fn export_account_only_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
    ) -> Result<crate::integration_evidence::RegisteredRecoveryExportCommitV2, NativeFirstDeviceError>
    {
        self.export_recovery_v2(current_bucket, offer, None).await
    }

    /// Commits a signed lost-device revocation using the unlocked native owner.
    /// The returned history is ready for peer verification. The operation
    /// confirms only the local commit and is safe to retry after reopening.
    ///
    /// # Errors
    /// Refuses a locked or unauthorized owner, self-revocation, an unknown
    /// device, and custody or commit failures. A failure after preparation
    /// begins requires an explicit reopen to reconcile the stored history.
    pub async fn revoke_lost_device_v2(
        &mut self,
        lost_device: wobbegong_secure_identity::DeviceId,
    ) -> Result<CanonicalIdentityHistoryV2, NativeFirstDeviceError> {
        use crate::integration_evidence::{
            native_projection_admission::Working, restored_roles::check_recovery_export,
        };

        let known = self
            .roles
            .begin_recovery_export()
            .map_err(NativeFirstDeviceError::Endpoint)?;
        let Some(mut repository) = self.repository.take() else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        let fenced = || NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced);
        let result = async {
            let working = Working::begin().map_err(|_| fenced())?;
            check_recovery_export().map_err(|()| fenced())?;
            let expected = repository.anchor();
            let (history, transaction) = repository
                .with_endpoint_wrapping_keys(expected, |model, keys| {
                    let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    super::revocation::prepare_revocation(
                        model,
                        expected.as_store_anchor(),
                        lost_device,
                        &keys,
                        &known,
                    )
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if let Some(transaction) = transaction {
                repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?;
            }
            let committed = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(committed, |model, keys| {
                    let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    restore_projection_roles(model, committed.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if *roles.history != history {
                return Err(fenced());
            }
            Ok((roles, history))
        }
        .await;
        match result {
            Ok((roles, history)) => {
                self.install(repository, roles);
                Ok(history)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    pub(in crate::integration_evidence) async fn export_recovery_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: Option<&wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1>,
    ) -> Result<crate::integration_evidence::RegisteredRecoveryExportCommitV2, NativeFirstDeviceError>
    {
        let known = self
            .roles
            .begin_recovery_export()
            .map_err(NativeFirstDeviceError::Endpoint)?;
        let Some(mut repository) = self.repository.take() else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        let result = async {
            let expected = repository.anchor();
            let mut prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::InvalidState)?;
                    super::export_admission::prepare(
                        model,
                        expected.as_store_anchor(),
                        current_bucket,
                        offer,
                        selection,
                        &keys,
                        &known,
                    )
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            prepared.check().map_err(NativeFirstDeviceError::Endpoint)?;
            #[cfg(all(test, target_os = "linux"))]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::ExportPrepared,
            )
            .await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(NativeFirstDeviceError::Endpoint)?
            {
                let committed = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
                    .contract_commit();
                prepared.check().map_err(NativeFirstDeviceError::Endpoint)?;
                #[cfg(all(test, target_os = "linux"))]
                crate::integration_evidence::recovery_faults::checkpoint(
                    crate::integration_evidence::recovery_faults::Point::ExportCommitted,
                )
                .await;
                Some(committed)
            } else {
                None
            };
            let roles = prepared.restore_custodied(&mut repository).await?;
            #[cfg(all(test, target_os = "linux"))]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::ExportChecked,
            )
            .await;
            prepared.check().map_err(NativeFirstDeviceError::Endpoint)?;
            Ok((roles, prepared, commit))
        }
        .await;
        match result {
            Ok((roles, prepared, commit)) => {
                self.install(repository, roles);
                prepared
                    .finish(commit)
                    .map_err(|error| self.reject(NativeFirstDeviceError::Endpoint(error)))
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Approves recovery authority for an enrolled device through native custody.
    /// Only the sealed grant leaves the endpoint after the signed history
    /// is durably committed and reopened.
    ///
    /// # Errors
    /// Refuses invalid approval or custody. On failure after preparation
    /// begins, reopen to determine whether the authorization was committed.
    pub async fn approve_recovery_authority_v1(
        &mut self,
        offer: &[u8],
        approved_device: wobbegong_secure_identity::DeviceId,
        current_bucket: u64,
    ) -> Result<Vec<u8>, NativeFirstDeviceError> {
        use crate::integration_evidence::{
            native_projection_admission::Working, restored_roles::check_recovery_export,
        };

        let known = self
            .roles
            .begin_recovery_export()
            .map_err(NativeFirstDeviceError::Endpoint)?;
        let Some(mut repository) = self.repository.take() else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        let fenced = || NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced);
        let result = async {
            let working = Working::begin().map_err(|_| fenced())?;
            check_recovery_export().map_err(|()| fenced())?;
            let anchor = repository.anchor();
            let mut prepared = repository
                .with_endpoint_wrapping_keys(anchor, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    super::authority::prepare_grant(
                        model,
                        anchor.as_store_anchor(),
                        offer,
                        approved_device,
                        current_bucket,
                        &keys,
                        &known,
                    )
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            if let Some(tx) = prepared.transaction.take() {
                repository
                    .commit_transaction(anchor, tx)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?;
            }
            let committed = repository.anchor();
            let roles = repository
                .with_endpoint_wrapping_keys(committed, |model, native| {
                    let keys = EvidenceStorageKeys::new(native[0], native[1], native[2])
                        .map_err(|_| FirstDeviceError::Fenced)?;
                    restore_projection_roles(model, committed.as_store_anchor(), &keys, &working)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            working.check().map_err(|_| fenced())?;
            prepared
                .verify_reopen(&roles.history)
                .map_err(NativeFirstDeviceError::Endpoint)?;
            Ok((roles, prepared.file))
        }
        .await;
        match result {
            Ok((roles, file)) => {
                self.install(repository, roles);
                Ok(file)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Displays the account and target for an account-only recovery request.
    /// Export independently checks the offer again before enrollment.
    ///
    /// # Errors
    /// Refuses unavailable custody, invalid authority, or an unusable offer.
    pub async fn review_account_only_recovery_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
    ) -> Result<crate::RegisteredRecoveryCandidateV2, NativeFirstDeviceError> {
        let working = self.refresh_public_snapshot().await?;
        let result = (|| {
            let history = self
                .roles
                .identity_history()
                .ok_or(FirstDeviceError::Fenced)?;
            let source_device = self.roles.local_device().ok_or(FirstDeviceError::Fenced)?;
            let candidate =
                crate::review_recovery_candidate_v2(history, source_device, current_bucket, offer)
                    .map_err(|_| FirstDeviceError::Fenced)?;
            working.check().map_err(|_| FirstDeviceError::Fenced)?;
            Ok(candidate)
        })();
        result.map_err(|error| self.reject(NativeFirstDeviceError::Endpoint(error)))
    }

    /// Reviews an authenticated recovery offer under this source device's
    /// current native custody. The returned values are display-only; approval
    /// and export must independently revalidate custody, selection and expiry.
    ///
    /// # Errors
    /// Refuses locked/fenced state, invalid offer or selection, changed history,
    /// lost custody, or failed native review. Failure drops roles and fences the
    /// session; no recovery mutation is attempted.
    #[cfg(feature = "native-device-recovery-operations")]
    pub async fn review_registered_recovery_v2(
        &mut self,
        current_bucket: u64,
        offer: &wobbegong_secure_recovery_wire::CanonicalRecoveryOfferV1,
        selection: &wobbegong_secure_recovery_wire::CanonicalRecoverySelectionV1,
    ) -> Result<
        crate::native_device_recovery_operations::RegisteredRecoveryReviewV2,
        NativeFirstDeviceError,
    > {
        use crate::integration_evidence::owned_dm;
        use crate::native_device_recovery_operations::{
            NativeRecoveryDeleteEvidenceError, review_registered_recovery_v2_custodied_native,
        };

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working =
                crate::integration_evidence::native_projection_admission::Working::begin()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let review = review_registered_recovery_v2_custodied_native(
                &mut repository,
                expected.as_store_anchor(),
                known_device,
                current_bucket,
                offer,
                selection,
            )
            .await
            .map_err(|error| match error {
                NativeRecoveryDeleteEvidenceError::Endpoint(_) => {
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                }
                NativeRecoveryDeleteEvidenceError::Storage(error) => {
                    NativeFirstDeviceError::Storage(error)
                }
            })?;
            working
                .check()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let current_anchor = repository.anchor();
            if current_anchor != expected {
                return Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced));
            }
            let roles = repository
                .with_endpoint_wrapping_keys(current_anchor, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current = restore_projection_roles(
                        model,
                        current_anchor.as_store_anchor(),
                        &keys,
                        &working,
                    )?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    Ok(current)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            working
                .check()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            Ok((roles, review))
        }
        .await;
        match result {
            Ok((roles, review)) => {
                self.install(repository, roles);
                Ok(review)
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Signs and atomically retains a DM under native wrapping-key custody.
    ///
    /// Requires explicit unlock and an already pinned strong peer history.
    /// No caller key, anchor, arbitrary signature or session handle is accepted.
    /// Preparation drops all temporary private roles and ratchets before the
    /// custody callback returns; only sealed transaction material crosses await.
    /// Exact retries still recheck custody. Nothing is submitted to a carrier.
    ///
    /// # Errors
    /// Refusal clears held authority. Once polled, cancellation leaves this
    /// owner fenced; a commit may already exist, so reopen and retry the exact
    /// request rather than assuming rollback. Final custody must succeed before
    /// any result escapes. This does not establish production or physical durability.
    pub async fn prepare_and_commit_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedDmRequestV1<'_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::ClientDmCommitEvidenceV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_dm::{DmOutput, Preparation};
        self.prepare_dm_output(
            Preparation::StoredDraft { draft, context },
            DmOutput::Client,
        )
        .await?
        .into_client()
        .map_err(|_| {
            self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::InvalidState,
            ))
        })
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(in crate::integration_evidence) async fn commit_prepared_send(
        &mut self,
        guard: &crate::integration_evidence::PreparedSend,
    ) -> Result<crate::integration_evidence::ClientDmCommitEvidenceV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_dm::{DmOutput, Preparation};
        self.prepare_dm_output(Preparation::GuardedStored(guard), DmOutput::Client)
            .await?
            .into_client()
            .map_err(|_| self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))
    }

    async fn prepare_dm(
        &mut self,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
    ) -> Result<crate::integration_evidence::AtomicDmEvidenceCommit, NativeFirstDeviceError> {
        self.prepare_dm_output(input, crate::integration_evidence::owned_dm::DmOutput::Full)
            .await?
            .into_full()
            .map_err(|_| {
                self.reject(NativeFirstDeviceError::Endpoint(
                    FirstDeviceError::InvalidState,
                ))
            })
    }

    async fn prepare_dm_output(
        &mut self,
        input: crate::integration_evidence::owned_dm::Preparation<'_, '_>,
        output: crate::integration_evidence::owned_dm::DmOutput,
    ) -> Result<crate::integration_evidence::owned_dm::DmCommitOutput, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::owned_dm::DmCommitOutput, NativeFirstDeviceError> {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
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
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
        }
        if self.roles.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeFirstDeviceError::Endpoint(
                if self.roles.state == FirstDeviceUnlockStateV1::Fenced {
                    FirstDeviceError::Fenced
                } else {
                    FirstDeviceError::Unavailable
                },
            ));
        }
        let repository = self.repository.take();
        self.roles.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self
            .roles
            .unlocked
            .take()
            .ok_or(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let Some(mut repository) = repository else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
            )));
        };
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::DmBegun).await;
            let working = Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::InvalidState)?;
                    let current =
                        restore_dm_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
                    let sender = owned_dm::OwnedSender {
                        account: &current.roles.olm,
                        authorization: &current.roles.authorization,
                        history: &current.history,
                        device: current.roles.device,
                    };
                    input
                        .check_native(model, expected.as_store_anchor(), &keys, &sender)
                        .map_err(|_| FirstDeviceError::InvalidState)?;
                    input
                        .prepare(
                            model,
                            expected.as_store_anchor(),
                            &keys,
                            &sender,
                            &current.roles.route,
                        )
                        .and_then(|prepared| output.prepare(prepared))
                        .map_err(|_| FirstDeviceError::InvalidState)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::DmPrepared).await;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(guard) = guard {
                guard
                    .check_effect()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            }
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?
            {
                let operation = repository.commit_transaction(expected, transaction);
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                let commit =
                    crate::integration_evidence::PreparedSend::during_effect(guard, operation)
                        .await
                        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
                #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
                let commit = operation.await;
                let commit = commit
                    .map_err(NativeFirstDeviceError::Storage)?
                    .contract_commit();
                #[cfg(all(test, target_os = "linux"))]
                checkpoint(Point::DmCommitted).await;
                Some(commit)
            } else {
                None
            };
            let roles = restore_dm_custodied(&mut repository, prepared.working()).await?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::CommitRejected))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::DmChecked).await;
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Some(guard) = guard {
                guard
                    .check_effect()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            }
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(
                        FirstDeviceError::InvalidState,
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
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Pin(request))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Applies a signed revocation to an already verified contact's local pin.
    ///
    /// # Errors
    /// Refuses missing pins, rollback, forks, invalid proofs, and any change
    /// that does not revoke the named device. A failure requires a fresh unlock.
    pub async fn apply_contact_device_revocation_v2(
        &mut self,
        lost_device: wobbegong_secure_identity::DeviceId,
        history: &CanonicalIdentityHistoryV2,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::RevokeDevice(history, lost_device))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Encrypts an already committed local revocation for one active device of a verified contact.
    /// # Errors
    /// Refuses missing pins, inactive recipients, unauthorized history, or unavailable custody.
    pub async fn seal_contact_revocation_notice_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: wobbegong_secure_identity::DeviceId,
        lost: wobbegong_secure_identity::DeviceId,
    ) -> Result<Vec<u8>, NativeFirstDeviceError> {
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
        recipient: wobbegong_secure_identity::DeviceId,
        lost: wobbegong_secure_identity::DeviceId,
    ) -> Result<Vec<u8>, NativeFirstDeviceError> {
        self.seal_contact_revocation_notice(contact, recipient, lost, true)
            .await
    }

    async fn seal_contact_revocation_notice(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: wobbegong_secure_identity::DeviceId,
        lost: wobbegong_secure_identity::DeviceId,
        request_receipt: bool,
    ) -> Result<Vec<u8>, NativeFirstDeviceError> {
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Opens an encrypted notice and applies its signed revocation to an existing pin.
    /// # Errors
    /// Refuses misaddressed, invalid, forked, or stale notices and unknown contacts.
    pub async fn receive_contact_revocation_notice_v1(
        &mut self,
        notice: &[u8],
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeFirstDeviceError> {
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
        NativeFirstDeviceError,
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Verifies application of one exact notice and clears its matching pending entry.
    /// # Errors
    /// Refuses altered or misaddressed receipts, unknown or revoked devices, and unavailable custody.
    pub async fn verify_contact_revocation_receipt_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: wobbegong_secure_identity::DeviceId,
        notice_digest: [u8; 32],
        receipt: &[u8],
    ) -> Result<(), NativeFirstDeviceError> {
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Runs one explicit operation for an already provisioned private revocation path.
    /// # Errors
    /// Refuses invalid route, pin, notice, or receipt state and unavailable native custody.
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    pub async fn private_contact_revocation_path_v1(
        &mut self,
        request: crate::integration_evidence::ContactRevocationPathRequestV1<'_>,
    ) -> Result<crate::integration_evidence::ContactRevocationPathResultV1, NativeFirstDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::PrivateRevocationPath(request))
            .await?
        {
            ContactOperationResult::PrivateRevocationPath(result) => Ok(*result),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Lists the pending notices retained in this device's unlocked vault.
    /// # Errors
    /// Refuses unavailable custody and invalid or mismatched retained records.
    pub async fn pending_contact_revocations_v1(
        &mut self,
    ) -> Result<Vec<crate::integration_evidence::PendingRevocationV1>, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ListPendingRevocations)
            .await?
        {
            ContactOperationResult::PendingRevocations(entries) => Ok(entries),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Drops a selected operation from the local outbox. Copies already sent stay valid.
    /// # Errors
    /// Refuses unavailable custody and invalid or mismatched retained records.
    pub async fn cancel_pending_contact_revocation_v1(
        &mut self,
        contact: wobbegong_secure_identity::IdentityRoot,
        recipient: wobbegong_secure_identity::DeviceId,
        lost: wobbegong_secure_identity::DeviceId,
    ) -> Result<bool, NativeFirstDeviceError> {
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    pub(in crate::integration_evidence) async fn abandon_confirmed_contact(
        &mut self,
        confirmed: &crate::integration_evidence::ConfirmedAbandonment,
    ) -> Result<crate::integration_evidence::ContactJournalEntryV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::ConfirmedAbandonment(confirmed))
            .await?
        {
            ContactOperationResult::Abandoned(result) => Ok(*result),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(in crate::integration_evidence) async fn pin_confirmed_contact(
        &mut self,
        confirmed: &crate::integration_evidence::ConfirmedContact,
    ) -> Result<crate::integration_evidence::OwnedContactPinOutcomeV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Confirmed(confirmed))
            .await?
        {
            ContactOperationResult::Pinned(result) => Ok(result),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
    ) -> Result<crate::integration_evidence::ContactJournalPageV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Journal(request))
            .await?
        {
            ContactOperationResult::Journal(page) => Ok(*page),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
    ) -> Result<crate::integration_evidence::ContactAbandonmentCheckV1, NativeFirstDeviceError>
    {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::CheckAbandonment(entry))
            .await?
        {
            ContactOperationResult::AbandonmentChecked(checked) => Ok(*checked),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
    ) -> Result<crate::integration_evidence::ContactJournalEntryV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Abandon(entry))
            .await?
        {
            ContactOperationResult::Abandoned(entry) => Ok(*entry),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_contact::{
            ContactOperation, ContactOperationResult,
        };
        match self
            .contact_operation(ContactOperation::Read(contact))
            .await?
        {
            ContactOperationResult::History(history) => Ok(*history),
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
        }
    }

    /// Prepare an immutable contact comparison from bounded signed public input.
    ///
    /// Authenticates local custody and any current pin without writing. Direction
    /// and time are trusted-core inputs, not GUI fields. No human comparison or
    /// contact authority is established. Use the lifecycle controller for source,
    /// original-deadline and buffered-reply checks; later confirmation is separate.
    /// # Errors
    /// Locked/lost custody, expired/reflected/self candidate, rollback/fork or
    /// malformed current pin. Refusal/cancellation fences the direct session.
    pub async fn prepare_client_contact_comparison_v1(
        &mut self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
        direction: wobbegong_secure_identity::InviteDirectionV1,
        current_bucket: u64,
    ) -> Result<crate::integration_evidence::ClientContactComparisonV1, NativeFirstDeviceError>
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
            _ => Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))),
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
    ) -> Result<crate::integration_evidence::OwnedPrekeyIssueOutcomeV1, NativeFirstDeviceError>
    {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self
            .prekey_operation(PrekeyOperation::Issue(request))
            .await?
        {
            PrekeyOutcome::Issued(result) => Ok(result),
            PrekeyOutcome::Inventory(_) => {
                Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))
            }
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
    ) -> Result<crate::integration_evidence::OwnedPrekeyInventoryV1, NativeFirstDeviceError> {
        use crate::integration_evidence::owned_prekeys::{PrekeyOperation, PrekeyOutcome};
        match self.prekey_operation(PrekeyOperation::Inventory).await? {
            PrekeyOutcome::Inventory(result) => Ok(result),
            PrekeyOutcome::Issued(_) => {
                Err(self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)))
            }
        }
    }

    /// Authenticates sealed incoming bytes and commits all receive state under
    /// native custody, including first-use private-key consumption and ACK intent.
    /// Exact retained retries do not mutate the repository. No listener, ACK
    /// sending, plaintext return, implicit unlock or `LocalDurable` claim is added.
    /// Direct session access does not supply an OS observation/publication fence;
    /// use the lifecycle facade for that boundary.
    ///
    /// # Errors
    /// Refusal or polled cancellation clears authority and fences this handle.
    /// A commit may exist: explicitly reopen and reconcile the exact inner input.
    pub async fn receive_and_commit_dm_v1(
        &mut self,
        request: &crate::integration_evidence::OwnedIncomingRequestV1<'_>,
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::OwnedIncomingOutcomeV1, NativeFirstDeviceError> {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_incoming_admission, owned_dm, owned_receive};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingBegun).await;
            let working = native_incoming_admission::Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            owned_receive::preflight(request, known_device, &known_history)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_incoming_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
                repository
                    .verify_secure_state(expected)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?;
            }
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeFirstDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            // Also exercised for a retained retry: the commit decision is
            // resolved, but no new commit is invented for that path.
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingCommitResolved).await;
            let roles = restore_incoming_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeFirstDeviceError>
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
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeFirstDeviceError>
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
    ) -> Result<crate::integration_evidence::OwnedReceivedAckOutcomeV1, NativeFirstDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_ack_admission, owned_dm, owned_received_ack};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckBegun).await;
            let working = native_ack_admission::Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_ack_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind_received(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
                repository
                    .verify_secure_state(expected)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?;
            }
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeFirstDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            // Also exercised for a retained retry: the commit decision is
            // resolved, but no new commit is invented for that path.
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckCommitResolved).await;
            let roles = restore_ack_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::ReceivedAckChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    ) -> Result<crate::integration_evidence::OwnedIncomingAckOutcomeV1, NativeFirstDeviceError>
    {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        use crate::integration_evidence::{native_ack_admission, owned_dm, owned_incoming_ack};

        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckBegun).await;
            let working = native_ack_admission::Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_ack_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind_incoming(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckPrepared).await;
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                Some(
                    repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeFirstDeviceError::Storage)?
                        .contract_commit(),
                )
            } else {
                None
            };
            // Also exercised for a retained retry: the commit decision is
            // resolved, but no new commit is invented for that path.
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckCommitResolved).await;
            let roles = restore_ack_custodied(&mut repository, prepared.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let receipt = prepared
                .finish(commit)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            checkpoint(Point::IncomingAckChecked).await;
            Ok((roles, receipt))
        }
        .await;
        match result {
            Ok((roles, receipt)) => {
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
    #[allow(clippy::too_many_lines)]
    pub(in crate::integration_evidence) async fn export_retained_file_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        proxy: &mut crate::integration_evidence::ManagedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<wobbegong_carrier_api::SealedSubmission, NativeFirstDeviceError> {
        use crate::integration_evidence::{
            TrustedCarrierCallV1, native_carrier_admission, owned_carrier_dispatch, owned_dm,
        };
        let (mut repository, known_device, known_history) =
            self.begin_owned_operation().inspect_err(|error| {
                #[cfg(test)]
                if matches!(
                    error,
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                ) {
                    diagnostic_file_prepare_fence("EXPORT_BEGIN_OWNED");
                }
                #[cfg(not(test))]
                let _ = &error;
            })?;
        let result = async {
            let working = native_carrier_admission::Working::begin().map_err(|_| {
                #[cfg(test)]
                diagnostic_file_prepare_fence("EXPORT_WORKING");
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
            })?;
            let expected = repository.anchor();
            let submission = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| {
                                #[cfg(test)]
                                diagnostic_file_prepare_fence("EXPORT_KEYS");
                                FirstDeviceError::Fenced
                            })?;
                    let current =
                        restore_carrier_roles(model, expected.as_store_anchor(), &keys, &working)
                            .inspect_err(|error| {
                            #[cfg(test)]
                            if *error == FirstDeviceError::Fenced {
                                diagnostic_file_prepare_fence("EXPORT_RESTORE_ROLES");
                            }
                            #[cfg(not(test))]
                            let _ = &error;
                        })?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| {
                        #[cfg(test)]
                        diagnostic_file_prepare_fence("EXPORT_HISTORY");
                        FirstDeviceError::Fenced
                    })?;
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
                    .map_err(|_| {
                        #[cfg(test)]
                        diagnostic_file_prepare_fence("EXPORT_SOURCE_PREPARE");
                        FirstDeviceError::Fenced
                    })
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let prepared = working.bind_file(submission).map_err(|_| {
                #[cfg(test)]
                diagnostic_file_prepare_fence("EXPORT_BIND");
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
            })?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::FileExportPrepared,
            )
            .await;
            let worker_export = proxy
                .export_file_exact_v1(
                    prepared.submission().map_err(|_| {
                        #[cfg(test)]
                        diagnostic_file_prepare_fence("EXPORT_SUBMISSION");
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                    })?,
                    now_ms,
                )
                .await;
            #[cfg(test)]
            diagnostic_file_export_outcome(&worker_export);
            if !matches!(worker_export, TrustedCarrierCallV1::Completed(Ok(()))) {
                #[cfg(test)]
                diagnostic_file_prepare_fence("EXPORT_WORKER");
                return Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced));
            }
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::FileExportCalled,
            )
            .await;
            repository
                .verify_secure_state(expected)
                .await
                .map_err(NativeFirstDeviceError::Storage)?;
            let roles = restore_carrier_custodied(&mut repository, prepared.working())
                .await
                .inspect_err(|error| {
                    #[cfg(test)]
                    if matches!(
                        error,
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                    ) {
                        diagnostic_file_prepare_fence("EXPORT_RESTORE_CUSTODY");
                    }
                    #[cfg(not(test))]
                    let _ = &error;
                })?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| {
                #[cfg(test)]
                diagnostic_file_prepare_fence("EXPORT_FINAL_HISTORY");
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
            })?;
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
                self.install(repository, roles);
                prepared.publish().map_err(|_| {
                    #[cfg(test)]
                    diagnostic_file_prepare_fence("EXPORT_PUBLISH");
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    /// Dispatches only an already retained, authenticated original DM or ACK.
    /// Custody, private roles and journal state never cross the trusted proxy
    /// boundary. Keys are scoped to preparation; the repository stays exclusively
    /// owned across the asynchronous claim/call/completion sequence.
    ///
    /// This direct evidence method is not lifecycle/desktop publication fencing,
    /// a worker supervisor, authenticated IPC or a production send constructor.
    /// The caller supplies trusted coarse time and a trusted asynchronous proxy.
    /// Cached results also require final fresh custody. Carrier evidence is not
    /// recipient acknowledgement or `LocalDurable`.
    ///
    /// # Errors
    /// Locked owners, missing/tampered sources, non-original attempts and custody
    /// failures refuse. Polled cancellation drops held authority and leaves any
    /// committed `InFlight` record unresolved; reopening does not authorize takeover.
    #[cfg(target_os = "linux")]
    pub async fn dispatch_retained_v1(
        &mut self,
        intent: &crate::integration_evidence::OwnedCarrierIntentV1<'_>,
        kind: wobbegong_secure_repository::CarrierCallKind,
        proxy: &mut impl crate::integration_evidence::TrustedCarrierProxyV1,
        now_ms: u64,
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeFirstDeviceError> {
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
    ) -> Result<crate::integration_evidence::OwnedCarrierStateV1, NativeFirstDeviceError> {
        use crate::integration_evidence::{
            native_carrier_admission, owned_carrier_dispatch, owned_dm,
        };
        let (mut repository, known_device, known_history) = self.begin_owned_operation()?;
        let result = async {
            let working = native_carrier_admission::Working::begin()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let expected = repository.anchor();
            let plan = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_carrier_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let prepared = working
                .bind_plan(plan)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let receipt = prepared
                .execute(&mut repository, proxy, now_ms)
                .await
                .map_err(|error| match error {
                    owned_carrier_dispatch::DispatchError::Storage(error) => {
                        NativeFirstDeviceError::Storage(error)
                    }
                    owned_carrier_dispatch::DispatchError::Refused => {
                        NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                    }
                })?;
            let roles = restore_carrier_custodied(&mut repository, receipt.working()).await?;
            owned_dm::require_continuation(
                &known_history,
                known_device,
                &roles.history,
                roles.roles.device,
            )
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                self.install(repository, roles);
                receipt.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }

    #[allow(clippy::too_many_lines)] // Keep original custody, work, commit and publication fences ordered together.
    async fn prekey_operation(
        &mut self,
        operation: crate::integration_evidence::owned_prekeys::PrekeyOperation<'_>,
    ) -> Result<crate::integration_evidence::owned_prekeys::PrekeyOutcome, NativeFirstDeviceError>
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
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
            let expected = repository.anchor();
            let prepared = repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys =
                        EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                            .map_err(|_| FirstDeviceError::Fenced)?;
                    let current =
                        restore_prekey_roles(model, expected.as_store_anchor(), &keys, &working)?;
                    owned_dm::require_continuation(
                        &known_history,
                        known_device,
                        &current.history,
                        current.roles.device,
                    )
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                    .map_err(|_| FirstDeviceError::Fenced)
                })
                .await
                .map_err(NativeFirstDeviceError::Storage)?
                .map_err(NativeFirstDeviceError::Endpoint)?;
            let mut prepared = working
                .bind(prepared)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            #[cfg(all(test, target_os = "linux"))]
            if issuing {
                checkpoint(Point::PrekeyIssuePrepared).await;
            }
            let commit = if let Some(transaction) = prepared
                .take_transaction()
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            {
                let commit = repository
                    .commit_transaction(expected, transaction)
                    .await
                    .map_err(NativeFirstDeviceError::Storage)?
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
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
            let result = prepared
                .finish(commit)
                .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                self.install(repository, roles);
                result.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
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
        NativeFirstDeviceError,
    > {
        if self.roles.state != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeFirstDeviceError::Endpoint(
                if self.roles.state == FirstDeviceUnlockStateV1::Fenced {
                    FirstDeviceError::Fenced
                } else {
                    FirstDeviceError::Unavailable
                },
            ));
        }
        let repository = self.repository.take();
        self.roles.state = FirstDeviceUnlockStateV1::Fenced;
        let old = self
            .roles
            .unlocked
            .take()
            .ok_or(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
        let known_device = old.roles.device;
        let known_history = old.history;
        drop(old.roles);
        let Some(repository) = repository else {
            return Err(self.reject(NativeFirstDeviceError::Endpoint(
                FirstDeviceError::Unavailable,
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
        NativeFirstDeviceError,
    > {
        use crate::integration_evidence::owned_dm;
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        let application_anchor = repository.anchor();
        prepared = repository
            .with_endpoint_wrapping_keys(application_anchor, |model, native_keys| {
                let keys = EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                    .map_err(|_| FirstDeviceError::Fenced)?;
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
                .map_err(|_| FirstDeviceError::Fenced)?;
                prepared
                    .advance_contact_application(begin, model, &current.history, operation, &keys)
                    .map_err(|_| FirstDeviceError::Fenced)
            })
            .await
            .map_err(NativeFirstDeviceError::Storage)?
            .map_err(NativeFirstDeviceError::Endpoint)?;
        operation
            .check_current()
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
        let transaction = prepared
            .take_transaction()
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
            .ok_or(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
        let applied = repository
            .commit_transaction(application_anchor, transaction)
            .await
            .map_err(NativeFirstDeviceError::Storage)?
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
        NativeFirstDeviceError,
    > {
        use crate::integration_evidence::{owned_contact, owned_dm};
        let prepared = repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2])
                    .map_err(|_| FirstDeviceError::Fenced)?;
                let current =
                    restore_contact_roles(model, expected.as_store_anchor(), &keys, &working)?;
                owned_dm::require_continuation(
                    known_history,
                    known_device,
                    &current.history,
                    current.roles.device,
                )
                .map_err(|_| FirstDeviceError::Fenced)?;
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
                .map_err(|_| FirstDeviceError::Fenced)
            })
            .await
            .map_err(NativeFirstDeviceError::Storage)?
            .map_err(NativeFirstDeviceError::Endpoint)?;
        working
            .bind(prepared)
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
    }

    #[allow(clippy::too_many_lines)] // Keep original custody, confirmation commits and publication fences ordered together.
    async fn contact_operation(
        &mut self,
        operation: crate::integration_evidence::owned_contact::ContactOperation<'_>,
    ) -> Result<
        crate::integration_evidence::owned_contact::ContactOperationResult,
        NativeFirstDeviceError,
    > {
        #[cfg(all(test, target_os = "linux"))]
        use crate::integration_evidence::recovery_faults::{Point, checkpoint};
        #[cfg(all(test, target_os = "linux"))]
        let pinning = operation.pinning();

        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        operation
            .check_current()
            .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                            NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState)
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
                operation
                    .check_current()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
                let commit = if let Some(transaction) = prepared
                    .take_transaction()
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?
                {
                    let commit = repository
                        .commit_transaction(expected, transaction)
                        .await
                        .map_err(NativeFirstDeviceError::Storage)?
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
                    let begin =
                        commit.ok_or(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                let result = prepared
                    .finish(commit)
                    .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))?;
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
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
                })
                .await
        };
        match result {
            Ok((roles, result)) => {
                self.install(repository, roles);
                result.publish().map_err(|_| {
                    self.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
                })
            }
            Err(error) => Err(self.reject(error)),
        }
    }
}

pub(super) fn restore_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let opening = native_role_admission::opening().map_err(|()| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(opening.retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

// Fixed read restoration borrows the original projection work.
pub(super) fn restore_projection_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_projection_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

// DM restoration borrows the original workspace; it still takes a separate
// retained-role slot before decoding and keeps it on the actual restored owner.
pub(super) fn restore_dm_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_dm_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_dm_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_dm_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_dm_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Incoming restoration borrows the original workspace; it still takes a separate
// retained-role slot before decoding and keeps it on the actual restored owner.
pub(super) fn restore_incoming_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_incoming_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_incoming_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_incoming_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Borrow ACK work and independently retain restored roles.
pub(super) fn restore_ack_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_ack_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_ack_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_ack_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Borrow carrier work and independently retain restored roles.
pub(super) fn restore_carrier_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_carrier_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_carrier_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_carrier_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Borrow the original route work; restored roles retain independent capacity.
pub(super) fn restore_route_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_route_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_route_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_route_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Borrow the original prekey work; restored roles retain independent capacity.
pub(super) fn restore_prekey_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_prekey_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_prekey_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_prekey_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

// Borrow the original contact work; restored roles retain independent capacity.
pub(super) fn restore_contact_roles(
    repository: &wobbegong_secure_repository::RepositoryContractModel,
    expected: wobbegong_secure_repository::StoreAnchor,
    keys: &EvidenceStorageKeys<'_>,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<UnlockedRoles, FirstDeviceError> {
    let retained = working
        .retained()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    let mut roles = super::restore_roles(repository, expected, keys)?;
    roles
        .history
        .retain(retained)
        .map_err(|()| FirstDeviceError::InvalidState)?;
    working
        .check()
        .map_err(|_| FirstDeviceError::InvalidState)?;
    Ok(roles)
}

async fn restore_contact_custodied(
    repository: &mut LinuxEncryptedRepository,
    working: &crate::integration_evidence::native_contact_admission::Working,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    let expected = repository.anchor();
    let roles = repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_contact_roles(model, expected.as_store_anchor(), &keys, working)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)?;
    working
        .check()
        .map_err(|_| NativeFirstDeviceError::Endpoint(FirstDeviceError::InvalidState))?;
    Ok(roles)
}

async fn restore_custodied(
    repository: &mut LinuxEncryptedRepository,
) -> Result<UnlockedRoles, NativeFirstDeviceError> {
    let expected = repository.anchor();
    repository
        .with_endpoint_wrapping_keys(expected, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2])
                .map_err(|_| FirstDeviceError::Fenced)?;
            restore_roles(model, expected.as_store_anchor(), &keys)
                .map_err(|_| FirstDeviceError::Fenced)
        })
        .await
        .map_err(NativeFirstDeviceError::Storage)?
        .map_err(NativeFirstDeviceError::Endpoint)
}

#[cfg(test)]
mod role_admission_tests {
    use super::*;
    use crate::integration_evidence::tests::{repository, storage_keys};
    use std::{
        future::Future,
        task::{Context, Waker},
    };

    #[test]
    fn actual_restore_capacity_follows_continuity_cancellation_and_worker_cleanup() {
        let mut model = repository();
        let expected = model.anchor();
        super::super::initialize_first_device_v1(&mut model, expected, &storage_keys()).unwrap();
        let restore = || restore_roles(&model, model.anchor(), &storage_keys());
        let work = native_role_admission::working().unwrap();
        assert!(restore().is_err());
        drop(work);
        let empty = repository();
        assert!(restore_roles(&empty, empty.anchor(), &storage_keys()).is_err());
        let mut held = (0..8).map(|_| restore().unwrap()).collect::<Vec<_>>();
        assert!(restore().is_err());

        let mut owner = FirstDeviceUnlockV1 {
            state: FirstDeviceUnlockStateV1::Unlocked,
            unlocked: held.pop(),
        };
        let known = owner.begin_recovery_export().unwrap();
        assert!(owner.unlocked.is_none());
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
        assert!(restore().is_err());
        let mut pending = Box::pin(async move {
            std::future::pending::<()>().await;
            drop(known);
        });
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert!(restore().is_err());
        drop(pending);
        let restored = restore().unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(restored);
        });
        ready_rx.recv().unwrap();
        // Losing an observer cannot release what the worker still owns.
        assert!(restore().is_err());
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        held.push(restore().unwrap());
        assert!(restore().is_err());
        drop(held);
        assert!(restore().is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::{repository, storage_keys};
    use super::super::initialize_first_device_v1;
    use super::*;

    fn portable_roles() -> NativeFirstDeviceSessionV1 {
        let mut model = repository();
        let expected = model.anchor();
        let keys = storage_keys();
        initialize_first_device_v1(&mut model, expected, &keys).unwrap();
        let mut session = NativeFirstDeviceSessionV1::locked();
        session
            .roles
            .unlock(&model, model.anchor(), Some(&keys))
            .unwrap();
        session
    }

    #[test]
    fn beginning_native_work_drops_old_roles_before_the_first_await() {
        let mut session = portable_roles();
        assert!(session.roles.manifest().is_some());
        assert!(session.roles.identity_history().is_some());
        session.begin().unwrap();
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unlocking);
        assert!(session.roles.manifest().is_none());
        assert!(session.roles.identity_history().is_none());
        assert!(session.roles.local_device().is_none());
        session.lock();
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    }

    #[test]
    fn unavailable_and_integrity_failures_clear_authority_with_distinct_retry_states() {
        let mut session = portable_roles();
        // Pure state/authority checks, not OS refusal execution evidence.
        let _ = session.reject(NativeFirstDeviceError::Endpoint(
            FirstDeviceError::Unavailable,
        ));
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(session.roles.manifest().is_none());
        session.begin().unwrap();
        let _ = session.reject(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced));
        session.lock();
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Fenced);
        assert!(session.begin().is_err());
        assert!(session.roles.manifest().is_none());
    }

    #[tokio::test]
    async fn locked_refresh_does_not_create_a_repository_or_contact_custody() {
        let mut session = NativeFirstDeviceSessionV1::locked();
        assert!(session.refresh().await.is_err());
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(session.repository.is_none());
    }

    #[tokio::test]
    async fn strong_history_projection_never_returns_cached_roles_without_custody() {
        // Portable valid roles supply the positive control; no native keyring
        // is attached. The getter must refresh before returning any history.
        let mut session = portable_roles();
        assert!(session.roles.identity_history().is_some());
        assert!(session.identity_history().await.is_err());
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(session.roles.identity_history().is_none());
        assert!(session.roles.manifest().is_none());
        assert!(session.roles.local_device().is_none());
        assert!(session.roles.deletion_commitment().is_none());
        assert!(session.repository.is_none());
    }
}
