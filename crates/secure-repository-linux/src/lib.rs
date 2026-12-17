//! Evidence-gated Linux `SQLCipher` 4 and Secret Service repository backend.
//!
//! The public API accepts only [`SealedState`] or opaque canonical repository
//! transactions. It cannot report production durability, unlock an application,
//! or send a message.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};
use std::path::Path;

#[cfg(target_os = "linux")]
use std::path::PathBuf;

use wobbegong_secure_repository::{
    AuthenticatedStoreTip, ContractCommit, RepositoryContractModel, RepositoryProfile,
    RepositoryTransaction, SealedState, StoreAnchor, StoreGeneration, WriterEpoch,
};

mod entropy;

#[cfg(target_os = "linux")]
mod platform;

#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]
mod profiles;
#[cfg(all(target_os = "linux", feature = "profile-initialization-evidence"))]
pub use profiles::initialization::{
    NativeProfileInitializationStoreV1, NativeProfileReconciliationStoreV1,
};
#[cfg(all(target_os = "linux", feature = "profile-registry-evidence"))]
pub use profiles::{
    NativeProfileAttachmentObservationV1, NativeProfileAttachmentV1,
    NativeProfileAttachmentWatchV1, NativeProfileRegistryV1, ProfileRegistryErrorV1,
    ProfileSelectionV1, ProfileSlotIntentV1, ProfileSlotV1,
};

/// Profile bookkeeping cannot enable trusted GUI admission or user authentication.
pub const PROFILE_REGISTRY_RUNTIME_ENABLED: bool = false;

/// The native backend is staged for evidence collection on Linux.
pub const LINUX_NATIVE_STORAGE_EVIDENCE_STAGED: bool = cfg!(target_os = "linux");
/// Production unlock remains closed pending review and promotion evidence.
pub const PRODUCTION_UNLOCK_ENABLED: bool = false;
/// Evidence commits must not be reported as `LocalDurable`.
pub const LOCAL_DURABILITY_REPORTING_ENABLED: bool = false;
/// Native storage does not enable a production carrier path.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

/// Stable operation stage suitable for bounded diagnostics and CI grouping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorStage {
    /// Validate caller-supplied opaque configuration.
    Configure,
    /// Acquire or validate the single-writer fence.
    WriterFence,
    /// Establish an encrypted Secret Service session.
    SecretServiceSession,
    /// Locate and read the unique opaque Secret Service item.
    SecretServiceRead,
    /// Create or update the opaque Secret Service item.
    SecretServiceWrite,
    /// Open and key the `SQLCipher` database.
    DatabaseOpen,
    /// Validate schema, profile, and encrypted database invariants.
    DatabaseValidate,
    /// Compare the database and external authenticated anchors.
    AnchorReconcile,
    /// Commit one sealed value or structured transaction and advance the anchor.
    Commit,
    /// Read one already-sealed retained value.
    Read,
}

impl ErrorStage {
    /// Returns a stable, non-sensitive stage label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configure => "configure",
            Self::WriterFence => "writer-fence",
            Self::SecretServiceSession => "secret-service-session",
            Self::SecretServiceRead => "secret-service-read",
            Self::SecretServiceWrite => "secret-service-write",
            Self::DatabaseOpen => "database-open",
            Self::DatabaseValidate => "database-validate",
            Self::AnchorReconcile => "anchor-reconcile",
            Self::Commit => "commit",
            Self::Read => "read",
        }
    }
}

/// Bounded diagnostic category. No backend error or sensitive value is kept.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    /// This target is not Linux.
    PlatformUnsupported,
    /// Configuration or a filesystem boundary is invalid.
    InvalidConfiguration,
    /// Required random material could not be generated.
    EntropyUnavailable,
    /// Another process already owns the writer fence.
    ConcurrentWriter,
    /// Secret Service is absent or an encrypted session cannot be established.
    SecretServiceUnavailable,
    /// The default collection or selected item is locked.
    SecureStorageLocked,
    /// The requested secure-storage item is missing.
    SecureStorageMissing,
    /// More than one matching secure-storage item exists.
    SecureStorageAmbiguous,
    /// Secure-storage bytes do not match the strict registered format.
    SecureStorageCorrupt,
    /// `SQLCipher` could not be opened or did not identify itself.
    SqlCipherUnavailable,
    /// The encrypted database is corrupt or violates its schema.
    DatabaseCorrupt,
    /// Stored and requested schema/profile identifiers differ.
    ProfileMismatch,
    /// External and database anchors differ, indicating copy/rollback/fork.
    AnchorMismatch,
    /// The expected generation or writer epoch is stale.
    GenerationConflict,
    /// The generation counter cannot advance safely.
    GenerationExhausted,
    /// The repository contains an unresolved external update.
    AmbiguousCommit,
    /// This instance is fenced after an uncertain commit.
    RepositoryFenced,
    /// A sealed input violates the shared repository bounds.
    InvalidSealedState,
    /// A structured transaction is malformed, noncanonical, or violates the model.
    InvalidStructuredTransaction,
    /// Opaque and structured histories cannot be mixed in one repository.
    RepositoryModeConflict,
    /// The bounded encrypted commit history reached its evidence limit.
    HistoryLimitExceeded,
    /// New/open/resume intent conflicts with the retained creation lifecycle.
    CreationConflict,
    /// Creation is pending or an external creation update is uncertain.
    CreationIncomplete,
    /// This legacy store has no explicitly provisioned endpoint wrapping keys.
    EndpointCustodyMissing,
    /// Repository backing admission exhausted, or `SQLite` staging reported FULL
    /// before anchor advance. Read-time backing refusal does not mutate storage.
    /// This does not authorize retry or establish filesystem corruption.
    StorageCapacityExceeded,
}

impl ErrorKind {
    /// Returns the stable code used by support automation.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::PlatformUnsupported => "WB-LNX-001",
            Self::InvalidConfiguration => "WB-LNX-002",
            Self::EntropyUnavailable => "WB-LNX-003",
            Self::ConcurrentWriter => "WB-LNX-004",
            Self::SecretServiceUnavailable => "WB-LNX-005",
            Self::SecureStorageLocked => "WB-LNX-006",
            Self::SecureStorageMissing => "WB-LNX-007",
            Self::SecureStorageAmbiguous => "WB-LNX-008",
            Self::SecureStorageCorrupt => "WB-LNX-009",
            Self::SqlCipherUnavailable => "WB-LNX-010",
            Self::DatabaseCorrupt => "WB-LNX-011",
            Self::ProfileMismatch => "WB-LNX-012",
            Self::AnchorMismatch => "WB-LNX-013",
            Self::GenerationConflict => "WB-LNX-014",
            Self::GenerationExhausted => "WB-LNX-015",
            Self::AmbiguousCommit => "WB-LNX-016",
            Self::RepositoryFenced => "WB-LNX-017",
            Self::InvalidSealedState => "WB-LNX-018",
            Self::InvalidStructuredTransaction => "WB-LNX-019",
            Self::RepositoryModeConflict => "WB-LNX-020",
            Self::HistoryLimitExceeded => "WB-LNX-021",
            Self::CreationConflict => "WB-LNX-022",
            Self::CreationIncomplete => "WB-LNX-023",
            Self::EndpointCustodyMissing => "WB-LNX-024",
            Self::StorageCapacityExceeded => "WB-LNX-025",
        }
    }

    const fn retryable(self) -> bool {
        matches!(
            self,
            Self::ConcurrentWriter
                | Self::SecretServiceUnavailable
                | Self::SecureStorageLocked
                | Self::RepositoryFenced
        )
    }
}

/// Redacted error containing only bounded classification data.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct LinuxStorageError {
    kind: ErrorKind,
    stage: ErrorStage,
}

impl LinuxStorageError {
    pub(crate) const fn new(kind: ErrorKind, stage: ErrorStage) -> Self {
        Self { kind, stage }
    }

    /// Returns the stable support code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Returns the bounded operation stage.
    #[must_use]
    pub const fn stage(self) -> ErrorStage {
        self.stage
    }

    /// Indicates whether retrying after an external state change can help.
    #[must_use]
    pub const fn retryable(self) -> bool {
        self.kind.retryable()
    }
}

impl Debug for LinuxStorageError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LinuxStorageError")
            .field("kind", &self.kind)
            .field("code", &self.code())
            .field("stage", &self.stage.as_str())
            .field("retryable", &self.retryable())
            .finish()
    }
}

impl Display for LinuxStorageError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Linux secure storage failed ({} at {}; retryable={})",
            self.code(),
            self.stage.as_str(),
            self.retryable()
        )
    }
}

impl Error for LinuxStorageError {}

/// Random opaque handle used only to locate the Secret Service item.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct SecretStoreHandle([u8; 32]);

impl SecretStoreHandle {
    /// Generates a new nonzero opaque handle.
    ///
    /// # Errors
    ///
    /// Fails closed when operating-system entropy is unavailable.
    pub fn generate() -> Result<Self, LinuxStorageError> {
        let mut bytes = [0_u8; 32];
        entropy::fill(&mut bytes, ErrorStage::Configure)?;
        Self::from_opaque_bytes(bytes)
    }

    /// Imports a nonzero opaque handle.
    ///
    /// # Errors
    ///
    /// The all-zero sentinel is rejected.
    pub fn from_opaque_bytes(bytes: [u8; 32]) -> Result<Self, LinuxStorageError> {
        if bytes == [0; 32] {
            return Err(LinuxStorageError::new(
                ErrorKind::InvalidConfiguration,
                ErrorStage::Configure,
            ));
        }
        Ok(Self(bytes))
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl Debug for SecretStoreHandle {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretStoreHandle([REDACTED])")
    }
}

/// Native repository configuration with a deliberately redacted path.
#[derive(Clone)]
pub struct NativeRepositoryConfig {
    #[cfg(target_os = "linux")]
    database_path: PathBuf,
    secret_handle: SecretStoreHandle,
    profile: RepositoryProfile,
}

impl NativeRepositoryConfig {
    /// Constructs a configuration. Native filesystem validation occurs at open.
    ///
    /// # Errors
    ///
    /// Empty or non-absolute database paths are rejected.
    pub fn new(
        database_path: impl AsRef<Path>,
        secret_handle: SecretStoreHandle,
        profile: RepositoryProfile,
    ) -> Result<Self, LinuxStorageError> {
        let database_path = database_path.as_ref();
        if !database_path.is_absolute() || database_path.file_name().is_none() {
            return Err(LinuxStorageError::new(
                ErrorKind::InvalidConfiguration,
                ErrorStage::Configure,
            ));
        }
        Ok(Self {
            #[cfg(target_os = "linux")]
            database_path: database_path.to_path_buf(),
            secret_handle,
            profile,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn database_path(&self) -> &Path {
        &self.database_path
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn secret_handle(&self) -> SecretStoreHandle {
        self.secret_handle
    }

    #[cfg(target_os = "linux")]
    pub(crate) const fn profile(&self) -> RepositoryProfile {
        self.profile
    }
}

impl Debug for NativeRepositoryConfig {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NativeRepositoryConfig")
            .field("database_path", &"[REDACTED]")
            .field("secret_handle", &self.secret_handle)
            .field("profile", &self.profile)
            .finish()
    }
}

/// Authenticated generation/writer/tip snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceAnchor {
    generation: StoreGeneration,
    writer_epoch: WriterEpoch,
    tip: AuthenticatedStoreTip,
}

impl EvidenceAnchor {
    #[cfg(target_os = "linux")]
    pub(crate) const fn new(
        generation: StoreGeneration,
        writer_epoch: WriterEpoch,
        tip: AuthenticatedStoreTip,
    ) -> Self {
        Self {
            generation,
            writer_epoch,
            tip,
        }
    }

    /// Returns the monotonic store generation.
    #[must_use]
    pub const fn generation(self) -> StoreGeneration {
        self.generation
    }

    /// Returns the opaque writer epoch.
    #[must_use]
    pub const fn writer_epoch(self) -> WriterEpoch {
        self.writer_epoch
    }

    /// Returns the opaque authenticated tip.
    #[must_use]
    pub const fn tip(self) -> AuthenticatedStoreTip {
        self.tip
    }

    /// Converts to the portable generation-CAS anchor without changing its claim.
    #[must_use]
    pub const fn as_store_anchor(self) -> StoreAnchor {
        StoreAnchor::new(self.generation, self.writer_epoch, self.tip)
    }
}

/// Reconciliation performed while opening an interrupted commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryStatus {
    /// Database and secure-storage anchors already matched.
    Clean,
    /// The secure anchor advanced, so the exact pending database commit closed.
    FinalizedAnchoredCommit,
    /// The secure anchor remained old, so the unreported pending commit rolled back.
    RolledBackUnanchoredCommit,
}

/// Evidence-only commit result. This is deliberately not `LocalDurable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EvidenceCommit {
    anchor: EvidenceAnchor,
}

impl EvidenceCommit {
    #[cfg(target_os = "linux")]
    pub(crate) const fn new(anchor: EvidenceAnchor) -> Self {
        Self { anchor }
    }

    /// Returns the resulting authenticated anchor.
    #[must_use]
    pub const fn anchor(self) -> EvidenceAnchor {
        self.anchor
    }

    /// Remains false until the production durability gate is independently promoted.
    #[must_use]
    pub const fn may_report_local_durable(self) -> bool {
        false
    }
}

/// Evidence-only result for a finalized structured contract transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StructuredEvidenceCommit {
    evidence: EvidenceCommit,
    contract: ContractCommit,
}

impl StructuredEvidenceCommit {
    #[cfg(target_os = "linux")]
    pub(crate) const fn new(evidence: EvidenceCommit, contract: ContractCommit) -> Self {
        Self { evidence, contract }
    }

    /// Returns the finalized authenticated native anchor.
    #[must_use]
    pub const fn anchor(self) -> EvidenceAnchor {
        self.evidence.anchor()
    }

    /// Returns the same explicitly non-durable portable contract commit.
    #[must_use]
    pub const fn contract_commit(self) -> ContractCommit {
        self.contract
    }

    /// Remains false until the independent production durability gate is promoted.
    #[must_use]
    pub const fn may_report_local_durable(self) -> bool {
        false
    }
}

/// Single-writer Linux encrypted repository evidence instance.
pub struct LinuxEncryptedRepository {
    #[cfg(target_os = "linux")]
    backend: platform::Backend,
    #[cfg(not(target_os = "linux"))]
    _unsupported: (),
}

impl LinuxEncryptedRepository {
    /// Creates a new evidence repository with three independent endpoint
    /// wrapping keys retained only in the encrypted Secret Service root.
    ///
    /// # Errors
    /// Uses the same explicit creation/refusal protocol as [`Self::create`].
    /// Existing stores are never upgraded or assigned replacement keys here.
    pub async fn create_custodied(
        config: NativeRepositoryConfig,
    ) -> Result<Self, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            platform::Backend::create_custodied(config)
                .await
                .map(|backend| Self { backend })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Configure,
            ))
        }
    }

    /// Revalidates the live handle reservation, service owner and exact root.
    /// This is an observation boundary, not continuous OS lock monitoring.
    ///
    /// # Errors
    /// Locked/unavailable storage refuses access; changed/missing/ambiguous
    /// roots fence this instance. No replacement state or keys are generated.
    pub async fn verify_secure_state(
        &mut self,
        expected: EvidenceAnchor,
    ) -> Result<(), LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            self.backend.verify_secure_state(expected).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = expected;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Read,
            ))
        }
    }

    /// Borrows pickle, private-state, and content-wrapping keys for one trusted
    /// synchronous endpoint operation, then drops the transient key material.
    /// No keys are cached in the repository handle. Revalidates before returning
    /// the callback's result. A callback must stage effects until success.
    /// Trusted Rust code can copy borrowed bytes; this is not a plugin sandbox.
    ///
    /// # Errors
    /// Legacy/missing custody, locked storage, stale anchors, or changed roots
    /// refuse access without generating keys or mutating repository state.
    pub async fn with_endpoint_wrapping_keys<T>(
        &mut self,
        expected: EvidenceAnchor,
        operation: impl FnOnce(&RepositoryContractModel, [&[u8; 32]; 3]) -> T,
    ) -> Result<T, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            self.backend
                .with_endpoint_wrapping_keys(expected, operation)
                .await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (expected, operation);
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Read,
            ))
        }
    }

    /// Creates a new encrypted database and its unique Secret Service record.
    /// Existing roots are never implicitly reused. After an uncertain creation,
    /// inspect with `open` or explicitly use [`Self::resume_creation`]; do not
    /// generate a replacement handle over existing data.
    ///
    /// # Errors
    ///
    /// Fails closed for insecure filesystem state, unavailable/locked secure
    /// storage, duplicate handles, `SQLCipher` failures, or entropy failures.
    pub async fn create(config: NativeRepositoryConfig) -> Result<Self, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            platform::Backend::create(config)
                .await
                .map(|backend| Self { backend })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Configure,
            ))
        }
    }

    /// Explicitly resumes an evidence store marked as pending creation.
    ///
    /// Only a path-bound generation-one pending root with an absent database or
    /// its fully initialized, authenticated, empty database can resume. Existing
    /// partial files are not reinitialized, removed, or replaced. This does not
    /// initialize an endpoint identity or acquire its wrapping keys.
    ///
    /// # Errors
    ///
    /// Legacy/completed roots, partial or nonempty databases, missing/ambiguous
    /// secure items and uncertain updates fail closed. An uncertain successful
    /// promotion may be inspected by a subsequent ordinary `open`.
    pub async fn resume_creation(
        config: NativeRepositoryConfig,
    ) -> Result<Self, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            platform::Backend::resume_creation(config)
                .await
                .map(|backend| Self { backend })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Configure,
            ))
        }
    }

    /// Opens a repository and reconciles an interrupted exact anchor update.
    ///
    /// # Errors
    ///
    /// Copies, rollback, forks, corrupt stores, and ambiguous secure items are
    /// fenced rather than accepted. Pending creation requires explicit resume.
    /// An unresolved dispatched root write can keep reopening refused even when
    /// the prior root is visible. Caller loss and service errors do not authorize
    /// rollback, replacement initialization, or removal of its retained candidate.
    pub async fn open(config: NativeRepositoryConfig) -> Result<Self, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            platform::Backend::open(config)
                .await
                .map(|backend| Self { backend })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Configure,
            ))
        }
    }

    /// Returns the currently authenticated anchor.
    #[must_use]
    pub fn anchor(&self) -> EvidenceAnchor {
        #[cfg(target_os = "linux")]
        {
            self.backend.anchor()
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!("unsupported targets cannot construct this type")
        }
    }

    /// Reports any exact reconciliation performed during open.
    #[must_use]
    pub fn recovery_status(&self) -> RecoveryStatus {
        #[cfg(target_os = "linux")]
        {
            self.backend.recovery_status()
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!("unsupported targets cannot construct this type")
        }
    }

    /// Commits one already-sealed value with generation CAS and anchor advance.
    ///
    /// # Errors
    ///
    /// A stale caller, uncertain secure-storage update, or any integrity failure
    /// fences the operation. An uncertain call must never be blindly retried;
    /// drop and attempt reopening to query/reconcile the exact pending state.
    /// Reopening remains refused while an external write's effect is unresolved.
    pub async fn commit_sealed(
        &mut self,
        expected: EvidenceAnchor,
        sealed_state: &SealedState,
    ) -> Result<EvidenceCommit, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            return self.backend.commit(expected, sealed_state).await;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (expected, sealed_state);
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Commit,
            ))
        }
    }

    /// Commits one canonical structured transaction through the encrypted
    /// database/external-anchor protocol.
    ///
    /// This evidence-only result cannot be reported as `LocalDurable`. An
    /// uncertain secure-storage call fences this instance; callers must drop
    /// and successfully reopen before querying the exact retained result.
    /// An unresolved external effect can keep reopening refused indefinitely.
    ///
    /// # Errors
    ///
    /// Stale anchors, noncanonical transactions, model violations, history-mode
    /// mixing, or uncertain external updates fail with bounded diagnostics.
    pub async fn commit_transaction(
        &mut self,
        expected: EvidenceAnchor,
        transaction: RepositoryTransaction,
    ) -> Result<StructuredEvidenceCommit, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            return self.backend.commit_transaction(expected, transaction).await;
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (expected, transaction);
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Commit,
            ))
        }
    }

    /// Borrows the reconstructed structured contract model after open.
    ///
    /// # Errors
    ///
    /// Opaque-history stores and fenced instances reject structured access.
    pub fn contract_model(&self) -> Result<&RepositoryContractModel, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            self.backend.contract_model()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Read,
            ))
        }
    }

    /// Reads exact already-sealed bytes for a retained commit generation.
    ///
    /// # Errors
    ///
    /// Corrupt, oversized, or fenced state fails closed.
    pub fn read_sealed(
        &self,
        generation: StoreGeneration,
    ) -> Result<Option<SealedState>, LinuxStorageError> {
        #[cfg(target_os = "linux")]
        {
            self.backend.read_sealed(generation)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = generation;
            Err(LinuxStorageError::new(
                ErrorKind::PlatformUnsupported,
                ErrorStage::Read,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostics_are_bounded_and_redacted() {
        let error = LinuxStorageError::new(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseOpen);
        assert_eq!(error.code(), "WB-LNX-011");
        assert!(!error.retryable());
        let debug = format!("{error:?}");
        let display = error.to_string();
        assert!(debug.len() < 160);
        assert!(display.len() < 160);
        for forbidden in ["/home/", "SELECT", "PRAGMA", "secret", "token="] {
            assert!(!debug.contains(forbidden));
            assert!(!display.contains(forbidden));
        }
    }

    #[test]
    fn all_error_codes_are_unique_and_stable() {
        let kinds = [
            ErrorKind::PlatformUnsupported,
            ErrorKind::InvalidConfiguration,
            ErrorKind::EntropyUnavailable,
            ErrorKind::ConcurrentWriter,
            ErrorKind::SecretServiceUnavailable,
            ErrorKind::SecureStorageLocked,
            ErrorKind::SecureStorageMissing,
            ErrorKind::SecureStorageAmbiguous,
            ErrorKind::SecureStorageCorrupt,
            ErrorKind::SqlCipherUnavailable,
            ErrorKind::DatabaseCorrupt,
            ErrorKind::ProfileMismatch,
            ErrorKind::AnchorMismatch,
            ErrorKind::GenerationConflict,
            ErrorKind::GenerationExhausted,
            ErrorKind::AmbiguousCommit,
            ErrorKind::RepositoryFenced,
            ErrorKind::InvalidSealedState,
            ErrorKind::InvalidStructuredTransaction,
            ErrorKind::RepositoryModeConflict,
            ErrorKind::HistoryLimitExceeded,
            ErrorKind::CreationConflict,
            ErrorKind::CreationIncomplete,
            ErrorKind::EndpointCustodyMissing,
            ErrorKind::StorageCapacityExceeded,
        ];
        let mut codes = kinds.map(ErrorKind::code).to_vec();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), kinds.len());
    }

    #[test]
    fn handles_and_configuration_redact_values() {
        let handle = SecretStoreHandle::from_opaque_bytes([7; 32]).unwrap();
        let profile = RepositoryProfile::new(1, 1).unwrap();
        let database_path = std::env::temp_dir().join("wobbegong-private-example-store.db");
        let config = NativeRepositoryConfig::new(&database_path, handle, profile).unwrap();
        let rendered = format!("{config:?}");
        assert!(!rendered.contains(database_path.to_string_lossy().as_ref()));
        assert!(!rendered.contains("070707"));
        assert!(SecretStoreHandle::from_opaque_bytes([0; 32]).is_err());
    }

    #[test]
    fn production_gates_remain_closed() {
        const {
            assert!(!PROFILE_REGISTRY_RUNTIME_ENABLED);
            assert!(!PRODUCTION_UNLOCK_ENABLED);
            assert!(!LOCAL_DURABILITY_REPORTING_ENABLED);
            assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
        }
    }
}
