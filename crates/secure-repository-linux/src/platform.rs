use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use hmac::{Hmac, Mac};
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use oo7::Secret;
use oo7::dbus::{Error as SecretServiceError, Service, ServiceError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use wobbegong_secure_repository::{
    AuthenticatedStoreTip, MAX_ENCODED_SNAPSHOT_BYTES, MAX_ENCODED_TRANSACTION_BYTES,
    RepositoryContractModel, RepositoryProfile, RepositoryTransaction, SealedState, StoreAnchor,
    StoreGeneration, WriterEpoch, decode_snapshot_v1, decode_transaction_v1,
    encode_snapshot_v1_with_backing_limit, validate_transaction_v1,
};
#[cfg(test)]
use wobbegong_secure_repository::{encode_snapshot_v1, encode_transaction_v1};
use zeroize::Zeroizing;

// Separate from the encoded snapshot limit: refuse a large source copy before
// allocating it. Mutation growth and aggregate native memory need other bounds.
const MAX_NATIVE_MODEL_CLONE_BYTES: usize = 64 * 1024 * 1024;
// Input backing has its own ceiling: encoded length cannot reveal spare buffers.
const MAX_NATIVE_TRANSACTION_BACKING_BYTES: usize = 16 * 1024 * 1024;
// Per-call staging backing, including original/candidate/input and scratch.
// Native persistence and concurrent backend admission remain separate scopes.
const MAX_NATIVE_STAGING_BACKING_BYTES: usize = 256 * 1024 * 1024;
// Original model + candidate + validation scratch + encoded snapshot, per call.
const MAX_NATIVE_SNAPSHOT_WORKING_BYTES: usize = 256 * 1024 * 1024;

use crate::{
    ErrorKind, ErrorStage, EvidenceAnchor, EvidenceCommit, LinuxStorageError,
    NativeRepositoryConfig, RecoveryStatus, SecretStoreHandle, StructuredEvidenceCommit,
};

#[cfg(feature = "profile-creation-evidence")]
use crate::profiles::creation::Witness;

#[cfg(feature = "profile-initialization-evidence")]
use crate::profiles::initialization::Witness as InitializationWitness;

#[cfg(feature = "profile-initialization-evidence")]
fn check_initialization(witness: Option<&InitializationWitness>) -> Result<(), LinuxStorageError> {
    witness.map_or(Ok(()), InitializationWitness::check)
}

#[cfg(feature = "profile-open-evidence")]
use crate::profiles::open::Witness as OpenWitness;

#[cfg(feature = "profile-open-evidence")]
fn check_profile_open(witness: Option<&OpenWitness>) -> Result<(), LinuxStorageError> {
    witness.map_or(Ok(()), OpenWitness::check)
}

#[cfg(feature = "profile-open-evidence")]
fn require_selected_custody(
    root: &RootRecord,
    witness: Option<&OpenWitness>,
) -> Result<(), LinuxStorageError> {
    check_profile_open(witness)?;
    if witness.is_some() && root.wrapping_keys.is_none() {
        return Err(error(
            ErrorKind::EndpointCustodyMissing,
            ErrorStage::SecretServiceRead,
        ));
    }
    Ok(())
}

#[cfg(all(
    test,
    any(
        feature = "profile-creation-evidence",
        feature = "profile-open-evidence"
    )
))]
pub(crate) fn profile_creation_test_root() -> Option<PathBuf> {
    custody_tests::private_native_directory()
}

#[cfg(all(test, feature = "profile-open-evidence"))]
pub(crate) async fn profile_open_test_release(handle: SecretStoreHandle) {
    custody_tests::wait_for_handle_release(handle).await;
}

#[cfg(feature = "profile-creation-evidence")]
fn check_profile_creation(witness: Option<&Witness>) -> Result<(), LinuxStorageError> {
    witness.map_or(Ok(()), Witness::check)
}

const ROOT_MAGIC: &[u8; 8] = b"WBGSLX01";
const ROOT_SECRET_BYTES: usize = 160;
const CREATION_ROOT_MAGIC: &[u8; 8] = b"WBGSLX02";
const CREATION_ROOT_SECRET_BYTES: usize = ROOT_SECRET_BYTES + 1;
const DATABASE_SCHEMA_VERSION: i64 = 5;
const INITIAL_GENERATION: u64 = 1;
const MAX_SQLITE_GENERATION: u64 = i64::MAX as u64;
const MAX_HISTORY_COMMITS: u64 = 65_536;
const MAX_HISTORY_BYTES: usize = 64 * 1024 * 1024;
const SECRET_LABEL: &str = "Wobbegong encrypted repository";
const SECRET_APPLICATION: &str = "org.wobbegong.secure-repository-linux";
const SECRET_KIND: &str = "sqlcipher4-anchor-v1";
const ANCHOR_DOMAIN: &[u8] = b"wobbegong/linux-store-anchor/v1\0";
const TIP_DOMAIN: &[u8] = b"wobbegong/linux-store-tip/v1\0";
const INITIAL_TIP_DOMAIN: &[u8] = b"wobbegong/linux-store-initial-tip/v1\0";
const PATH_DOMAIN: &[u8] = b"wobbegong/linux-store-path/v1\0";
const SNAPSHOT_DOMAIN: &[u8] = b"wobbegong/linux-store-snapshot/v1\0";

type HmacSha256 = Hmac<Sha256>;

mod handle_fence;
mod owner_service;
mod writer_backend;
use handle_fence::HandleFence;
mod external_write;
mod model_admission;
mod sql_input;

struct RootWriteScope<'a> {
    profile: RepositoryProfile,
    connection: &'a Connection,
    fence: &'a HandleFence,
    handle: SecretStoreHandle,
}

#[cfg(test)]
mod capacity_tests;
#[cfg(test)]
mod commit_contention_tests;
#[cfg(test)]
mod finalization_tests;
#[cfg(test)]
mod post_anchor_tests;
#[cfg(test)]
mod sql_input_tests;

const CUSTODY_ROOT_MAGIC: &[u8; 8] = b"WBGSLX03";
const CUSTODY_ROOT_SECRET_BYTES: usize = CREATION_ROOT_SECRET_BYTES + 96;

pub(super) struct Backend {
    connection: Connection,
    writer_lock: WriterLock,
    handle_fence: HandleFence,
    database_path: PathBuf,
    database_identity: FileIdentity,
    secret_handle: SecretStoreHandle,
    profile: RepositoryProfile,
    anchor_key: Zeroizing<[u8; 32]>,
    root_fingerprint: [u8; 32],
    anchor: EvidenceAnchor,
    recovery_status: RecoveryStatus,
    history: model_admission::RetainedHistory<'static>,
    fenced: bool,
    #[cfg(feature = "profile-initialization-evidence")]
    initialization: Option<InitializationWitness>,
    // Keep this last: resource/key fields retire before the selection reservation.
    #[cfg(feature = "profile-open-evidence")]
    opened: Option<OpenWitness>,
}

enum HistoryMode {
    Empty(RepositoryContractModel),
    Structured(RepositoryContractModel),
    Opaque,
}

impl Backend {
    pub(super) async fn create(config: NativeRepositoryConfig) -> Result<Self, LinuxStorageError> {
        Self::create_with_custody(
            config,
            false,
            #[cfg(feature = "profile-creation-evidence")]
            None,
        )
        .await
    }

    pub(super) async fn create_custodied(
        config: NativeRepositoryConfig,
    ) -> Result<Self, LinuxStorageError> {
        Self::create_with_custody(
            config,
            true,
            #[cfg(feature = "profile-creation-evidence")]
            None,
        )
        .await
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) async fn create_profile(
        config: NativeRepositoryConfig,
        witness: &Witness,
    ) -> Result<Self, LinuxStorageError> {
        Self::create_with_custody(config, true, Some(witness)).await
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) async fn close_created_profile(
        self,
        witness: &Witness,
    ) -> Result<(), LinuxStorageError> {
        witness.check()?;
        self.close_profile(Some(witness)).await?;
        witness.check()
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) async fn close_profile(
        self,
        creation: Option<&Witness>,
    ) -> Result<(), LinuxStorageError> {
        self.ensure_usable(ErrorStage::WriterFence)?;
        #[cfg(feature = "profile-initialization-evidence")]
        let initialization = self.initialization.clone();
        #[cfg(feature = "profile-open-evidence")]
        let opened = self.opened.clone();
        let Self {
            connection,
            writer_lock,
            handle_fence,
            ..
        } = self;
        connection
            .close()
            .map_err(|_| error(ErrorKind::RepositoryFenced, ErrorStage::WriterFence))?;
        drop(writer_lock);
        check_profile_creation(creation)?;
        #[cfg(feature = "profile-initialization-evidence")]
        check_initialization(initialization.as_ref())?;
        #[cfg(feature = "profile-open-evidence")]
        check_profile_open(opened.as_ref())?;
        handle_fence.release().await?;
        #[cfg(feature = "profile-initialization-evidence")]
        check_initialization(initialization.as_ref())?;
        #[cfg(feature = "profile-open-evidence")]
        check_profile_open(opened.as_ref())?;
        Ok(())
    }

    async fn create_with_custody(
        config: NativeRepositoryConfig,
        custody: bool,
        #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
    ) -> Result<Self, LinuxStorageError> {
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let opening = model_admission::opening(ErrorStage::Configure)?;
        let database_path = validate_config_path(&config, PathIntent::New)?;
        let mut handle_fence = HandleFence::acquire(config.secret_handle()).await?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let writer_lock = WriterLock::acquire(&lock_path(&database_path))?;
        match read_root(config.secret_handle()).await {
            Ok(_) => return Err(error(ErrorKind::CreationConflict, ErrorStage::Configure)),
            Err(value) if value.kind == ErrorKind::SecureStorageMissing => {}
            Err(value) => return Err(value),
        }
        handle_fence.pin_service().await?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let mut root = RootRecord::new_pending(&database_path, config.profile())?;
        if custody {
            root.wrapping_keys = Some(WrappingKeys::generate(&root)?);
        }
        #[cfg(feature = "profile-creation-evidence")]
        let created = if let Some(witness) = witness {
            create_root_inner(config.secret_handle(), &root, Some(witness)).await
        } else {
            create_root(config.secret_handle(), &root).await
        };
        #[cfg(not(feature = "profile-creation-evidence"))]
        let created = create_root(config.secret_handle(), &root).await;
        created.map_err(creation_incomplete)?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        #[cfg(test)]
        custody_tests::crash_cut("root-pending");
        Self::finish_creation(
            config,
            database_path,
            writer_lock,
            handle_fence,
            root,
            false,
            opening,
            #[cfg(feature = "profile-creation-evidence")]
            witness,
        )
        .await
    }

    pub(super) async fn resume_creation(
        config: NativeRepositoryConfig,
    ) -> Result<Self, LinuxStorageError> {
        Self::resume_creation_inner(
            config,
            #[cfg(feature = "profile-creation-evidence")]
            None,
        )
        .await
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) async fn resume_profile_creation(
        config: NativeRepositoryConfig,
        witness: &Witness,
    ) -> Result<Self, LinuxStorageError> {
        Self::resume_creation_inner(config, Some(witness)).await
    }

    async fn resume_creation_inner(
        config: NativeRepositoryConfig,
        #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
    ) -> Result<Self, LinuxStorageError> {
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let opening = model_admission::opening(ErrorStage::Configure)?;
        let database_path = validate_config_path(&config, PathIntent::Resume)?;
        let mut handle_fence = HandleFence::acquire(config.secret_handle()).await?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let writer_lock = WriterLock::acquire(&lock_path(&database_path))?;
        let root = read_root(config.secret_handle()).await?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        handle_fence.pin_service().await?;
        #[cfg(feature = "profile-creation-evidence")]
        {
            check_profile_creation(witness)?;
            if witness.is_some() && root.wrapping_keys.is_none() {
                return Err(error(ErrorKind::CreationConflict, ErrorStage::Configure));
            }
        }
        root.verify_pending(&database_path, config.profile())?;
        Self::finish_creation(
            config,
            database_path,
            writer_lock,
            handle_fence,
            root,
            true,
            opening,
            #[cfg(feature = "profile-creation-evidence")]
            witness,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)] // Preserve custody inputs and carry both allocation leases.
    async fn finish_creation(
        config: NativeRepositoryConfig,
        database_path: PathBuf,
        writer_lock: WriterLock,
        handle_fence: HandleFence,
        mut root: RootRecord,
        allow_existing: bool,
        opening: model_admission::Opening<'static>,
        #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
    ) -> Result<Self, LinuxStorageError> {
        root.verify_pending(&database_path, config.profile())?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        #[cfg(feature = "profile-creation-evidence")]
        let prepared = if let Some(witness) = witness {
            prepare_creation_database_inner(
                &database_path,
                config.profile(),
                &root,
                allow_existing,
                Some(witness),
            )
        } else {
            prepare_creation_database(&database_path, config.profile(), &root, allow_existing)
        };
        #[cfg(not(feature = "profile-creation-evidence"))]
        let prepared =
            prepare_creation_database(&database_path, config.profile(), &root, allow_existing);
        let (connection, database_identity) = prepared.map_err(creation_incomplete)?;
        let history = model_admission::RetainedHistory::new(
            opening.retained,
            HistoryMode::Empty(empty_contract_model(config.profile(), root.anchor)?),
        )?;
        writer_lock.validate()?;
        handle_fence.validate().await.map_err(creation_incomplete)?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        let expected = root.encode()?;
        root.lifecycle = RootLifecycle::Ready;
        // The handle reservation serializes cooperating clients on this bus.
        // Exact pre/post reads additionally detect observed root replacement.
        promote_creation_root(
            RootWriteScope {
                connection: &connection,
                fence: &handle_fence,
                handle: config.secret_handle(),
                profile: config.profile(),
            },
            &expected,
            &root,
            #[cfg(feature = "profile-creation-evidence")]
            witness,
        )
        .await
        .map_err(creation_incomplete)?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        #[cfg(test)]
        custody_tests::crash_cut("root-ready");
        writer_lock.validate().map_err(creation_incomplete)?;
        handle_fence.validate().await.map_err(creation_incomplete)?;
        #[cfg(feature = "profile-creation-evidence")]
        check_profile_creation(witness)?;
        if validate_database_file(&database_path).map_err(creation_incomplete)? != database_identity
        {
            return Err(error(
                ErrorKind::CreationIncomplete,
                ErrorStage::WriterFence,
            ));
        }
        let root_fingerprint = root.fingerprint()?;
        Ok(Self {
            connection,
            writer_lock,
            handle_fence,
            database_path,
            database_identity,
            secret_handle: config.secret_handle(),
            profile: config.profile(),
            anchor_key: std::mem::take(&mut root.anchor_key),
            root_fingerprint,
            anchor: root.anchor,
            recovery_status: RecoveryStatus::Clean,
            history,
            fenced: false,
            #[cfg(feature = "profile-initialization-evidence")]
            initialization: None,
            #[cfg(feature = "profile-open-evidence")]
            opened: None,
        })
    }

    pub(super) async fn open(config: NativeRepositoryConfig) -> Result<Self, LinuxStorageError> {
        Self::open_owned(
            config,
            #[cfg(feature = "profile-initialization-evidence")]
            None,
            #[cfg(feature = "profile-open-evidence")]
            None,
        )
        .await
    }

    #[cfg(feature = "profile-initialization-evidence")]
    pub(super) async fn open_initialization(
        config: NativeRepositoryConfig,
        witness: InitializationWitness,
    ) -> Result<Self, LinuxStorageError> {
        Self::open_owned(
            config,
            Some(witness),
            #[cfg(feature = "profile-open-evidence")]
            None,
        )
        .await
    }

    #[cfg(feature = "profile-open-evidence")]
    pub(super) async fn open_selected(
        config: NativeRepositoryConfig,
        witness: OpenWitness,
    ) -> Result<Self, LinuxStorageError> {
        Self::open_owned(
            config,
            #[cfg(feature = "profile-initialization-evidence")]
            None,
            Some(witness),
        )
        .await
    }

    #[allow(clippy::too_many_lines)] // Keep custody/reconciliation checks in their original order.
    async fn open_owned(
        config: NativeRepositoryConfig,
        #[cfg(feature = "profile-initialization-evidence")] initialization: Option<
            InitializationWitness,
        >,
        #[cfg(feature = "profile-open-evidence")] opened: Option<OpenWitness>,
    ) -> Result<Self, LinuxStorageError> {
        let check = || -> Result<(), LinuxStorageError> {
            #[cfg(feature = "profile-initialization-evidence")]
            check_initialization(initialization.as_ref())?;
            #[cfg(feature = "profile-open-evidence")]
            check_profile_open(opened.as_ref())?;
            Ok(())
        };
        check()?;
        let opening = model_admission::opening(ErrorStage::DatabaseOpen)?;
        let database_path = validate_config_path(&config, PathIntent::Open)?;
        let mut handle_fence = HandleFence::acquire(config.secret_handle()).await?;
        check()?;
        let writer_lock = WriterLock::acquire(&lock_path(&database_path))?;
        let mut root = read_root(config.secret_handle()).await?;
        check()?;
        handle_fence.pin_service().await?;
        check()?;
        root.require_openable()?;
        #[cfg(feature = "profile-open-evidence")]
        require_selected_custody(&root, opened.as_ref())?;
        root.verify_path(&database_path)?;
        let mut connection = open_keyed_connection(&database_path, &root.database_key)?;
        let database_identity = validate_database_file(&database_path)?;
        let pre_migration_metadata = load_metadata(&connection)?;
        validate_reconciliation_candidate(
            &pre_migration_metadata,
            root.anchor,
            config.profile(),
            &root.anchor_key,
        )?;
        check()?;
        migrate_schema(&connection, config.profile(), root.anchor)?;
        validate_schema(&connection, config.profile())?;
        let metadata = load_metadata(&connection)?;
        verify_mac(
            &root.anchor_key,
            config.profile(),
            metadata.current,
            &metadata.current_mac,
        )?;
        let current = load_history(
            &connection,
            config.profile(),
            &root.anchor_key,
            metadata.current,
        )?;
        model_admission::check_history(&current, ErrorStage::DatabaseValidate)?;
        drop(current);
        check()?;
        let witness_context = external_write::WitnessContext::new(
            &root.anchor_key,
            root.path_binding,
            config.profile(),
        )?;
        let mut recovery = external_write::prepare_recovery(
            &connection,
            root.fingerprint()?,
            &witness_context,
            config.secret_handle(),
        )
        .await?;
        check()?;
        if let Some(recovery) = &mut recovery {
            // Compare all key/custody/path/lifecycle material, allowing only the
            // authenticated anchor to advance between the two reads.
            let prior_anchor = root.anchor;
            root.anchor = recovery.root.anchor;
            let expected = root.encode();
            root.anchor = prior_anchor;
            require_exact_root(&recovery.root, expected?.as_slice())?;
            recovery.root.require_openable()?;
            recovery.root.verify_path(&database_path)?;
            #[cfg(feature = "profile-open-evidence")]
            require_selected_custody(&recovery.root, opened.as_ref())?;
            validate_reconciliation_candidate(
                &metadata,
                recovery.root.anchor,
                config.profile(),
                &root.anchor_key,
            )?;
            recovery
                .session
                .validate_qualified(Some(&recovery.qualified))
                .await?;
            check()?;
            handle_fence.validate().await?;
            check()?;
            writer_lock.validate()?;
            if validate_database_file(&database_path)? != database_identity {
                return Err(error(ErrorKind::AnchorMismatch, ErrorStage::WriterFence));
            }
            std::mem::swap(&mut root, &mut recovery.root);
        }
        let (anchor, recovery_status) = reconcile_open_admitted(
            &mut connection,
            &ReconciliationInput {
                metadata: &metadata,
                observed_root: root.fingerprint()?,
                external: root.anchor,
                profile: config.profile(),
                anchor_key: &root.anchor_key,
                repository: root.path_binding,
            },
            recovery.as_ref().map(|value| &value.resolution),
        )?;
        let history = model_admission::RetainedHistory::new(
            opening.retained,
            load_history(&connection, config.profile(), &root.anchor_key, anchor)?,
        )?;
        if let HistoryMode::Structured(model) = &history.value
            && history_totals(&connection, "structured_commits")?.0 != 0
        {
            check()?;
            compact_legacy_structured_history(
                &mut connection,
                config.profile(),
                &root.anchor_key,
                anchor,
                model,
            )?;
        }

        handle_fence.validate().await?;
        check()?;
        confirm_root(config.secret_handle(), &root.encode()?).await?;
        check()?;
        handle_fence.validate().await?;
        check()?;
        writer_lock.validate()?;
        if validate_database_file(&database_path)? != database_identity {
            return Err(error(ErrorKind::AnchorMismatch, ErrorStage::WriterFence));
        }
        let root_fingerprint = root.fingerprint()?;
        Ok(Self {
            connection,
            writer_lock,
            handle_fence,
            database_path,
            database_identity,
            secret_handle: config.secret_handle(),
            profile: config.profile(),
            anchor_key: std::mem::take(&mut root.anchor_key),
            root_fingerprint,
            anchor,
            recovery_status,
            history,
            fenced: false,
            #[cfg(feature = "profile-initialization-evidence")]
            initialization,
            #[cfg(feature = "profile-open-evidence")]
            opened,
        })
    }

    pub(super) const fn anchor(&self) -> EvidenceAnchor {
        self.anchor
    }

    pub(super) const fn recovery_status(&self) -> RecoveryStatus {
        self.recovery_status
    }

    pub(super) fn contract_model(&self) -> Result<&RepositoryContractModel, LinuxStorageError> {
        self.ensure_usable(ErrorStage::Read)?;
        match &self.history.value {
            HistoryMode::Empty(model) | HistoryMode::Structured(model) => Ok(model),
            HistoryMode::Opaque => Err(error(ErrorKind::RepositoryModeConflict, ErrorStage::Read)),
        }
    }

    async fn read_current_root(
        &mut self,
        expected: EvidenceAnchor,
    ) -> Result<RootRecord, LinuxStorageError> {
        let result = async {
            self.ensure_usable(ErrorStage::Read)?;
            if expected != self.anchor {
                return Err(error(ErrorKind::GenerationConflict, ErrorStage::Read));
            }
            self.handle_fence.validate().await?;
            self.ensure_usable(ErrorStage::Read)?;
            let root = read_root(self.secret_handle).await?;
            if root.fingerprint()? != self.root_fingerprint {
                return Err(error(
                    ErrorKind::AnchorMismatch,
                    ErrorStage::AnchorReconcile,
                ));
            }
            self.handle_fence.validate().await?;
            self.ensure_usable(ErrorStage::Read)?;
            Ok(root)
        }
        .await;
        if let Err(value) = &result
            && !matches!(
                value.kind,
                ErrorKind::SecureStorageLocked
                    | ErrorKind::SecretServiceUnavailable
                    | ErrorKind::GenerationConflict
            )
        {
            self.fenced = true;
        }
        result
    }

    pub(super) async fn verify_secure_state(
        &mut self,
        expected: EvidenceAnchor,
    ) -> Result<(), LinuxStorageError> {
        let _root = self.read_current_root(expected).await?;
        Ok(())
    }

    pub(super) async fn with_endpoint_wrapping_keys<T>(
        &mut self,
        expected: EvidenceAnchor,
        operation: impl FnOnce(&RepositoryContractModel, [&[u8; 32]; 3]) -> T,
    ) -> Result<T, LinuxStorageError> {
        let root = self.read_current_root(expected).await?;
        let keys = root.wrapping_keys.as_ref().ok_or_else(|| {
            error(
                ErrorKind::EndpointCustodyMissing,
                ErrorStage::SecretServiceRead,
            )
        })?;
        let result = operation(self.contract_model()?, [&keys.0[0], &keys.0[1], &keys.0[2]]);
        drop(root);
        self.verify_secure_state(expected).await?;
        Ok(result)
    }

    pub(super) async fn commit(
        &mut self,
        expected: EvidenceAnchor,
        sealed_state: &SealedState,
    ) -> Result<EvidenceCommit, LinuxStorageError> {
        self.ensure_usable(ErrorStage::Commit)?;
        if expected != self.anchor {
            return Err(error(ErrorKind::GenerationConflict, ErrorStage::Commit));
        }
        if sealed_state.as_bytes().is_empty() {
            return Err(error(ErrorKind::InvalidSealedState, ErrorStage::Commit));
        }
        if matches!(self.history.value, HistoryMode::Structured(_)) {
            return Err(error(ErrorKind::RepositoryModeConflict, ErrorStage::Commit));
        }

        let _working = model_admission::working(ErrorStage::Commit)?;
        let next_value = expected
            .generation()
            .get()
            .checked_add(1)
            .filter(|value| *value <= MAX_SQLITE_GENERATION)
            .ok_or_else(|| error(ErrorKind::GenerationExhausted, ErrorStage::Commit))?;
        let next_generation = StoreGeneration::new(next_value)
            .map_err(|_| error(ErrorKind::GenerationExhausted, ErrorStage::Commit))?;
        let next_tip = advance_tip(
            &self.anchor_key,
            expected,
            next_generation,
            sealed_state.as_bytes(),
        )?;
        let next_anchor = EvidenceAnchor::new(next_generation, expected.writer_epoch(), next_tip);
        let old_mac = anchor_mac(&self.anchor_key, self.profile, expected)?;
        let new_mac = anchor_mac(&self.anchor_key, self.profile, next_anchor)?;
        let mut next_root = self.read_current_root(expected).await?;
        let old_root = next_root.encode()?;
        next_root.anchor = next_anchor;

        self.ensure_usable(ErrorStage::Commit)?;
        stage_opaque_commit(
            &mut self.connection,
            self.profile,
            &self.anchor_key,
            expected,
            next_anchor,
            old_mac,
            new_mac,
            sealed_state,
        )?;

        // Cancellation after the SQL stage must leave this instance fenced too.
        self.fenced = true;
        #[cfg(test)]
        custody_tests::crash_cut("commit-staged");
        if self
            .write_current_root(&old_root, &next_root)
            .await
            .is_err()
            || self.handle_fence.validate().await.is_err()
        {
            return Err(error(
                ErrorKind::AmbiguousCommit,
                ErrorStage::SecretServiceWrite,
            ));
        }
        #[cfg(test)]
        custody_tests::crash_cut("root-advanced");
        #[cfg(test)]
        post_anchor_tests::after_anchor_advance(self.secret_handle);
        #[cfg(feature = "profile-initialization-evidence")]
        check_initialization(self.initialization.as_ref())?;
        #[cfg(feature = "profile-open-evidence")]
        check_profile_open(self.opened.as_ref())?;
        if finalize_pending(&mut self.connection, next_anchor).is_err() {
            self.fenced = true;
            return Err(error(
                ErrorKind::AmbiguousCommit,
                ErrorStage::AnchorReconcile,
            ));
        }
        #[cfg(test)]
        custody_tests::crash_cut("commit-finalized");
        self.anchor = next_anchor;
        self.root_fingerprint = next_root.fingerprint()?;
        self.fenced = false;
        self.recovery_status = RecoveryStatus::Clean;
        self.history.value = HistoryMode::Opaque;
        Ok(EvidenceCommit::new(next_anchor))
    }

    pub(super) async fn commit_transaction(
        &mut self,
        expected: EvidenceAnchor,
        transaction: RepositoryTransaction,
    ) -> Result<StructuredEvidenceCommit, LinuxStorageError> {
        self.ensure_usable(ErrorStage::Commit)?;
        if expected != self.anchor {
            return Err(error(ErrorKind::GenerationConflict, ErrorStage::Commit));
        }
        if transaction.expected_anchor() != expected.as_store_anchor() {
            return Err(error(ErrorKind::GenerationConflict, ErrorStage::Commit));
        }
        let _working = model_admission::working(ErrorStage::Commit)?;
        // Move the owned input after the guard so cancellation drops it first.
        let input = transaction;
        // Validate the exact canonical tip and bounds without collecting bytes
        // that this snapshot-based commit will never persist.
        input
            .check_backing_limit_v1(MAX_NATIVE_TRANSACTION_BACKING_BYTES)
            .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
        validate_transaction_v1(self.profile, &input)
            .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
        let current_model = match &self.history.value {
            HistoryMode::Empty(model) | HistoryMode::Structured(model) => model,
            HistoryMode::Opaque => {
                return Err(error(ErrorKind::RepositoryModeConflict, ErrorStage::Commit));
            }
        };
        let (staged_model, contract_commit) = current_model
            .stage_transaction_with_backing_limits(
                input,
                MAX_NATIVE_MODEL_CLONE_BYTES,
                MAX_NATIVE_STAGING_BACKING_BYTES,
            )
            .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
        let original_backing = current_model
            .clone_backing_bound_v1()
            .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
        let encoding_limit = MAX_NATIVE_SNAPSHOT_WORKING_BYTES
            .checked_sub(original_backing)
            .ok_or_else(|| error(ErrorKind::StorageCapacityExceeded, ErrorStage::Commit))?;
        let snapshot = encode_snapshot_v1_with_backing_limit(&staged_model, encoding_limit)
            .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
        let next_anchor = evidence_anchor(contract_commit.anchor());
        if next_anchor.generation().get() > MAX_SQLITE_GENERATION {
            return Err(error(ErrorKind::GenerationExhausted, ErrorStage::Commit));
        }
        let old_mac = anchor_mac(&self.anchor_key, self.profile, expected)?;
        let new_mac = anchor_mac(&self.anchor_key, self.profile, next_anchor)?;
        let mut next_root = self.read_current_root(expected).await?;
        let old_root = next_root.encode()?;
        next_root.anchor = next_anchor;
        self.ensure_usable(ErrorStage::Commit)?;
        stage_structured_snapshot(
            &mut self.connection,
            self.profile,
            &self.anchor_key,
            expected,
            next_anchor,
            old_mac,
            new_mac,
            snapshot.as_bytes(),
        )?;
        // SQL now owns the staged bytes. Keep only the candidate across the
        // root-write/finalization awaits; the original model remains unchanged.
        drop(snapshot);

        self.fenced = true;
        #[cfg(test)]
        custody_tests::crash_cut("commit-staged");
        if self
            .write_current_root(&old_root, &next_root)
            .await
            .is_err()
            || self.handle_fence.validate().await.is_err()
        {
            return Err(error(
                ErrorKind::AmbiguousCommit,
                ErrorStage::SecretServiceWrite,
            ));
        }
        #[cfg(test)]
        custody_tests::crash_cut("root-advanced");
        #[cfg(test)]
        post_anchor_tests::after_anchor_advance(self.secret_handle);
        #[cfg(feature = "profile-initialization-evidence")]
        check_initialization(self.initialization.as_ref())?;
        #[cfg(feature = "profile-open-evidence")]
        check_profile_open(self.opened.as_ref())?;
        if finalize_pending(&mut self.connection, next_anchor).is_err() {
            self.fenced = true;
            return Err(error(
                ErrorKind::AmbiguousCommit,
                ErrorStage::AnchorReconcile,
            ));
        }
        #[cfg(test)]
        custody_tests::crash_cut("commit-finalized");
        self.anchor = next_anchor;
        self.root_fingerprint = next_root.fingerprint()?;
        self.fenced = false;
        self.recovery_status = RecoveryStatus::Clean;
        self.history.value = HistoryMode::Structured(staged_model);
        Ok(StructuredEvidenceCommit::new(
            EvidenceCommit::new(next_anchor),
            contract_commit,
        ))
    }

    pub(super) fn read_sealed(
        &self,
        generation: StoreGeneration,
    ) -> Result<Option<SealedState>, LinuxStorageError> {
        self.ensure_usable(ErrorStage::Read)?;
        sql_input::read_sealed(&self.connection, generation)
    }

    fn ensure_usable(&self, stage: ErrorStage) -> Result<(), LinuxStorageError> {
        #[cfg(feature = "profile-initialization-evidence")]
        check_initialization(self.initialization.as_ref())?;
        #[cfg(feature = "profile-open-evidence")]
        check_profile_open(self.opened.as_ref())?;
        if self.fenced {
            return Err(error(ErrorKind::RepositoryFenced, stage));
        }
        self.history.check(stage)?;
        self.writer_lock.validate()?;
        let current = validate_database_file(&self.database_path)?;
        if current != self.database_identity {
            return Err(error(ErrorKind::AnchorMismatch, stage));
        }
        Ok(())
    }

    async fn write_current_root(
        &self,
        expected: &[u8],
        next: &RootRecord,
    ) -> Result<(), LinuxStorageError> {
        let scope = RootWriteScope {
            connection: &self.connection,
            fence: &self.handle_fence,
            handle: self.secret_handle,
            profile: self.profile,
        };
        #[cfg(feature = "profile-open-evidence")]
        if let Some(witness) = &self.opened {
            return write_root_exact_inner(
                scope,
                expected,
                next,
                #[cfg(feature = "profile-creation-evidence")]
                None,
                #[cfg(feature = "profile-initialization-evidence")]
                self.initialization.as_ref(),
                Some(witness),
            )
            .await;
        }
        #[cfg(feature = "profile-initialization-evidence")]
        if let Some(witness) = &self.initialization {
            return write_root_exact_inner(
                scope,
                expected,
                next,
                None,
                Some(witness),
                #[cfg(feature = "profile-open-evidence")]
                None,
            )
            .await;
        }
        write_root_exact(scope, expected, next).await
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

struct WriterLock {
    file: Flock<File>,
    path: PathBuf,
    identity: FileIdentity,
}

impl WriterLock {
    fn acquire(path: &Path) -> Result<Self, LinuxStorageError> {
        let file = open_private_lock_file(path)?;
        let identity = file_identity(
            &file
                .metadata()
                .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?,
        );
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(file) => Ok(Self {
                file,
                path: path.to_path_buf(),
                identity,
            }),
            Err((_file, Errno::EWOULDBLOCK)) => {
                Err(error(ErrorKind::ConcurrentWriter, ErrorStage::WriterFence))
            }
            Err((_file, _)) => Err(error(
                ErrorKind::InvalidConfiguration,
                ErrorStage::WriterFence,
            )),
        }
    }

    fn validate(&self) -> Result<(), LinuxStorageError> {
        let descriptor = self
            .file
            .metadata()
            .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?;
        let path = fs::symlink_metadata(&self.path)
            .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?;
        if !private_regular_file(&descriptor)
            || !private_regular_file(&path)
            || file_identity(&descriptor) != self.identity
            || file_identity(&path) != self.identity
        {
            return Err(error(
                ErrorKind::InvalidConfiguration,
                ErrorStage::WriterFence,
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RootLifecycle {
    Legacy,
    Creating,
    Ready,
}

struct RootRecord {
    database_key: Zeroizing<[u8; 32]>,
    anchor_key: Zeroizing<[u8; 32]>,
    path_binding: [u8; 32],
    anchor: EvidenceAnchor,
    lifecycle: RootLifecycle,
    wrapping_keys: Option<WrappingKeys>,
}

struct WrappingKeys(Zeroizing<[[u8; 32]; 3]>);

impl WrappingKeys {
    fn generate(root: &RootRecord) -> Result<Self, LinuxStorageError> {
        let mut keys = Zeroizing::new([[0; 32]; 3]);
        for key in keys.iter_mut() {
            *key = random_nonzero(ErrorStage::Configure)?;
        }
        let result = Self(keys);
        result
            .validate(&root.database_key, &root.anchor_key)
            .map_err(|_| error(ErrorKind::EntropyUnavailable, ErrorStage::Configure))?;
        Ok(result)
    }

    fn validate(&self, database: &[u8; 32], anchor: &[u8; 32]) -> Result<(), LinuxStorageError> {
        for (index, key) in self.0.iter().enumerate() {
            if *key == [0; 32] || key == database || key == anchor || self.0[..index].contains(key)
            {
                return Err(error(
                    ErrorKind::SecureStorageCorrupt,
                    ErrorStage::SecretServiceRead,
                ));
            }
        }
        Ok(())
    }
}

impl RootRecord {
    fn fingerprint(&self) -> Result<[u8; 32], LinuxStorageError> {
        let mut hash = Sha256::new();
        hash.update(b"wobbegong/linux-root-observation/v1\0");
        hash.update(self.encode()?.as_slice());
        Ok(hash.finalize().into())
    }

    fn new_pending(path: &Path, profile: RepositoryProfile) -> Result<Self, LinuxStorageError> {
        let database_key = Zeroizing::new(random_nonzero(ErrorStage::Configure)?);
        let anchor_key = Zeroizing::new(random_nonzero(ErrorStage::Configure)?);
        if database_key == anchor_key {
            return Err(error(ErrorKind::EntropyUnavailable, ErrorStage::Configure));
        }
        let writer_epoch =
            WriterEpoch::from_opaque_bytes(random_nonzero(ErrorStage::Configure)?)
                .map_err(|_| error(ErrorKind::EntropyUnavailable, ErrorStage::Configure))?;
        let generation = StoreGeneration::new(INITIAL_GENERATION)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::Configure))?;
        let tip = initial_tip(&anchor_key, profile, writer_epoch)?;
        let path_binding = path_binding(&anchor_key, path)?;
        Ok(Self {
            database_key,
            anchor_key,
            path_binding,
            anchor: EvidenceAnchor::new(generation, writer_epoch, tip),
            lifecycle: RootLifecycle::Creating,
            wrapping_keys: None,
        })
    }

    fn require_openable(&self) -> Result<(), LinuxStorageError> {
        if self.lifecycle == RootLifecycle::Creating {
            return Err(error(
                ErrorKind::CreationIncomplete,
                ErrorStage::AnchorReconcile,
            ));
        }
        Ok(())
    }

    fn verify_pending(
        &self,
        path: &Path,
        profile: RepositoryProfile,
    ) -> Result<(), LinuxStorageError> {
        if self.lifecycle != RootLifecycle::Creating {
            return Err(error(
                ErrorKind::CreationConflict,
                ErrorStage::AnchorReconcile,
            ));
        }
        self.verify_path(path)?;
        if self.anchor.generation().get() != INITIAL_GENERATION
            || self.anchor.tip()
                != initial_tip(&self.anchor_key, profile, self.anchor.writer_epoch())?
        {
            return Err(error(
                ErrorKind::AnchorMismatch,
                ErrorStage::AnchorReconcile,
            ));
        }
        Ok(())
    }

    fn encode(&self) -> Result<Zeroizing<Vec<u8>>, LinuxStorageError> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(CUSTODY_ROOT_SECRET_BYTES));
        bytes.extend_from_slice(if self.wrapping_keys.is_some() {
            if self.lifecycle == RootLifecycle::Legacy {
                return Err(error(
                    ErrorKind::SecureStorageCorrupt,
                    ErrorStage::SecretServiceWrite,
                ));
            }
            CUSTODY_ROOT_MAGIC
        } else if self.lifecycle == RootLifecycle::Legacy {
            ROOT_MAGIC
        } else {
            CREATION_ROOT_MAGIC
        });
        bytes.extend_from_slice(self.database_key.as_slice());
        bytes.extend_from_slice(self.anchor_key.as_slice());
        bytes.extend_from_slice(&self.path_binding);
        bytes.extend_from_slice(&self.anchor.generation().get().to_be_bytes());
        bytes.extend_from_slice(&self.anchor.writer_epoch().as_bytes());
        bytes.extend_from_slice(&self.anchor.tip().as_bytes());
        if bytes.len() != ROOT_SECRET_BYTES {
            return Err(error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceWrite,
            ));
        }
        match self.lifecycle {
            RootLifecycle::Legacy => {}
            RootLifecycle::Creating => bytes.push(0),
            RootLifecycle::Ready => bytes.push(1),
        }
        if let Some(keys) = &self.wrapping_keys {
            keys.validate(&self.database_key, &self.anchor_key)?;
            for key in keys.0.iter() {
                bytes.extend_from_slice(key);
            }
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self, LinuxStorageError> {
        let invalid = || {
            error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceRead,
            )
        };
        let has_custody =
            bytes.len() == CUSTODY_ROOT_SECRET_BYTES && &bytes[..8] == CUSTODY_ROOT_MAGIC;
        let lifecycle = match bytes.len() {
            ROOT_SECRET_BYTES if &bytes[..8] == ROOT_MAGIC => RootLifecycle::Legacy,
            CREATION_ROOT_SECRET_BYTES if &bytes[..8] == CREATION_ROOT_MAGIC => match bytes[160] {
                0 => RootLifecycle::Creating,
                1 => RootLifecycle::Ready,
                _ => return Err(invalid()),
            },
            CUSTODY_ROOT_SECRET_BYTES if has_custody => match bytes[160] {
                0 => RootLifecycle::Creating,
                1 => RootLifecycle::Ready,
                _ => return Err(invalid()),
            },
            _ => return Err(invalid()),
        };
        let database_key = array::<32>(&bytes[8..40], ErrorStage::SecretServiceRead)?;
        let anchor_key = array::<32>(&bytes[40..72], ErrorStage::SecretServiceRead)?;
        let path_binding = array::<32>(&bytes[72..104], ErrorStage::SecretServiceRead)?;
        if database_key == [0; 32] || anchor_key == [0; 32] || path_binding == [0; 32] {
            return Err(error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceRead,
            ));
        }
        let generation =
            u64::from_be_bytes(array::<8>(&bytes[104..112], ErrorStage::SecretServiceRead)?);
        let generation = StoreGeneration::new(generation).map_err(|_| {
            error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceRead,
            )
        })?;
        if lifecycle != RootLifecycle::Legacy && database_key == anchor_key
            || lifecycle == RootLifecycle::Creating && generation.get() != INITIAL_GENERATION
        {
            return Err(invalid());
        }
        let writer_epoch = WriterEpoch::from_opaque_bytes(array::<16>(
            &bytes[112..128],
            ErrorStage::SecretServiceRead,
        )?)
        .map_err(|_| {
            error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceRead,
            )
        })?;
        let tip = AuthenticatedStoreTip::from_opaque_bytes(array::<32>(
            &bytes[128..160],
            ErrorStage::SecretServiceRead,
        )?)
        .map_err(|_| {
            error(
                ErrorKind::SecureStorageCorrupt,
                ErrorStage::SecretServiceRead,
            )
        })?;
        let wrapping_keys = if has_custody {
            let mut keys = Zeroizing::new([[0; 32]; 3]);
            for (key, encoded) in keys.iter_mut().zip(bytes[161..].as_chunks::<32>().0) {
                key.copy_from_slice(encoded);
            }
            let result = WrappingKeys(keys);
            result.validate(&database_key, &anchor_key)?;
            Some(result)
        } else {
            None
        };
        Ok(Self {
            database_key: Zeroizing::new(database_key),
            anchor_key: Zeroizing::new(anchor_key),
            path_binding,
            anchor: EvidenceAnchor::new(generation, writer_epoch, tip),
            lifecycle,
            wrapping_keys,
        })
    }

    fn verify_path(&self, path: &Path) -> Result<(), LinuxStorageError> {
        if path_binding(&self.anchor_key, path)? != self.path_binding {
            return Err(error(
                ErrorKind::AnchorMismatch,
                ErrorStage::AnchorReconcile,
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Eq, PartialEq)]
struct DatabaseMetadata {
    profile: RepositoryProfile,
    phase: i64,
    current: EvidenceAnchor,
    current_mac: [u8; 32],
    prior: Option<(EvidenceAnchor, [u8; 32])>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PathIntent {
    New,
    Open,
    Resume,
}

fn validate_config_path(
    config: &NativeRepositoryConfig,
    intent: PathIntent,
) -> Result<PathBuf, LinuxStorageError> {
    let input = config.database_path();
    let parent = input
        .parent()
        .ok_or_else(|| error(ErrorKind::InvalidConfiguration, ErrorStage::Configure))?;
    let canonical_parent = parent
        .canonicalize()
        .map_err(|error_value| map_io(&error_value, ErrorStage::Configure))?;
    if canonical_parent != parent {
        return Err(error(
            ErrorKind::InvalidConfiguration,
            ErrorStage::Configure,
        ));
    }
    let parent_metadata = fs::symlink_metadata(&canonical_parent)
        .map_err(|error_value| map_io(&error_value, ErrorStage::Configure))?;
    if !parent_metadata.is_dir() || parent_metadata.permissions().mode() & 0o077 != 0 {
        return Err(error(
            ErrorKind::InvalidConfiguration,
            ErrorStage::Configure,
        ));
    }
    let file_name = input
        .file_name()
        .ok_or_else(|| error(ErrorKind::InvalidConfiguration, ErrorStage::Configure))?;
    let resolved = canonical_parent.join(file_name);
    match fs::symlink_metadata(&resolved) {
        Ok(_) if intent == PathIntent::New => {
            Err(error(ErrorKind::CreationConflict, ErrorStage::Configure))
        }
        Ok(metadata) if !private_regular_file(&metadata) => Err(error(
            ErrorKind::InvalidConfiguration,
            ErrorStage::Configure,
        )),
        Ok(_) => Ok(resolved),
        Err(error_value)
            if intent != PathIntent::Open && error_value.kind() == io::ErrorKind::NotFound =>
        {
            Ok(resolved)
        }
        Err(error_value) => Err(map_io(&error_value, ErrorStage::Configure)),
    }
}

fn lock_path(database_path: &Path) -> PathBuf {
    let mut value = database_path.as_os_str().to_os_string();
    value.push(".lock");
    PathBuf::from(value)
}

fn open_private_lock_file(path: &Path) -> Result<File, LinuxStorageError> {
    let file = match OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error_value) if error_value.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)
                .map_err(|nested| map_io(&nested, ErrorStage::WriterFence))?;
            if !private_regular_file(&metadata) {
                return Err(error(
                    ErrorKind::InvalidConfiguration,
                    ErrorStage::WriterFence,
                ));
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(path)
                .map_err(|nested| map_io(&nested, ErrorStage::WriterFence))?
        }
        Err(error_value) => return Err(map_io(&error_value, ErrorStage::WriterFence)),
    };
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?;
    let descriptor = file
        .metadata()
        .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?;
    let current = fs::symlink_metadata(path)
        .map_err(|error_value| map_io(&error_value, ErrorStage::WriterFence))?;
    if !private_regular_file(&descriptor)
        || !private_regular_file(&current)
        || file_identity(&descriptor) != file_identity(&current)
    {
        return Err(error(
            ErrorKind::InvalidConfiguration,
            ErrorStage::WriterFence,
        ));
    }
    Ok(file)
}

fn private_regular_file(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_file()
        && !metadata.file_type().is_symlink()
        && metadata.permissions().mode().trailing_zeros() >= 6
        && metadata.nlink() == 1
}

fn file_identity(metadata: &fs::Metadata) -> FileIdentity {
    FileIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
    }
}

fn validate_database_file(path: &Path) -> Result<FileIdentity, LinuxStorageError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error_value| map_io(&error_value, ErrorStage::DatabaseValidate))?;
    if !private_regular_file(&metadata) {
        return Err(error(
            ErrorKind::InvalidConfiguration,
            ErrorStage::DatabaseValidate,
        ));
    }
    Ok(file_identity(&metadata))
}

fn open_keyed_connection(
    path: &Path,
    database_key: &[u8; 32],
) -> Result<Connection, LinuxStorageError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let identity = validate_database_file(path)?;
    let connection = Connection::open_with_flags(path, flags)
        .map_err(|_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen))?;
    if validate_database_file(path)? != identity {
        return Err(error(ErrorKind::RepositoryFenced, ErrorStage::DatabaseOpen));
    }
    apply_database_key(&connection, database_key)?;
    let cipher_version = connection
        .pragma_query_value(None, "cipher_version", |row| {
            Ok(matches!(row.get_ref(0)?, rusqlite::types::ValueRef::Text(value) if std::str::from_utf8(value).is_ok_and(|text| text.starts_with('4'))))
        })
        .map_err(|_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen))?;
    if !cipher_version {
        return Err(error(
            ErrorKind::SqlCipherUnavailable,
            ErrorStage::DatabaseOpen,
        ));
    }
    connection
        .query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        })
        .map_err(|_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen))?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseOpen))?;
    for (pragma, value) in [
        ("cipher_memory_security", "ON"),
        ("foreign_keys", "ON"),
        ("secure_delete", "ON"),
        ("synchronous", "FULL"),
        ("temp_store", "MEMORY"),
        ("trusted_schema", "OFF"),
    ] {
        connection
            .pragma_update(None, pragma, value)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseOpen))?;
    }
    let journal_mode = connection
        .pragma_query_value(None, "journal_mode", |row| {
            Ok(matches!(
                row.get_ref(0)?,
                rusqlite::types::ValueRef::Text(b"delete")
            ))
        })
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseOpen))?;
    if !journal_mode {
        return Err(error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseOpen));
    }
    Ok(connection)
}

// Reserve a missing path atomically. SQLite is never given OPEN_CREATE and we
// never chmod, truncate or reinitialize a path that already existed.
fn reserve_database(path: &Path) -> Result<File, LinuxStorageError> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
        .map_err(|value| map_io(&value, ErrorStage::DatabaseOpen))
}

fn prepare_creation_database(
    path: &Path,
    profile: RepositoryProfile,
    root: &RootRecord,
    allow_existing: bool,
) -> Result<(Connection, FileIdentity), LinuxStorageError> {
    prepare_creation_database_inner(
        path,
        profile,
        root,
        allow_existing,
        #[cfg(feature = "profile-creation-evidence")]
        None,
    )
}

fn prepare_creation_database_inner(
    path: &Path,
    profile: RepositoryProfile,
    root: &RootRecord,
    allow_existing: bool,
    #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
) -> Result<(Connection, FileIdentity), LinuxStorageError> {
    root.verify_pending(path, profile)?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    let (file, fresh) = match fs::symlink_metadata(path) {
        Err(value) if value.kind() == io::ErrorKind::NotFound => {
            #[cfg(feature = "profile-creation-evidence")]
            if let Some(witness) = witness {
                witness.check_file_intent(true)?;
            }
            (reserve_database(path)?, true)
        }
        Ok(metadata) if allow_existing && private_regular_file(&metadata) => {
            #[cfg(feature = "profile-creation-evidence")]
            if let Some(witness) = witness {
                witness.check_file_intent(false)?;
            }
            (
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(nix::libc::O_NOFOLLOW)
                    .open(path)
                    .map_err(|value| map_io(&value, ErrorStage::DatabaseOpen))?,
                false,
            )
        }
        _ => return Err(error(ErrorKind::CreationConflict, ErrorStage::DatabaseOpen)),
    };
    let metadata = file
        .metadata()
        .map_err(|value| map_io(&value, ErrorStage::DatabaseOpen))?;
    #[cfg(test)]
    if fresh {
        custody_tests::crash_cut("database-reserved");
    }
    let identity = file_identity(&metadata);
    if !private_regular_file(&metadata) || validate_database_file(path)? != identity {
        return Err(error(ErrorKind::RepositoryFenced, ErrorStage::DatabaseOpen));
    }
    let connection = open_keyed_connection(path, &root.database_key)?;
    if validate_database_file(path)? != identity {
        return Err(error(ErrorKind::RepositoryFenced, ErrorStage::DatabaseOpen));
    }
    if fresh {
        initialize_schema(&connection, profile, root)?;
        #[cfg(test)]
        custody_tests::crash_cut("database-initialized");
    }
    validate_pristine_creation(&connection, profile, root)?;
    file.sync_all()
        .map_err(|value| map_io(&value, ErrorStage::DatabaseValidate))?;
    let parent = path
        .parent()
        .ok_or_else(|| error(ErrorKind::InvalidConfiguration, ErrorStage::Configure))?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|value| map_io(&value, ErrorStage::DatabaseValidate))?;
    #[cfg(feature = "profile-creation-evidence")]
    if let Some(witness) = witness {
        if fresh {
            witness.bind_created(&file)?;
        } else {
            witness.confirm_existing(&file)?;
        }
    }
    Ok((connection, identity))
}

fn validate_pristine_creation(
    connection: &Connection,
    profile: RepositoryProfile,
    root: &RootRecord,
) -> Result<(), LinuxStorageError> {
    validate_schema(connection, profile)?;
    let metadata = load_metadata(connection)?;
    if root.lifecycle != RootLifecycle::Creating
        || root.anchor.generation().get() != INITIAL_GENERATION
        || root.anchor.tip() != initial_tip(&root.anchor_key, profile, root.anchor.writer_epoch())?
        || metadata.current != root.anchor
        || metadata.phase != 0
        || metadata.prior.is_some()
    {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    verify_mac(
        &root.anchor_key,
        profile,
        metadata.current,
        &metadata.current_mac,
    )?;
    let unexpected: bool = connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type != 'table' OR name NOT IN
           ('repository_metadata', 'sealed_commits', 'structured_commits', 'structured_snapshots', 'external_write'))
         OR EXISTS(SELECT 1 FROM sealed_commits)
         OR EXISTS(SELECT 1 FROM structured_commits)
         OR EXISTS(SELECT 1 FROM structured_snapshots)
         OR EXISTS(SELECT 1 FROM external_write)
         OR (SELECT count(*) FROM repository_metadata) != 1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if unexpected {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    // Names and empty rows are insufficient: an altered same-name table must
    // not weaken constraints when a pending store is promoted.
    for definition in CREATION_TABLES_SQL
        .split(';')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .chain(std::iter::once(
            external_write::TABLE_SQL.trim_end_matches(';'),
        ))
    {
        let exact: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND sql = ?1)",
                [definition],
                |row| row.get(0),
            )
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
        if !exact {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
    }
    Ok(())
}

const fn creation_incomplete(value: LinuxStorageError) -> LinuxStorageError {
    error(ErrorKind::CreationIncomplete, value.stage)
}

fn apply_database_key(
    connection: &Connection,
    database_key: &[u8; 32],
) -> Result<(), LinuxStorageError> {
    sql_input::configure(connection)?;
    let mut statement = Zeroizing::new(String::from("PRAGMA key = \"x'"));
    for byte in database_key {
        use std::fmt::Write as _;
        write!(statement, "{byte:02x}")
            .map_err(|_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen))?;
    }
    statement.push_str("'\"; PRAGMA cipher_compatibility = 4;");
    connection
        .execute_batch(&statement)
        .map_err(|_| error(ErrorKind::SqlCipherUnavailable, ErrorStage::DatabaseOpen))
}

// Internal schema-v5 creation definitions. Their exact SQLite-retained SQL is
// also the pending-creation validation contract (not an interoperability wire).
const CREATION_TABLES_SQL: &str = "CREATE TABLE repository_metadata (
               singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
               schema_version INTEGER NOT NULL,
               wire_profile INTEGER NOT NULL,
               generation INTEGER NOT NULL CHECK (generation > 0),
               writer_epoch BLOB NOT NULL CHECK (length(writer_epoch) = 16),
               tip BLOB NOT NULL CHECK (length(tip) = 32),
               anchor_mac BLOB NOT NULL CHECK (length(anchor_mac) = 32),
               phase INTEGER NOT NULL CHECK (phase IN (0, 1)),
               prior_generation INTEGER,
               prior_writer_epoch BLOB,
               prior_tip BLOB,
               prior_anchor_mac BLOB
             ) STRICT;
             CREATE TABLE sealed_commits (
               generation INTEGER PRIMARY KEY CHECK (generation > 1),
               sealed_state BLOB NOT NULL CHECK (
                 length(sealed_state) > 0 AND length(sealed_state) <= 1048576
               )
             ) STRICT;
             CREATE TABLE structured_commits (
               generation INTEGER PRIMARY KEY CHECK (generation > 1),
               transaction_bytes BLOB NOT NULL CHECK (
                 length(transaction_bytes) > 0 AND
                 length(transaction_bytes) <= 8388608
               )
             ) STRICT;
             CREATE TABLE structured_snapshots (
               generation INTEGER PRIMARY KEY CHECK (generation > 1),
               snapshot_bytes BLOB NOT NULL CHECK (
                 length(snapshot_bytes) > 0 AND
                 length(snapshot_bytes) <= 67108864
               ),
               snapshot_mac BLOB NOT NULL CHECK (length(snapshot_mac) = 32)
             ) STRICT;";

fn initialize_schema(
    connection: &Connection,
    profile: RepositoryProfile,
    root: &RootRecord,
) -> Result<(), LinuxStorageError> {
    let transaction =
        rusqlite::Transaction::new_unchecked(connection, TransactionBehavior::Immediate)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    transaction
        .execute_batch(CREATION_TABLES_SQL)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    transaction
        .execute_batch(external_write::TABLE_SQL)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    transaction
        .pragma_update(None, "user_version", DATABASE_SCHEMA_VERSION)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let mac = anchor_mac(&root.anchor_key, profile, root.anchor)?;
    let insert = transaction.execute(
        "INSERT INTO repository_metadata (
           singleton, schema_version, wire_profile, generation, writer_epoch,
           tip, anchor_mac, phase
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, 0)",
        params![
            i64::from(profile.schema_version()),
            i64::from(profile.wire_profile()),
            to_sql_generation(root.anchor.generation())?,
            root.anchor.writer_epoch().as_bytes().as_slice(),
            root.anchor.tip().as_bytes().as_slice(),
            mac.as_slice(),
        ],
    );
    if let Ok(1) = insert {
        transaction
            .commit()
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))
    } else {
        Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ))
    }
}

fn validate_schema(
    connection: &Connection,
    profile: RepositoryProfile,
) -> Result<(), LinuxStorageError> {
    let user_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if user_version != DATABASE_SCHEMA_VERSION {
        return Err(error(
            ErrorKind::ProfileMismatch,
            ErrorStage::DatabaseValidate,
        ));
    }
    let integrity = connection
        .query_row("PRAGMA quick_check(1)", [], |row| {
            Ok(matches!(
                row.get_ref(0)?,
                rusqlite::types::ValueRef::Text(b"ok")
            ))
        })
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if !integrity {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    let metadata = load_metadata(connection)?;
    if metadata.profile != profile {
        return Err(error(
            ErrorKind::ProfileMismatch,
            ErrorStage::DatabaseValidate,
        ));
    }
    external_write::validate_table(connection)?;
    Ok(())
}

fn migrate_schema(
    connection: &Connection,
    profile: RepositoryProfile,
    external: EvidenceAnchor,
) -> Result<(), LinuxStorageError> {
    let version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if version == DATABASE_SCHEMA_VERSION {
        return Ok(());
    }
    let metadata = load_metadata(connection)?;
    if !matches!(version, 1..=4) || metadata.profile != profile {
        return Err(error(
            ErrorKind::ProfileMismatch,
            ErrorStage::DatabaseValidate,
        ));
    }
    if version == 4 {
        return external_write::migrate_v4(connection);
    }
    // Legacy pending rows lack a durable dispatch record. Seeing the old root
    // cannot establish that an old caller's accepted write has stopped.
    if metadata.phase == 1 && metadata.current != external {
        return Err(error(
            ErrorKind::AmbiguousCommit,
            ErrorStage::AnchorReconcile,
        ));
    }
    let create_legacy_table = if version == 1 {
        "CREATE TABLE structured_commits (
           generation INTEGER PRIMARY KEY CHECK (generation > 1),
           transaction_bytes BLOB NOT NULL CHECK (
             length(transaction_bytes) > 0 AND length(transaction_bytes) <= 8388608
           )
         ) STRICT;"
    } else {
        ""
    };
    let create_snapshots = if version <= 2 {
        "CREATE TABLE structured_snapshots (
           generation INTEGER PRIMARY KEY CHECK (generation > 1),
           snapshot_bytes BLOB NOT NULL CHECK (
             length(snapshot_bytes) > 0 AND length(snapshot_bytes) <= 67108864
           ),
           snapshot_mac BLOB NOT NULL CHECK (length(snapshot_mac) = 32)
         ) STRICT;"
    } else {
        ""
    };
    let external_write_table = external_write::TABLE_SQL;
    connection
        .execute_batch(&format!(
            "BEGIN IMMEDIATE;
             {create_legacy_table}
             {create_snapshots}
             {external_write_table}
             PRAGMA user_version = {DATABASE_SCHEMA_VERSION};
             COMMIT;"
        ))
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))
}

fn load_metadata(connection: &Connection) -> Result<DatabaseMetadata, LinuxStorageError> {
    let raw = connection
        .query_row(
            "SELECT schema_version, wire_profile, generation, writer_epoch, tip,
                    anchor_mac, phase, prior_generation, prior_writer_epoch,
                    prior_tip, prior_anchor_mac
             FROM repository_metadata WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, [u8; 16]>(3)?,
                    row.get::<_, [u8; 32]>(4)?,
                    row.get::<_, [u8; 32]>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, Option<i64>>(7)?,
                    row.get::<_, Option<[u8; 16]>>(8)?,
                    row.get::<_, Option<[u8; 32]>>(9)?,
                    row.get::<_, Option<[u8; 32]>>(10)?,
                ))
            },
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let schema = u16::try_from(raw.0)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let wire = u16::try_from(raw.1)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let profile = RepositoryProfile::new(schema, wire)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let current = parse_anchor(raw.2, &raw.3, &raw.4)?;
    let current_mac = array::<32>(&raw.5, ErrorStage::DatabaseValidate)?;
    let prior = match (raw.7, raw.8, raw.9, raw.10) {
        (None, None, None, None) => None,
        (Some(generation), Some(writer), Some(tip), Some(mac)) => Some((
            parse_anchor(generation, &writer, &tip)?,
            array::<32>(&mac, ErrorStage::DatabaseValidate)?,
        )),
        _ => {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
    };
    if !matches!((raw.6, prior.is_some()), (0, false) | (1, true)) {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    Ok(DatabaseMetadata {
        profile,
        phase: raw.6,
        current,
        current_mac,
        prior,
    })
}

fn parse_anchor(
    generation: i64,
    writer: &[u8],
    tip: &[u8],
) -> Result<EvidenceAnchor, LinuxStorageError> {
    let generation = u64::try_from(generation)
        .ok()
        .and_then(|value| StoreGeneration::new(value).ok())
        .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let writer_epoch =
        WriterEpoch::from_opaque_bytes(array::<16>(writer, ErrorStage::DatabaseValidate)?)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let tip =
        AuthenticatedStoreTip::from_opaque_bytes(array::<32>(tip, ErrorStage::DatabaseValidate)?)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    Ok(EvidenceAnchor::new(generation, writer_epoch, tip))
}

struct ReconciliationInput<'a> {
    metadata: &'a DatabaseMetadata,
    observed_root: [u8; 32],
    external: EvidenceAnchor,
    profile: RepositoryProfile,
    anchor_key: &'a [u8; 32],
    repository: [u8; 32],
}

#[cfg(test)]
fn reconcile_open(
    connection: &mut Connection,
    metadata: &DatabaseMetadata,
    observed_root: [u8; 32],
    external: EvidenceAnchor,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    repository: [u8; 32],
) -> Result<(EvidenceAnchor, RecoveryStatus), LinuxStorageError> {
    reconcile_open_admitted(
        connection,
        &ReconciliationInput {
            metadata,
            observed_root,
            external,
            profile,
            anchor_key,
            repository,
        },
        None,
    )
}

fn reconcile_open_admitted(
    connection: &mut Connection,
    input: &ReconciliationInput<'_>,
    resolution: Option<&external_write::TerminalResolution>,
) -> Result<(EvidenceAnchor, RecoveryStatus), LinuxStorageError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    if load_metadata(&transaction)? != *input.metadata {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    }
    let context =
        external_write::WitnessContext::new(input.anchor_key, input.repository, input.profile)?;
    external_write::reconcile_with_resolution_in(
        &transaction,
        input.observed_root,
        Some(&context),
        resolution,
    )?;
    let result = reconcile_in(
        &transaction,
        input.metadata,
        input.external,
        input.profile,
        input.anchor_key,
    )?;
    #[cfg(test)]
    external_write::terminal_live_tests::restart_crash_cut("resolution-before-commit");
    transaction
        .commit()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    #[cfg(test)]
    external_write::terminal_live_tests::restart_crash_cut("resolution-after-commit");
    Ok(result)
}

#[cfg(test)]
fn reconcile(
    connection: &mut Connection,
    metadata: &DatabaseMetadata,
    external: EvidenceAnchor,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
) -> Result<(EvidenceAnchor, RecoveryStatus), LinuxStorageError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let result = reconcile_in(&transaction, metadata, external, profile, anchor_key)?;
    transaction
        .commit()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    Ok(result)
}

fn reconcile_in(
    transaction: &rusqlite::Transaction<'_>,
    metadata: &DatabaseMetadata,
    external: EvidenceAnchor,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
) -> Result<(EvidenceAnchor, RecoveryStatus), LinuxStorageError> {
    verify_mac(anchor_key, profile, metadata.current, &metadata.current_mac)?;
    match (metadata.phase, metadata.prior) {
        (0, None) if metadata.current == external => Ok((external, RecoveryStatus::Clean)),
        (0, None) => Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        )),
        (1, Some((prior, prior_mac))) => {
            verify_mac(anchor_key, profile, prior, &prior_mac)?;
            if metadata.current == external {
                finalize_pending_in(transaction, metadata.current)?;
                Ok((external, RecoveryStatus::FinalizedAnchoredCommit))
            } else if prior == external {
                rollback_pending_in(transaction, metadata.current, prior, prior_mac)?;
                Ok((external, RecoveryStatus::RolledBackUnanchoredCommit))
            } else {
                Err(error(
                    ErrorKind::AnchorMismatch,
                    ErrorStage::AnchorReconcile,
                ))
            }
        }
        _ => Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        )),
    }
}

fn validate_reconciliation_candidate(
    metadata: &DatabaseMetadata,
    external: EvidenceAnchor,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
) -> Result<(), LinuxStorageError> {
    if metadata.profile != profile {
        return Err(error(
            ErrorKind::ProfileMismatch,
            ErrorStage::DatabaseValidate,
        ));
    }
    verify_mac(anchor_key, profile, metadata.current, &metadata.current_mac)?;
    match (metadata.phase, metadata.prior) {
        (0, None) if metadata.current == external => Ok(()),
        (1, Some((prior, prior_mac))) => {
            verify_mac(anchor_key, profile, prior, &prior_mac)?;
            if metadata.current == external || prior == external {
                Ok(())
            } else {
                Err(error(
                    ErrorKind::AnchorMismatch,
                    ErrorStage::AnchorReconcile,
                ))
            }
        }
        (0, None) => Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        )),
        _ => Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        )),
    }
}

fn verify_clean_metadata(
    metadata: &DatabaseMetadata,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    expected: EvidenceAnchor,
) -> Result<(), LinuxStorageError> {
    if metadata.profile != profile
        || metadata.phase != 0
        || metadata.prior.is_some()
        || metadata.current != expected
    {
        return Err(error(ErrorKind::GenerationConflict, ErrorStage::Commit));
    }
    verify_mac(anchor_key, profile, metadata.current, &metadata.current_mac)
}

// Only confirmed SQLite FULL errors before external-anchor advance receive the
// capacity diagnostic. Keep all other classifications and post-anchor ambiguity
// unchanged. Discard the backend message; neither code authorizes a retry.
fn map_sql_staging_error(value: rusqlite::Error) -> LinuxStorageError {
    let kind = if value.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        ErrorKind::StorageCapacityExceeded
    } else {
        ErrorKind::DatabaseCorrupt
    };
    drop(value);
    error(kind, ErrorStage::Commit)
}

#[allow(clippy::too_many_arguments)]
fn stage_opaque_commit(
    connection: &mut Connection,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    expected: EvidenceAnchor,
    next: EvidenceAnchor,
    old_mac: [u8; 32],
    new_mac: [u8; 32],
    sealed_state: &SealedState,
) -> Result<(), LinuxStorageError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql_staging_error)?;
    let current = load_metadata(&transaction)?;
    verify_clean_metadata(&current, profile, anchor_key, expected)?;
    let structured_count = transaction
        .query_row(
            "SELECT
               (SELECT COUNT(*) FROM structured_commits) +
               (SELECT COUNT(*) FROM structured_snapshots)",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map_err(map_sql_staging_error)?;
    if structured_count != 0 {
        return Err(error(ErrorKind::RepositoryModeConflict, ErrorStage::Commit));
    }
    let (opaque_count, opaque_bytes) = transaction
        .query_row(
            "SELECT COUNT(*), COALESCE(SUM(length(sealed_state)), 0)
             FROM sealed_commits",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(map_sql_staging_error)?;
    let sealed_len = i64::try_from(sealed_state.as_bytes().len())
        .map_err(|_| error(ErrorKind::InvalidSealedState, ErrorStage::Commit))?;
    if opaque_count < 0
        || u64::try_from(opaque_count).ok() >= Some(MAX_HISTORY_COMMITS)
        || opaque_bytes < 0
        || opaque_bytes.checked_add(sealed_len).is_none_or(|bytes| {
            usize::try_from(bytes).map_or(true, |value| value > MAX_HISTORY_BYTES)
        })
    {
        return Err(error(ErrorKind::HistoryLimitExceeded, ErrorStage::Commit));
    }
    transaction
        .execute(
            "INSERT INTO sealed_commits (generation, sealed_state) VALUES (?1, ?2)",
            params![
                to_sql_generation(next.generation())?,
                sealed_state.as_bytes()
            ],
        )
        .map_err(map_sql_staging_error)?;
    transaction
        .execute(
            "UPDATE repository_metadata SET
             generation = ?1, writer_epoch = ?2, tip = ?3, anchor_mac = ?4,
             phase = 1, prior_generation = ?5, prior_writer_epoch = ?6,
             prior_tip = ?7, prior_anchor_mac = ?8 WHERE singleton = 1",
            params![
                to_sql_generation(next.generation())?,
                next.writer_epoch().as_bytes().as_slice(),
                next.tip().as_bytes().as_slice(),
                new_mac.as_slice(),
                to_sql_generation(expected.generation())?,
                expected.writer_epoch().as_bytes().as_slice(),
                expected.tip().as_bytes().as_slice(),
                old_mac.as_slice(),
            ],
        )
        .map_err(map_sql_staging_error)?;
    transaction.commit().map_err(map_sql_staging_error)
}

#[allow(clippy::too_many_arguments)]
fn stage_structured_snapshot(
    connection: &mut Connection,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    expected: EvidenceAnchor,
    next: EvidenceAnchor,
    old_mac: [u8; 32],
    new_mac: [u8; 32],
    snapshot: &[u8],
) -> Result<(), LinuxStorageError> {
    if snapshot.is_empty() || snapshot.len() > MAX_ENCODED_SNAPSHOT_BYTES {
        return Err(error(
            ErrorKind::InvalidStructuredTransaction,
            ErrorStage::Commit,
        ));
    }
    let expected_next = expected
        .generation()
        .get()
        .checked_add(1)
        .ok_or_else(|| error(ErrorKind::GenerationExhausted, ErrorStage::Commit))?;
    if next.generation().get() != expected_next
        || next.writer_epoch() != expected.writer_epoch()
        || next.tip() == expected.tip()
    {
        return Err(error(
            ErrorKind::InvalidStructuredTransaction,
            ErrorStage::Commit,
        ));
    }
    let decoded = decode_snapshot_v1(snapshot, profile)
        .map_err(|value| sql_input::repository_error(value, ErrorStage::Commit))?;
    if evidence_anchor(decoded.anchor()) != next {
        return Err(error(
            ErrorKind::InvalidStructuredTransaction,
            ErrorStage::Commit,
        ));
    }
    drop(decoded);
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sql_staging_error)?;
    let current = load_metadata(&transaction)?;
    verify_clean_metadata(&current, profile, anchor_key, expected)?;
    let (opaque_count, legacy_count, snapshot_count, retained_generation) = transaction
        .query_row(
            "SELECT
               (SELECT COUNT(*) FROM sealed_commits),
               (SELECT COUNT(*) FROM structured_commits),
               (SELECT COUNT(*) FROM structured_snapshots),
               (SELECT MAX(generation) FROM structured_snapshots)",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .map_err(map_sql_staging_error)?;
    let expected_sql_generation = to_sql_generation(expected.generation())?;
    if opaque_count != 0
        || legacy_count != 0
        || !matches!(snapshot_count, 0 | 1)
        || (snapshot_count == 0 && expected.generation().get() != INITIAL_GENERATION)
        || (snapshot_count == 1 && retained_generation != Some(expected_sql_generation))
    {
        return Err(error(ErrorKind::RepositoryModeConflict, ErrorStage::Commit));
    }
    let snapshot_mac = snapshot_mac(anchor_key, profile, next, snapshot)?;
    transaction
        .execute(
            "INSERT INTO structured_snapshots (
               generation, snapshot_bytes, snapshot_mac
             ) VALUES (?1, ?2, ?3)",
            params![
                to_sql_generation(next.generation())?,
                snapshot,
                snapshot_mac.as_slice()
            ],
        )
        .map_err(map_sql_staging_error)?;
    transaction
        .execute(
            "UPDATE repository_metadata SET
             generation = ?1, writer_epoch = ?2, tip = ?3, anchor_mac = ?4,
             phase = 1, prior_generation = ?5, prior_writer_epoch = ?6,
             prior_tip = ?7, prior_anchor_mac = ?8 WHERE singleton = 1",
            params![
                to_sql_generation(next.generation())?,
                next.writer_epoch().as_bytes().as_slice(),
                next.tip().as_bytes().as_slice(),
                new_mac.as_slice(),
                to_sql_generation(expected.generation())?,
                expected.writer_epoch().as_bytes().as_slice(),
                expected.tip().as_bytes().as_slice(),
                old_mac.as_slice(),
            ],
        )
        .map_err(map_sql_staging_error)?;
    transaction.commit().map_err(map_sql_staging_error)
}

fn compact_legacy_structured_history(
    connection: &mut Connection,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    anchor: EvidenceAnchor,
    model: &RepositoryContractModel,
) -> Result<(), LinuxStorageError> {
    let snapshot = encode_snapshot_v1_with_backing_limit(model, MAX_NATIVE_SNAPSHOT_WORKING_BYTES)
        .map_err(|value| sql_input::repository_error(value, ErrorStage::DatabaseValidate))?;
    if evidence_anchor(model.anchor()) != anchor {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    let mac = snapshot_mac(anchor_key, profile, anchor, snapshot.as_bytes())?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let metadata = load_metadata(&transaction)?;
    verify_clean_metadata(&metadata, profile, anchor_key, anchor)?;
    let (sealed_count, legacy_count, snapshot_count) = transaction
        .query_row(
            "SELECT
               (SELECT COUNT(*) FROM sealed_commits),
               (SELECT COUNT(*) FROM structured_commits),
               (SELECT COUNT(*) FROM structured_snapshots)",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            },
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if sealed_count != 0 || legacy_count <= 0 || snapshot_count != 0 {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    transaction
        .execute(
            "INSERT INTO structured_snapshots (
               generation, snapshot_bytes, snapshot_mac
             ) VALUES (?1, ?2, ?3)",
            params![
                to_sql_generation(anchor.generation())?,
                snapshot.as_bytes(),
                mac.as_slice()
            ],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let deleted = transaction
        .execute("DELETE FROM structured_commits", [])
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if i64::try_from(deleted).ok() != Some(legacy_count) {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    transaction
        .commit()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))
}

fn finalize_pending(
    connection: &mut Connection,
    expected: EvidenceAnchor,
) -> Result<(), LinuxStorageError> {
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    finalize_pending_in(&transaction, expected)?;
    transaction
        .commit()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))
}

fn finalize_pending_in(
    transaction: &rusqlite::Transaction<'_>,
    expected: EvidenceAnchor,
) -> Result<(), LinuxStorageError> {
    let metadata = load_metadata(transaction)?;
    let Some((prior, _)) = metadata.prior else {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    };
    if metadata.phase != 1 || metadata.current != expected {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    }
    let current_snapshot: i64 = transaction
        .query_row(
            "SELECT COUNT(*) FROM structured_snapshots WHERE generation = ?1",
            [to_sql_generation(expected.generation())?],
            |row| row.get(0),
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let deleted_snapshot = transaction
        .execute(
            "DELETE FROM structured_snapshots WHERE generation = ?1",
            [to_sql_generation(prior.generation())?],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let expected_deleted =
        usize::from(current_snapshot == 1 && prior.generation().get() != INITIAL_GENERATION);
    if !matches!(current_snapshot, 0 | 1) || deleted_snapshot != expected_deleted {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    }
    let changed = transaction
        .execute(
            "UPDATE repository_metadata SET phase = 0, prior_generation = NULL,
             prior_writer_epoch = NULL, prior_tip = NULL, prior_anchor_mac = NULL
             WHERE singleton = 1 AND phase = 1",
            [],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    if changed != 1 {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(())
}

fn rollback_pending_in(
    transaction: &rusqlite::Transaction<'_>,
    pending: EvidenceAnchor,
    prior: EvidenceAnchor,
    prior_mac: [u8; 32],
) -> Result<(), LinuxStorageError> {
    let deleted = transaction
        .execute(
            "DELETE FROM sealed_commits WHERE generation = ?1",
            [to_sql_generation(pending.generation())?],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let structured_deleted = transaction
        .execute(
            "DELETE FROM structured_commits WHERE generation = ?1",
            [to_sql_generation(pending.generation())?],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let snapshot_deleted = transaction
        .execute(
            "DELETE FROM structured_snapshots WHERE generation = ?1",
            [to_sql_generation(pending.generation())?],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    let restored = transaction
        .execute(
            "UPDATE repository_metadata SET generation = ?1, writer_epoch = ?2,
             tip = ?3, anchor_mac = ?4, phase = 0, prior_generation = NULL,
             prior_writer_epoch = NULL, prior_tip = NULL, prior_anchor_mac = NULL
             WHERE singleton = 1 AND phase = 1",
            params![
                to_sql_generation(prior.generation())?,
                prior.writer_epoch().as_bytes().as_slice(),
                prior.tip().as_bytes().as_slice(),
                prior_mac.as_slice(),
            ],
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    if deleted
        .checked_add(structured_deleted)
        .and_then(|count| count.checked_add(snapshot_deleted))
        != Some(1)
        || restored != 1
    {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(())
}

fn to_sql_generation(generation: StoreGeneration) -> Result<i64, LinuxStorageError> {
    i64::try_from(generation.get())
        .map_err(|_| error(ErrorKind::GenerationExhausted, ErrorStage::Commit))
}

fn empty_contract_model(
    profile: RepositoryProfile,
    initial: EvidenceAnchor,
) -> Result<RepositoryContractModel, LinuxStorageError> {
    if initial.generation().get() != INITIAL_GENERATION {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    Ok(RepositoryContractModel::new(
        profile,
        initial.generation(),
        initial.writer_epoch(),
        initial.tip(),
    ))
}

fn load_history(
    connection: &Connection,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    target: EvidenceAnchor,
) -> Result<HistoryMode, LinuxStorageError> {
    let initial_generation = StoreGeneration::new(INITIAL_GENERATION)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let initial = EvidenceAnchor::new(
        initial_generation,
        target.writer_epoch(),
        initial_tip(anchor_key, profile, target.writer_epoch())?,
    );
    let model = empty_contract_model(profile, initial)?;
    let (opaque_count, opaque_bytes) = history_totals(connection, "sealed_commits")?;
    let (structured_count, structured_bytes) = history_totals(connection, "structured_commits")?;
    let (snapshot_count, snapshot_bytes) = history_totals(connection, "structured_snapshots")?;
    let populated_modes = [opaque_count, structured_count, snapshot_count]
        .into_iter()
        .filter(|count| *count != 0)
        .count();
    if populated_modes > 1
        || opaque_count
            .checked_add(structured_count)
            .is_none_or(|count| count > MAX_HISTORY_COMMITS)
        || opaque_bytes
            .checked_add(structured_bytes)
            .is_none_or(|bytes| bytes > MAX_HISTORY_BYTES)
        || snapshot_count > 2
        || snapshot_bytes
            > MAX_ENCODED_SNAPSHOT_BYTES
                .checked_mul(2)
                .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?
    {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    let expected_count = target
        .generation()
        .get()
        .checked_sub(INITIAL_GENERATION)
        .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    if snapshot_count != 0 {
        let metadata = load_metadata(connection)?;
        let expected_snapshot_count = if metadata.phase == 1
            && metadata
                .prior
                .is_some_and(|(prior, _)| prior.generation().get() != INITIAL_GENERATION)
        {
            2
        } else {
            1
        };
        if snapshot_count != expected_snapshot_count {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
        return load_snapshot_history(connection, profile, anchor_key, target);
    }
    if opaque_count.checked_add(structured_count) != Some(expected_count) {
        return Err(error(
            ErrorKind::DatabaseCorrupt,
            ErrorStage::DatabaseValidate,
        ));
    }
    if structured_count != 0 {
        return load_structured_history(connection, profile, target, model);
    }
    if opaque_count != 0 {
        return load_opaque_history(connection, anchor_key, target, initial);
    }
    if initial != target {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(HistoryMode::Empty(model))
}

fn load_snapshot_history(
    connection: &Connection,
    profile: RepositoryProfile,
    anchor_key: &[u8; 32],
    target: EvidenceAnchor,
) -> Result<HistoryMode, LinuxStorageError> {
    let model = connection
        .query_row(
            "SELECT snapshot_bytes, snapshot_mac FROM structured_snapshots
             WHERE generation = ?1",
            [to_sql_generation(target.generation())?],
            |row| {
                let expected_mac = row.get::<_, [u8; 32]>(1)?;
                Ok((|| {
                    let bytes = sql_input::blob(
                        row,
                        0,
                        MAX_ENCODED_SNAPSHOT_BYTES,
                        ErrorStage::DatabaseValidate,
                    )?;
                    verify_snapshot_mac(anchor_key, profile, target, bytes, &expected_mac)?;
                    decode_snapshot_v1(bytes, profile).map_err(|value| {
                        sql_input::repository_error(value, ErrorStage::DatabaseValidate)
                    })
                })())
            },
        )
        .optional()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?
        .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))??;
    if evidence_anchor(model.anchor()) != target {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(HistoryMode::Structured(model))
}

fn load_structured_history(
    connection: &Connection,
    profile: RepositoryProfile,
    target: EvidenceAnchor,
    mut model: RepositoryContractModel,
) -> Result<HistoryMode, LinuxStorageError> {
    let mut statement = connection
        .prepare(
            "SELECT generation, transaction_bytes FROM structured_commits
             ORDER BY generation ASC",
        )
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let mut rows = statement
        .query([])
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let mut expected_generation = INITIAL_GENERATION + 1;
    while let Some(row) = rows
        .next()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?
    {
        let generation = row
            .get::<_, i64>(0)
            .ok()
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
        let bytes = sql_input::blob(
            row,
            1,
            MAX_ENCODED_TRANSACTION_BYTES,
            ErrorStage::DatabaseValidate,
        )?;
        if generation != expected_generation {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
        let transaction = decode_transaction_v1(bytes, profile)
            .map_err(|value| sql_input::repository_error(value, ErrorStage::DatabaseValidate))?;
        if transaction.expected_anchor() != model.anchor() {
            return Err(error(
                ErrorKind::AnchorMismatch,
                ErrorStage::AnchorReconcile,
            ));
        }
        transaction
            .check_backing_limit_v1(MAX_NATIVE_TRANSACTION_BACKING_BYTES)
            .map_err(|value| sql_input::repository_error(value, ErrorStage::DatabaseValidate))?;
        let (candidate, commit) = model
            .stage_transaction_with_backing_limits(
                transaction,
                MAX_NATIVE_MODEL_CLONE_BYTES,
                MAX_NATIVE_STAGING_BACKING_BYTES,
            )
            .map_err(|value| sql_input::repository_error(value, ErrorStage::DatabaseValidate))?;
        if commit.generation().get() != generation {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
        model = candidate;
        expected_generation = expected_generation
            .checked_add(1)
            .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    }
    if evidence_anchor(model.anchor()) != target {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(HistoryMode::Structured(model))
}

fn load_opaque_history(
    connection: &Connection,
    anchor_key: &[u8; 32],
    target: EvidenceAnchor,
    mut current: EvidenceAnchor,
) -> Result<HistoryMode, LinuxStorageError> {
    let mut statement = connection
        .prepare("SELECT generation, sealed_state FROM sealed_commits ORDER BY generation ASC")
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let mut rows = statement
        .query([])
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let mut expected_generation = INITIAL_GENERATION + 1;
    while let Some(row) = rows
        .next()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?
    {
        let generation = row
            .get::<_, i64>(0)
            .ok()
            .and_then(|value| u64::try_from(value).ok())
            .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
        let sealed = sql_input::blob(
            row,
            1,
            wobbegong_secure_repository::MAX_SEALED_STATE_BYTES,
            ErrorStage::DatabaseValidate,
        )?;
        if generation != expected_generation {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
        let next_generation = StoreGeneration::new(generation)
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
        current = EvidenceAnchor::new(
            next_generation,
            current.writer_epoch(),
            advance_tip(anchor_key, current, next_generation, sealed)?,
        );
        expected_generation = expected_generation
            .checked_add(1)
            .ok_or_else(|| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    }
    if current != target {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(HistoryMode::Opaque)
}

fn history_totals(connection: &Connection, table: &str) -> Result<(u64, usize), LinuxStorageError> {
    let statement = match table {
        "sealed_commits" => {
            "SELECT COUNT(*), COALESCE(SUM(length(sealed_state)), 0) FROM sealed_commits"
        }
        "structured_commits" => {
            "SELECT COUNT(*), COALESCE(SUM(length(transaction_bytes)), 0)
             FROM structured_commits"
        }
        "structured_snapshots" => {
            "SELECT COUNT(*), COALESCE(SUM(length(snapshot_bytes)), 0)
             FROM structured_snapshots"
        }
        _ => {
            return Err(error(
                ErrorKind::DatabaseCorrupt,
                ErrorStage::DatabaseValidate,
            ));
        }
    };
    let (count, bytes) = connection
        .query_row(statement, [], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let count = u64::try_from(count)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    let bytes = usize::try_from(bytes)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    Ok((count, bytes))
}

const fn evidence_anchor(anchor: StoreAnchor) -> EvidenceAnchor {
    EvidenceAnchor::new(anchor.generation(), anchor.writer_epoch(), anchor.tip())
}

fn initial_tip(
    anchor_key: &[u8; 32],
    profile: RepositoryProfile,
    writer_epoch: WriterEpoch,
) -> Result<AuthenticatedStoreTip, LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::EntropyUnavailable, ErrorStage::Configure))?;
    mac.update(INITIAL_TIP_DOMAIN);
    mac.update(&profile.schema_version().to_be_bytes());
    mac.update(&profile.wire_profile().to_be_bytes());
    mac.update(&writer_epoch.as_bytes());
    AuthenticatedStoreTip::from_opaque_bytes(mac.finalize().into_bytes().into())
        .map_err(|_| error(ErrorKind::EntropyUnavailable, ErrorStage::Configure))
}

fn advance_tip(
    anchor_key: &[u8; 32],
    old: EvidenceAnchor,
    new_generation: StoreGeneration,
    sealed: &[u8],
) -> Result<AuthenticatedStoreTip, LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::Commit))?;
    mac.update(TIP_DOMAIN);
    mac.update(&old.tip().as_bytes());
    mac.update(&new_generation.get().to_be_bytes());
    mac.update(&(sealed.len() as u64).to_be_bytes());
    mac.update(sealed);
    AuthenticatedStoreTip::from_opaque_bytes(mac.finalize().into_bytes().into())
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::Commit))
}

fn anchor_mac(
    anchor_key: &[u8; 32],
    profile: RepositoryProfile,
    anchor: EvidenceAnchor,
) -> Result<[u8; 32], LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::AnchorReconcile))?;
    mac.update(ANCHOR_DOMAIN);
    mac.update(&profile.schema_version().to_be_bytes());
    mac.update(&profile.wire_profile().to_be_bytes());
    mac.update(&anchor.generation().get().to_be_bytes());
    mac.update(&anchor.writer_epoch().as_bytes());
    mac.update(&anchor.tip().as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn verify_mac(
    anchor_key: &[u8; 32],
    profile: RepositoryProfile,
    anchor: EvidenceAnchor,
    expected: &[u8; 32],
) -> Result<(), LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::AnchorMismatch, ErrorStage::AnchorReconcile))?;
    mac.update(ANCHOR_DOMAIN);
    mac.update(&profile.schema_version().to_be_bytes());
    mac.update(&profile.wire_profile().to_be_bytes());
    mac.update(&anchor.generation().get().to_be_bytes());
    mac.update(&anchor.writer_epoch().as_bytes());
    mac.update(&anchor.tip().as_bytes());
    mac.verify_slice(expected)
        .map_err(|_| error(ErrorKind::AnchorMismatch, ErrorStage::AnchorReconcile))
}

fn snapshot_mac(
    anchor_key: &[u8; 32],
    profile: RepositoryProfile,
    anchor: EvidenceAnchor,
    snapshot: &[u8],
) -> Result<[u8; 32], LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::Commit))?;
    mac.update(SNAPSHOT_DOMAIN);
    mac.update(&profile.schema_version().to_be_bytes());
    mac.update(&profile.wire_profile().to_be_bytes());
    mac.update(&anchor.generation().get().to_be_bytes());
    mac.update(&anchor.writer_epoch().as_bytes());
    mac.update(&anchor.tip().as_bytes());
    mac.update(
        &u64::try_from(snapshot.len())
            .map_err(|_| error(ErrorKind::HistoryLimitExceeded, ErrorStage::Commit))?
            .to_be_bytes(),
    );
    mac.update(snapshot);
    Ok(mac.finalize().into_bytes().into())
}

fn verify_snapshot_mac(
    anchor_key: &[u8; 32],
    profile: RepositoryProfile,
    anchor: EvidenceAnchor,
    snapshot: &[u8],
    expected: &[u8; 32],
) -> Result<(), LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?;
    mac.update(SNAPSHOT_DOMAIN);
    mac.update(&profile.schema_version().to_be_bytes());
    mac.update(&profile.wire_profile().to_be_bytes());
    mac.update(&anchor.generation().get().to_be_bytes());
    mac.update(&anchor.writer_epoch().as_bytes());
    mac.update(&anchor.tip().as_bytes());
    mac.update(
        &u64::try_from(snapshot.len())
            .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))?
            .to_be_bytes(),
    );
    mac.update(snapshot);
    mac.verify_slice(expected)
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, ErrorStage::DatabaseValidate))
}

fn path_binding(
    anchor_key: &[u8; 32],
    database_path: &Path,
) -> Result<[u8; 32], LinuxStorageError> {
    let mut mac = HmacSha256::new_from_slice(anchor_key)
        .map_err(|_| error(ErrorKind::AnchorMismatch, ErrorStage::AnchorReconcile))?;
    mac.update(PATH_DOMAIN);
    mac.update(database_path.as_os_str().as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn random_nonzero<const N: usize>(stage: ErrorStage) -> Result<[u8; N], LinuxStorageError> {
    let mut bytes = Zeroizing::new([0_u8; N]);
    for _ in 0..2 {
        crate::entropy::fill(&mut *bytes, stage)?;
        if *bytes != [0; N] {
            return Ok(*bytes);
        }
    }
    Err(error(ErrorKind::EntropyUnavailable, stage))
}

fn secret_attributes(handle: SecretStoreHandle) -> HashMap<String, String> {
    HashMap::from([
        ("application".to_owned(), SECRET_APPLICATION.to_owned()),
        ("kind".to_owned(), SECRET_KIND.to_owned()),
        ("opaque-handle".to_owned(), encode_hex(&handle.as_bytes())),
    ])
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

async fn encrypted_collection(
    stage: ErrorStage,
) -> Result<oo7::dbus::Collection<'static>, LinuxStorageError> {
    Ok(encrypted_collection_with_owner(stage).await?.0)
}

async fn encrypted_collection_with_owner(
    stage: ErrorStage,
) -> Result<(oo7::dbus::Collection<'static>, owner_service::Session), LinuxStorageError> {
    let session = owner_service::encrypted().await?;
    let service = session.service();
    let collection = service
        .with_alias(Service::DEFAULT_COLLECTION)
        .await
        .map_err(|error_value| map_secret_error(&error_value, stage))?
        .ok_or_else(|| error(ErrorKind::SecretServiceUnavailable, stage))?;
    if collection
        .is_locked()
        .await
        .map_err(|error_value| map_secret_error(&error_value, stage))?
    {
        return Err(error(ErrorKind::SecureStorageLocked, stage));
    }
    session.validate().await?;
    Ok((collection, session))
}

async fn read_root(handle: SecretStoreHandle) -> Result<RootRecord, LinuxStorageError> {
    let collection = encrypted_collection(ErrorStage::SecretServiceRead).await?;
    read_root_from_collection(handle, &collection).await
}

async fn read_root_from_collection(
    handle: SecretStoreHandle,
    collection: &oo7::dbus::Collection<'static>,
) -> Result<RootRecord, LinuxStorageError> {
    let attributes = secret_attributes(handle);
    let items = collection
        .search_items(&attributes)
        .await
        .map_err(|error_value| map_secret_error(&error_value, ErrorStage::SecretServiceRead))?;
    let item = unique_item(items, ErrorStage::SecretServiceRead)?;
    if item
        .is_locked()
        .await
        .map_err(|error_value| map_secret_error(&error_value, ErrorStage::SecretServiceRead))?
    {
        return Err(error(
            ErrorKind::SecureStorageLocked,
            ErrorStage::SecretServiceRead,
        ));
    }
    let secret = item
        .secret()
        .await
        .map_err(|error_value| map_secret_error(&error_value, ErrorStage::SecretServiceRead))?;
    RootRecord::decode(secret.as_bytes())
}

async fn create_root(
    handle: SecretStoreHandle,
    root: &RootRecord,
) -> Result<(), LinuxStorageError> {
    create_root_inner(
        handle,
        root,
        #[cfg(feature = "profile-creation-evidence")]
        None,
    )
    .await
}

async fn create_root_inner(
    handle: SecretStoreHandle,
    root: &RootRecord,
    #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
) -> Result<(), LinuxStorageError> {
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    let collection = encrypted_collection(ErrorStage::SecretServiceWrite).await?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    let attributes = secret_attributes(handle);
    let existing = collection
        .search_items(&attributes)
        .await
        .map_err(|error_value| map_secret_error(&error_value, ErrorStage::SecretServiceWrite))?;
    if !existing.is_empty() {
        return Err(error(
            ErrorKind::SecureStorageAmbiguous,
            ErrorStage::SecretServiceWrite,
        ));
    }
    let bytes = root.encode()?;
    // Setup/search can yield. Recheck the exact owned transition immediately
    // before the mutating request; an already-sent request cannot be recalled.
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    collection
        .create_item(
            SECRET_LABEL,
            &attributes,
            Secret::blob(bytes.as_slice()),
            false,
            None,
        )
        .await
        .map_err(|error_value| map_secret_error(&error_value, ErrorStage::SecretServiceWrite))?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    confirm_root(handle, &bytes).await?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    Ok(())
}

fn require_exact_root(root: &RootRecord, expected: &[u8]) -> Result<(), LinuxStorageError> {
    if root.encode()?.as_slice() != expected {
        return Err(error(
            ErrorKind::AnchorMismatch,
            ErrorStage::AnchorReconcile,
        ));
    }
    Ok(())
}

async fn confirm_root(handle: SecretStoreHandle, expected: &[u8]) -> Result<(), LinuxStorageError> {
    require_exact_root(&read_root(handle).await?, expected)
}

async fn promote_creation_root(
    scope: RootWriteScope<'_>,
    expected: &[u8],
    ready: &RootRecord,
    #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
) -> Result<(), LinuxStorageError> {
    validate_creation_promotion(expected, ready)?;
    write_root_exact_inner(
        scope,
        expected,
        ready,
        #[cfg(feature = "profile-creation-evidence")]
        witness,
        #[cfg(feature = "profile-initialization-evidence")]
        None,
        #[cfg(feature = "profile-open-evidence")]
        None,
    )
    .await
}

async fn write_root_exact(
    scope: RootWriteScope<'_>,
    expected: &[u8],
    ready: &RootRecord,
) -> Result<(), LinuxStorageError> {
    write_root_exact_inner(
        scope,
        expected,
        ready,
        #[cfg(feature = "profile-creation-evidence")]
        None,
        #[cfg(feature = "profile-initialization-evidence")]
        None,
        #[cfg(feature = "profile-open-evidence")]
        None,
    )
    .await
}

fn begin_root_write<'a>(
    scope: &RootWriteScope<'a>,
    expected: &[u8],
    ready: &RootRecord,
    qualified: Option<&owner_service::QualifiedWriter>,
) -> Result<external_write::Write<'a>, LinuxStorageError> {
    let expected_root = RootRecord::decode(expected)?.fingerprint()?;
    let next_root = ready.fingerprint()?;
    let pending = if let Some(qualified) = qualified {
        let context = external_write::WitnessContext::new(
            &ready.anchor_key,
            ready.path_binding,
            scope.profile,
        )?;
        external_write::begin_qualified(
            scope.connection,
            expected_root,
            next_root,
            &context,
            qualified,
        )?
    } else {
        external_write::begin(scope.connection, expected_root, next_root)?
    };
    Ok(pending)
}

async fn write_root_exact_inner(
    scope: RootWriteScope<'_>,
    expected: &[u8],
    ready: &RootRecord,
    #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
    #[cfg(feature = "profile-initialization-evidence")] initialization: Option<
        &InitializationWitness,
    >,
    #[cfg(feature = "profile-open-evidence")] opened: Option<&OpenWitness>,
) -> Result<(), LinuxStorageError> {
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    let (collection, owner_session) =
        encrypted_collection_with_owner(ErrorStage::SecretServiceWrite).await?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    let items = collection
        .search_items(&secret_attributes(scope.handle))
        .await
        .map_err(|value| map_secret_error(&value, ErrorStage::SecretServiceWrite))?;
    let item = unique_item(items, ErrorStage::SecretServiceWrite)?;
    if item
        .is_locked()
        .await
        .map_err(|value| map_secret_error(&value, ErrorStage::SecretServiceWrite))?
    {
        return Err(error(
            ErrorKind::SecureStorageLocked,
            ErrorStage::SecretServiceWrite,
        ));
    }
    let secret = item
        .secret()
        .await
        .map_err(|value| map_secret_error(&value, ErrorStage::SecretServiceRead))?;
    require_exact_root(&RootRecord::decode(secret.as_bytes())?, expected)?;
    let bytes = ready.encode()?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    let qualified = owner_session.qualify().await?;
    let pending = begin_root_write(&scope, expected, ready, qualified.as_ref())?;
    if let Err(value) = owner_session.validate_qualified(qualified.as_ref()).await {
        // No SetSecret future has been constructed. Preserve the exact-row guard.
        pending.complete()?;
        return Err(value);
    }
    // Persisting the record may perform synchronous filesystem work. Recheck
    // the original profile guards before the actual mutating call.
    #[cfg(any(
        feature = "profile-creation-evidence",
        feature = "profile-open-evidence"
    ))]
    if let Err(value) = check_root_write_admission(
        #[cfg(feature = "profile-creation-evidence")]
        witness,
        #[cfg(feature = "profile-initialization-evidence")]
        initialization,
        #[cfg(feature = "profile-open-evidence")]
        opened,
    ) {
        // The mutating call below has never been constructed or polled.
        pending.complete()?;
        return Err(value);
    }
    if let Err(value) = item.set_secret(Secret::blob(bytes.as_slice())).await {
        // Generic method errors and transport loss provide no cancellation or
        // no-late-effect guarantee. Preserve uncertainty even after an error.
        return Err(map_secret_error(&value, ErrorStage::SecretServiceWrite));
    }
    #[cfg(test)]
    external_write::terminal_live_tests::restart_crash_cut("root-write-replied");
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    confirm_root(scope.handle, &bytes).await?;
    scope.fence.validate().await?;
    pending.complete()?;
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    Ok(())
}

#[cfg(any(
    feature = "profile-creation-evidence",
    feature = "profile-open-evidence"
))]
fn check_root_write_admission(
    #[cfg(feature = "profile-creation-evidence")] witness: Option<&Witness>,
    #[cfg(feature = "profile-initialization-evidence")] initialization: Option<
        &InitializationWitness,
    >,
    #[cfg(feature = "profile-open-evidence")] opened: Option<&OpenWitness>,
) -> Result<(), LinuxStorageError> {
    #[cfg(feature = "profile-creation-evidence")]
    check_profile_creation(witness)?;
    #[cfg(feature = "profile-initialization-evidence")]
    check_initialization(initialization)?;
    #[cfg(feature = "profile-open-evidence")]
    check_profile_open(opened)?;
    Ok(())
}

fn validate_creation_promotion(
    expected: &[u8],
    ready: &RootRecord,
) -> Result<(), LinuxStorageError> {
    let pending = RootRecord::decode(expected)?;
    if pending.lifecycle != RootLifecycle::Creating || ready.lifecycle != RootLifecycle::Ready {
        return Err(error(
            ErrorKind::CreationConflict,
            ErrorStage::AnchorReconcile,
        ));
    }
    let mut promoted = pending.encode()?;
    promoted[160] = 1;
    require_exact_root(ready, &promoted)
}

fn unique_item(
    mut items: Vec<oo7::dbus::Item<'static>>,
    stage: ErrorStage,
) -> Result<oo7::dbus::Item<'static>, LinuxStorageError> {
    match items.len() {
        0 => Err(error(ErrorKind::SecureStorageMissing, stage)),
        1 => Ok(items.remove(0)),
        _ => Err(error(ErrorKind::SecureStorageAmbiguous, stage)),
    }
}

fn map_secret_error(error_value: &SecretServiceError, stage: ErrorStage) -> LinuxStorageError {
    let kind = match error_value {
        SecretServiceError::Service(ServiceError::IsLocked(_)) => ErrorKind::SecureStorageLocked,
        SecretServiceError::Service(ServiceError::NoSuchObject(_))
        | SecretServiceError::Deleted
        | SecretServiceError::NotFound(_) => ErrorKind::SecureStorageMissing,
        _ => ErrorKind::SecretServiceUnavailable,
    };
    error(kind, stage)
}

fn array<const N: usize>(bytes: &[u8], stage: ErrorStage) -> Result<[u8; N], LinuxStorageError> {
    bytes
        .try_into()
        .map_err(|_| error(ErrorKind::DatabaseCorrupt, stage))
}

fn map_io(error_value: &io::Error, stage: ErrorStage) -> LinuxStorageError {
    let kind = match error_value.kind() {
        io::ErrorKind::WouldBlock => ErrorKind::ConcurrentWriter,
        _ => ErrorKind::InvalidConfiguration,
    };
    error(kind, stage)
}

const fn error(kind: ErrorKind, stage: ErrorStage) -> LinuxStorageError {
    LinuxStorageError::new(kind, stage)
}

#[cfg(test)]
mod creation_tests;
#[cfg(test)]
mod custody_tests;
#[cfg(test)]
mod entropy_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryMutation};

    pub(super) fn profile() -> RepositoryProfile {
        RepositoryProfile::new(1, 1).unwrap()
    }

    fn root() -> RootRecord {
        let generation = StoreGeneration::new(1).unwrap();
        let writer = WriterEpoch::from_opaque_bytes([3; 16]).unwrap();
        let tip = AuthenticatedStoreTip::from_opaque_bytes([4; 32]).unwrap();
        RootRecord {
            database_key: Zeroizing::new([1; 32]),
            anchor_key: Zeroizing::new([2; 32]),
            path_binding: [5; 32],
            anchor: EvidenceAnchor::new(generation, writer, tip),
            lifecycle: RootLifecycle::Legacy,
            wrapping_keys: None,
        }
    }

    pub(super) fn consistent_root() -> RootRecord {
        let anchor_key = [2; 32];
        let writer = WriterEpoch::from_opaque_bytes([3; 16]).unwrap();
        let tip = initial_tip(&anchor_key, profile(), writer).unwrap();
        RootRecord {
            database_key: Zeroizing::new([1; 32]),
            anchor_key: Zeroizing::new(anchor_key),
            path_binding: [5; 32],
            anchor: EvidenceAnchor::new(StoreGeneration::new(1).unwrap(), writer, tip),
            lifecycle: RootLifecycle::Legacy,
            wrapping_keys: None,
        }
    }

    pub(super) fn pending_structured_commit()
    -> (Connection, RootRecord, EvidenceAnchor, OpaqueStateHandle) {
        let root = consistent_root();
        let mut connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        let claim = OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            root.anchor.as_store_anchor(),
            vec![RepositoryMutation::ConsumePrekey(claim)],
        )
        .unwrap();
        let mut model = empty_contract_model(profile(), root.anchor).unwrap();
        let commit = model.transact(transaction).unwrap();
        let snapshot = encode_snapshot_v1(&model).unwrap();
        let next = evidence_anchor(commit.anchor());
        let old_mac = anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap();
        let new_mac = anchor_mac(&root.anchor_key, profile(), next).unwrap();
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            next,
            old_mac,
            new_mac,
            snapshot.as_bytes(),
        )
        .unwrap();
        (connection, root, next, claim)
    }

    fn pending_crypto_erasure() -> (
        Connection,
        RootRecord,
        EvidenceAnchor,
        EvidenceAnchor,
        OpaqueStateHandle,
    ) {
        let root = consistent_root();
        let mut connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        let mut model = empty_contract_model(profile(), root.anchor).unwrap();
        let target = OpaqueStateHandle::from_opaque_bytes([73; 32]).unwrap();
        let content = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                wobbegong_secure_repository::EncryptedContentRecord::new(
                    target,
                    SealedState::from_sealed_bytes(&[74; 32]).unwrap(),
                    SealedState::from_sealed_bytes(&[75; 32]).unwrap(),
                ),
            )],
        )
        .unwrap();
        let content_anchor = evidence_anchor(model.transact(content).unwrap().anchor());
        let snapshot = encode_snapshot_v1(&model).unwrap();
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            content_anchor,
            anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), content_anchor).unwrap(),
            snapshot.as_bytes(),
        )
        .unwrap();
        finalize_pending(&mut connection, content_anchor).unwrap();

        let tombstone = wobbegong_secure_repository::TombstoneRecord::new(
            target,
            SealedState::from_sealed_bytes(&[76; 32]).unwrap(),
        );
        let deletion = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::CryptoEraseOwned { target, tombstone }],
        )
        .unwrap();
        let deletion_anchor = evidence_anchor(model.transact(deletion).unwrap().anchor());
        let snapshot = encode_snapshot_v1(&model).unwrap();
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            content_anchor,
            deletion_anchor,
            anchor_mac(&root.anchor_key, profile(), content_anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), deletion_anchor).unwrap(),
            snapshot.as_bytes(),
        )
        .unwrap();
        (connection, root, content_anchor, deletion_anchor, target)
    }

    #[test]
    fn secret_record_round_trip_is_exact_and_strict() {
        let expected = root();
        let encoded = expected.encode().unwrap();
        assert_eq!(encoded.len(), ROOT_SECRET_BYTES);
        let decoded = RootRecord::decode(&encoded).unwrap();
        assert_eq!(*decoded.database_key, *expected.database_key);
        assert_eq!(*decoded.anchor_key, *expected.anchor_key);
        assert_eq!(decoded.path_binding, expected.path_binding);
        assert_eq!(decoded.anchor, expected.anchor);

        for size in [0, ROOT_SECRET_BYTES - 1, ROOT_SECRET_BYTES + 1] {
            assert!(RootRecord::decode(&vec![0; size]).is_err());
        }
        let mut altered = encoded.to_vec();
        altered[0] ^= 1;
        assert!(RootRecord::decode(&altered).is_err());
    }

    #[test]
    fn anchor_authentication_rejects_every_field_change() {
        let expected = root();
        let mac = anchor_mac(&expected.anchor_key, profile(), expected.anchor).unwrap();
        verify_mac(&expected.anchor_key, profile(), expected.anchor, &mac).unwrap();

        let changed_generation = EvidenceAnchor::new(
            StoreGeneration::new(2).unwrap(),
            expected.anchor.writer_epoch(),
            expected.anchor.tip(),
        );
        assert!(verify_mac(&expected.anchor_key, profile(), changed_generation, &mac).is_err());
        let changed_profile = RepositoryProfile::new(2, 1).unwrap();
        assert!(verify_mac(&expected.anchor_key, changed_profile, expected.anchor, &mac).is_err());
        let mut changed_mac = mac;
        changed_mac[31] ^= 1;
        assert!(
            verify_mac(
                &expected.anchor_key,
                profile(),
                expected.anchor,
                &changed_mac
            )
            .is_err()
        );
    }

    #[test]
    fn bundled_backend_is_sqlcipher_four() {
        let connection = Connection::open_in_memory().unwrap();
        apply_database_key(&connection, &[9; 32]).unwrap();
        let version: String = connection
            .pragma_query_value(None, "cipher_version", |row| row.get(0))
            .unwrap();
        assert!(version.starts_with('4'));
    }

    #[test]
    fn backend_errors_collapse_to_bounded_diagnostics() {
        let locked = SecretServiceError::Service(ServiceError::IsLocked(
            "sensitive backend detail".to_owned(),
        ));
        let mapped = map_secret_error(&locked, ErrorStage::SecretServiceRead);
        assert_eq!(mapped.code(), "WB-LNX-006");
        assert!(mapped.retryable());
        assert!(!format!("{mapped:?}").contains("sensitive backend detail"));

        let missing = SecretServiceError::NotFound("private collection".to_owned());
        let mapped = map_secret_error(&missing, ErrorStage::SecretServiceRead);
        assert_eq!(mapped.code(), "WB-LNX-007");
        assert!(!format!("{mapped:?}").contains("private collection"));
    }

    #[test]
    fn path_binding_rejects_copied_database_location() {
        let key = [17; 32];
        let first = path_binding(&key, Path::new("/private/store-a/state.db")).unwrap();
        let second = path_binding(&key, Path::new("/private/store-b/state.db")).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn open_reconciliation_keeps_external_record_when_finalization_fails() {
        let (mut connection, root, next, _) = pending_structured_commit();
        let metadata = load_metadata(&connection).unwrap();
        let _pending = external_write::begin(&connection, [1; 32], [2; 32]).unwrap();
        connection.execute_batch("CREATE TRIGGER fail_finalize BEFORE UPDATE ON repository_metadata BEGIN SELECT RAISE(ABORT, 'injected'); END;").unwrap();
        assert!(
            reconcile_open(
                &mut connection,
                &metadata,
                [2; 32],
                next,
                profile(),
                &root.anchor_key,
                root.path_binding,
            )
            .is_err()
        );
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM external_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(load_metadata(&connection).unwrap().phase, 1);
        assert_eq!(load_metadata(&connection).unwrap().current, next);
        connection
            .execute_batch("DROP TRIGGER fail_finalize;")
            .unwrap();
        let (_, status) = reconcile_open(
            &mut connection,
            &metadata,
            [2; 32],
            next,
            profile(),
            &root.anchor_key,
            root.path_binding,
        )
        .unwrap();
        assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM external_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(load_metadata(&connection).unwrap().phase, 0);
    }

    #[test]
    fn open_reconciliation_old_root_keeps_candidate_and_uncertainty() {
        let (mut connection, root, next, claim) = pending_structured_commit();
        let metadata = load_metadata(&connection).unwrap();
        let _pending = external_write::begin(&connection, [1; 32], [2; 32]).unwrap();
        let failure = reconcile_open(
            &mut connection,
            &metadata,
            [1; 32],
            root.anchor,
            profile(),
            &root.anchor_key,
            root.path_binding,
        )
        .unwrap_err();
        assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM external_write", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(load_metadata(&connection).unwrap().phase, 1);
        let HistoryMode::Structured(pending) =
            load_history(&connection, profile(), &root.anchor_key, next).unwrap()
        else {
            panic!("candidate lost")
        };
        assert!(pending.has_prekey_claim(claim));
    }

    #[test]
    fn structured_pending_commit_replays_then_rolls_back_with_old_root() {
        let (mut connection, root, next, claim) = pending_structured_commit();
        let HistoryMode::Structured(pending) =
            load_history(&connection, profile(), &root.anchor_key, next).unwrap()
        else {
            panic!("pending structured history was not reconstructed");
        };
        assert!(pending.has_prekey_claim(claim));
        let metadata = load_metadata(&connection).unwrap();
        let (anchor, status) = reconcile(
            &mut connection,
            &metadata,
            root.anchor,
            profile(),
            &root.anchor_key,
        )
        .unwrap();
        assert_eq!(anchor, root.anchor);
        assert_eq!(status, RecoveryStatus::RolledBackUnanchoredCommit);
        let HistoryMode::Empty(recovered) =
            load_history(&connection, profile(), &root.anchor_key, anchor).unwrap()
        else {
            panic!("rolled-back history was not empty");
        };
        assert!(!recovered.has_prekey_claim(claim));
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM structured_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn structured_pending_commit_replays_then_finalizes_with_new_root() {
        let (mut connection, root, next, claim) = pending_structured_commit();
        let metadata = load_metadata(&connection).unwrap();
        let (anchor, status) = reconcile(
            &mut connection,
            &metadata,
            next,
            profile(),
            &root.anchor_key,
        )
        .unwrap();
        assert_eq!(anchor, next);
        assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
        let HistoryMode::Structured(recovered) =
            load_history(&connection, profile(), &root.anchor_key, anchor).unwrap()
        else {
            panic!("finalized history was not structured");
        };
        assert!(recovered.has_prekey_claim(claim));
        assert_eq!(load_metadata(&connection).unwrap().phase, 0);
    }

    #[test]
    fn interrupted_crypto_erasure_rolls_back_or_finalizes_from_external_anchor() {
        let (mut rollback, root, content_anchor, _, target) = pending_crypto_erasure();
        let metadata = load_metadata(&rollback).unwrap();
        let (anchor, status) = reconcile(
            &mut rollback,
            &metadata,
            content_anchor,
            profile(),
            &root.anchor_key,
        )
        .unwrap();
        assert_eq!(status, RecoveryStatus::RolledBackUnanchoredCommit);
        let HistoryMode::Structured(model) =
            load_history(&rollback, profile(), &root.anchor_key, anchor).unwrap()
        else {
            panic!("rolled-back deletion did not retain structured state");
        };
        assert!(model.has_content_material(target));
        assert!(!model.has_tombstone(target));

        let (mut finalize, root, _, deletion_anchor, target) = pending_crypto_erasure();
        let metadata = load_metadata(&finalize).unwrap();
        let (anchor, status) = reconcile(
            &mut finalize,
            &metadata,
            deletion_anchor,
            profile(),
            &root.anchor_key,
        )
        .unwrap();
        assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
        let HistoryMode::Structured(model) =
            load_history(&finalize, profile(), &root.anchor_key, anchor).unwrap()
        else {
            panic!("finalized deletion did not retain structured state");
        };
        assert!(!model.has_content_material(target));
        assert!(model.has_tombstone(target));
        let rows: i64 = finalize
            .query_row("SELECT COUNT(*) FROM structured_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 1);
    }

    #[test]
    fn finalized_snapshot_crypto_erasure_removes_superseded_content_material() {
        let root = consistent_root();
        let mut connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        let mut model = empty_contract_model(profile(), root.anchor).unwrap();
        let target = OpaqueStateHandle::from_opaque_bytes([81; 32]).unwrap();
        let content_canary = vec![0xa5; 48];
        let key_canary = vec![0xb6; 48];
        let first = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                wobbegong_secure_repository::EncryptedContentRecord::new(
                    target,
                    SealedState::from_sealed_bytes(&content_canary).unwrap(),
                    SealedState::from_sealed_bytes(&key_canary).unwrap(),
                ),
            )],
        )
        .unwrap();
        let first_anchor = evidence_anchor(model.transact(first).unwrap().anchor());
        let first_snapshot = encode_snapshot_v1(&model).unwrap();
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            first_anchor,
            anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), first_anchor).unwrap(),
            first_snapshot.as_bytes(),
        )
        .unwrap();
        finalize_pending(&mut connection, first_anchor).unwrap();

        let tombstone = wobbegong_secure_repository::TombstoneRecord::new(
            target,
            SealedState::from_sealed_bytes(&[0xc7; 48]).unwrap(),
        );
        let second = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::CryptoEraseOwned { target, tombstone }],
        )
        .unwrap();
        let second_anchor = evidence_anchor(model.transact(second).unwrap().anchor());
        let second_snapshot = encode_snapshot_v1(&model).unwrap();
        stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            first_anchor,
            second_anchor,
            anchor_mac(&root.anchor_key, profile(), first_anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), second_anchor).unwrap(),
            second_snapshot.as_bytes(),
        )
        .unwrap();
        finalize_pending(&mut connection, second_anchor).unwrap();

        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM structured_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(rows, 1);
        let retained: Vec<u8> = connection
            .query_row(
                "SELECT snapshot_bytes FROM structured_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !retained
                .windows(content_canary.len())
                .any(|window| window == content_canary)
        );
        assert!(
            !retained
                .windows(key_canary.len())
                .any(|window| window == key_canary)
        );
        let HistoryMode::Structured(recovered) =
            load_history(&connection, profile(), &root.anchor_key, second_anchor).unwrap()
        else {
            panic!("final snapshot was not reconstructed");
        };
        assert!(!recovered.has_content_material(target));
        assert!(recovered.has_tombstone(target));
    }

    #[test]
    fn structured_sql_stage_rolls_back_if_metadata_cannot_enter_pending_phase() {
        let root = consistent_root();
        let mut connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        connection
            .execute_batch(
                "CREATE TRIGGER reject_pending_metadata
                 BEFORE UPDATE ON repository_metadata
                 BEGIN SELECT RAISE(ABORT, 'injected'); END;",
            )
            .unwrap();
        let claim = OpaqueStateHandle::from_opaque_bytes([72; 32]).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            root.anchor.as_store_anchor(),
            vec![RepositoryMutation::ConsumePrekey(claim)],
        )
        .unwrap();
        let mut model = empty_contract_model(profile(), root.anchor).unwrap();
        let next = evidence_anchor(model.transact(transaction).unwrap().anchor());
        let snapshot = encode_snapshot_v1(&model).unwrap();
        let result = stage_structured_snapshot(
            &mut connection,
            profile(),
            &root.anchor_key,
            root.anchor,
            next,
            anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
            anchor_mac(&root.anchor_key, profile(), next).unwrap(),
            snapshot.as_bytes(),
        );
        assert_eq!(
            result.unwrap_err().code(),
            ErrorKind::DatabaseCorrupt.code()
        );
        let count: i64 = connection
            .query_row("SELECT COUNT(*) FROM structured_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
        assert_eq!(load_metadata(&connection).unwrap().phase, 0);
    }

    #[test]
    fn pending_commit_with_unrelated_external_anchor_is_fenced() {
        let (mut connection, root, next, _) = pending_structured_commit();
        let unrelated = EvidenceAnchor::new(
            next.generation(),
            next.writer_epoch(),
            AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap(),
        );
        let metadata = load_metadata(&connection).unwrap();
        let failure = reconcile(
            &mut connection,
            &metadata,
            unrelated,
            profile(),
            &root.anchor_key,
        )
        .unwrap_err();
        assert_eq!(failure.code(), ErrorKind::AnchorMismatch.code());
        assert_eq!(load_metadata(&connection).unwrap().phase, 1);
    }

    #[test]
    fn missing_corrupt_or_mixed_structured_history_fails_closed() {
        let (connection, root, next, _) = pending_structured_commit();
        connection
            .execute("DELETE FROM structured_snapshots", [])
            .unwrap();
        assert!(load_history(&connection, profile(), &root.anchor_key, next).is_err());

        let (connection, root, next, _) = pending_structured_commit();
        connection
            .execute(
                "UPDATE structured_snapshots SET snapshot_bytes = zeroblob(64)",
                [],
            )
            .unwrap();
        assert!(load_history(&connection, profile(), &root.anchor_key, next).is_err());

        let (connection, root, next, _) = pending_structured_commit();
        connection
            .execute(
                "INSERT INTO sealed_commits (generation, sealed_state) VALUES (2, x'01')",
                [],
            )
            .unwrap();
        assert!(load_history(&connection, profile(), &root.anchor_key, next).is_err());
    }

    #[test]
    fn schema_one_migrates_atomically_without_changing_anchor() {
        let root = consistent_root();
        let connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        connection
            .execute_batch(
                "DROP TABLE structured_snapshots;
                 DROP TABLE structured_commits;
                 DROP TABLE external_write;
                 PRAGMA user_version = 1;",
            )
            .unwrap();
        migrate_schema(&connection, profile(), root.anchor).unwrap();
        validate_schema(&connection, profile()).unwrap();
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    }

    #[test]
    fn schema_four_pending_migration_keeps_old_root_uncertainty() {
        let (mut connection, root, next, claim) = pending_structured_commit();
        connection
            .execute_batch("DROP TABLE external_write;")
            .unwrap();
        connection
            .execute_batch(external_write::LEGACY_TABLE_SQL)
            .unwrap();
        connection.pragma_update(None, "user_version", 4).unwrap();
        connection
            .execute(
                "INSERT INTO external_write VALUES(1,?1,?2)",
                params![[1u8; 32].as_slice(), [2u8; 32].as_slice()],
            )
            .unwrap();
        migrate_schema(&connection, profile(), root.anchor).unwrap();
        validate_schema(&connection, profile()).unwrap();
        let metadata = load_metadata(&connection).unwrap();
        assert_eq!(
            reconcile_open(
                &mut connection,
                &metadata,
                [1; 32],
                root.anchor,
                profile(),
                &root.anchor_key,
                root.path_binding,
            )
            .unwrap_err()
            .code(),
            ErrorKind::AmbiguousCommit.code()
        );
        let HistoryMode::Structured(pending) =
            load_history(&connection, profile(), &root.anchor_key, next).unwrap()
        else {
            panic!("candidate lost")
        };
        assert!(pending.has_prekey_claim(claim));
    }

    #[test]
    fn schema_three_clean_store_migrates_without_an_external_write() {
        let root = consistent_root();
        let connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        connection
            .execute_batch("DROP TABLE external_write; PRAGMA user_version = 3;")
            .unwrap();
        migrate_schema(&connection, profile(), root.anchor).unwrap();
        validate_schema(&connection, profile()).unwrap();
        external_write::reconcile(&connection, root.fingerprint().unwrap()).unwrap();
        assert_eq!(load_metadata(&connection).unwrap().current, root.anchor);
    }

    #[test]
    fn legacy_pending_migration_refuses_prior_root_without_mutating_candidate() {
        {
            let version = 3;
            let (connection, root, next, claim) = pending_structured_commit();
            connection
                .execute_batch("DROP TABLE external_write;")
                .unwrap();
            connection
                .pragma_update(None, "user_version", version)
                .unwrap();
            let before: Vec<u8> = connection
                .query_row(
                    "SELECT snapshot_bytes FROM structured_snapshots",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            for _ in 0..2 {
                let failure = migrate_schema(&connection, profile(), root.anchor).unwrap_err();
                assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
            }
            let retained_version: i64 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap();
            assert_eq!(retained_version, version);
            assert_eq!(load_metadata(&connection).unwrap().phase, 1);
            let after: Vec<u8> = connection
                .query_row(
                    "SELECT snapshot_bytes FROM structured_snapshots",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(before, after);
            let HistoryMode::Structured(pending) =
                load_history(&connection, profile(), &root.anchor_key, next).unwrap()
            else {
                panic!("legacy candidate was removed");
            };
            assert!(pending.has_prekey_claim(claim));
            let tables: i64 = connection
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE name = 'external_write'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(tables, 0);
        }
    }

    #[test]
    fn legacy_opaque_pending_migrates_only_after_the_exact_external_effect() {
        for version in 1..=3 {
            let root = consistent_root();
            let mut connection = Connection::open_in_memory().unwrap();
            initialize_schema(&connection, profile(), &root).unwrap();
            let sealed = SealedState::from_sealed_bytes(b"synthetic legacy candidate").unwrap();
            let next = EvidenceAnchor::new(
                StoreGeneration::new(2).unwrap(),
                root.anchor.writer_epoch(),
                AuthenticatedStoreTip::from_opaque_bytes([73; 32]).unwrap(),
            );
            stage_opaque_commit(
                &mut connection,
                profile(),
                &root.anchor_key,
                root.anchor,
                next,
                anchor_mac(&root.anchor_key, profile(), root.anchor).unwrap(),
                anchor_mac(&root.anchor_key, profile(), next).unwrap(),
                &sealed,
            )
            .unwrap();
            connection
                .execute_batch("DROP TABLE external_write;")
                .unwrap();
            if version <= 2 {
                connection
                    .execute_batch("DROP TABLE structured_snapshots;")
                    .unwrap();
            }
            if version == 1 {
                connection
                    .execute_batch("DROP TABLE structured_commits;")
                    .unwrap();
            }
            connection
                .pragma_update(None, "user_version", version)
                .unwrap();
            let failure = migrate_schema(&connection, profile(), root.anchor).unwrap_err();
            assert_eq!(failure.code(), ErrorKind::AmbiguousCommit.code());
            let retained_version: i64 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap();
            assert_eq!(retained_version, version);
            assert_eq!(load_metadata(&connection).unwrap().phase, 1);
            let retained: Vec<u8> = connection
                .query_row("SELECT sealed_state FROM sealed_commits", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(retained, sealed.as_bytes());
            migrate_schema(&connection, profile(), next).unwrap();
            validate_schema(&connection, profile()).unwrap();
            let metadata = load_metadata(&connection).unwrap();
            let (anchor, status) = reconcile(
                &mut connection,
                &metadata,
                next,
                profile(),
                &root.anchor_key,
            )
            .unwrap();
            assert_eq!(anchor, next);
            assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
            let retained: Vec<u8> = connection
                .query_row("SELECT sealed_state FROM sealed_commits", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(retained, sealed.as_bytes());
        }
    }

    #[test]
    fn schema_three_anchored_pending_migrates_and_finalizes_exact_candidate() {
        let (mut connection, root, next, claim) = pending_structured_commit();
        connection
            .execute_batch("DROP TABLE external_write; PRAGMA user_version = 3;")
            .unwrap();
        migrate_schema(&connection, profile(), next).unwrap();
        validate_schema(&connection, profile()).unwrap();
        let metadata = load_metadata(&connection).unwrap();
        let (anchor, status) = reconcile(
            &mut connection,
            &metadata,
            next,
            profile(),
            &root.anchor_key,
        )
        .unwrap();
        assert_eq!(anchor, next);
        assert_eq!(status, RecoveryStatus::FinalizedAnchoredCommit);
        let HistoryMode::Structured(recovered) =
            load_history(&connection, profile(), &root.anchor_key, anchor).unwrap()
        else {
            panic!("anchored legacy candidate was lost");
        };
        assert!(recovered.has_prekey_claim(claim));
        assert_eq!(load_metadata(&connection).unwrap().phase, 0);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn schema_two_legacy_history_compacts_and_drops_erased_material() {
        let root = consistent_root();
        let mut connection = Connection::open_in_memory().unwrap();
        initialize_schema(&connection, profile(), &root).unwrap();
        let mut model = empty_contract_model(profile(), root.anchor).unwrap();
        let target = OpaqueStateHandle::from_opaque_bytes([91; 32]).unwrap();
        let content_canary = vec![0xd1; 48];
        let key_canary = vec![0xd2; 48];
        let first = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::PutEncryptedContent(
                wobbegong_secure_repository::EncryptedContentRecord::new(
                    target,
                    SealedState::from_sealed_bytes(&content_canary).unwrap(),
                    SealedState::from_sealed_bytes(&key_canary).unwrap(),
                ),
            )],
        )
        .unwrap();
        let first_bytes = encode_transaction_v1(profile(), &first).unwrap();
        let first_anchor = evidence_anchor(model.transact(first).unwrap().anchor());
        let tombstone = wobbegong_secure_repository::TombstoneRecord::new(
            target,
            SealedState::from_sealed_bytes(&[0xd3; 48]).unwrap(),
        );
        let second = RepositoryTransaction::new_canonical(
            profile(),
            model.anchor(),
            vec![RepositoryMutation::CryptoEraseOwned { target, tombstone }],
        )
        .unwrap();
        let second_bytes = encode_transaction_v1(profile(), &second).unwrap();
        let second_anchor = evidence_anchor(model.transact(second).unwrap().anchor());
        let second_mac = anchor_mac(&root.anchor_key, profile(), second_anchor).unwrap();

        connection
            .execute_batch("DROP TABLE structured_snapshots; DROP TABLE external_write; PRAGMA user_version = 2;")
            .unwrap();
        connection
            .execute(
                "INSERT INTO structured_commits (generation, transaction_bytes)
                 VALUES (?1, ?2), (?3, ?4)",
                params![
                    to_sql_generation(first_anchor.generation()).unwrap(),
                    first_bytes.as_bytes(),
                    to_sql_generation(second_anchor.generation()).unwrap(),
                    second_bytes.as_bytes(),
                ],
            )
            .unwrap();
        connection
            .execute(
                "UPDATE repository_metadata SET generation = ?1, writer_epoch = ?2,
                 tip = ?3, anchor_mac = ?4, phase = 0,
                 prior_generation = NULL, prior_writer_epoch = NULL,
                 prior_tip = NULL, prior_anchor_mac = NULL
                 WHERE singleton = 1",
                params![
                    to_sql_generation(second_anchor.generation()).unwrap(),
                    second_anchor.writer_epoch().as_bytes().as_slice(),
                    second_anchor.tip().as_bytes().as_slice(),
                    second_mac.as_slice(),
                ],
            )
            .unwrap();

        migrate_schema(&connection, profile(), second_anchor).unwrap();
        let HistoryMode::Structured(reconstructed) =
            load_history(&connection, profile(), &root.anchor_key, second_anchor).unwrap()
        else {
            panic!("legacy structured history did not reconstruct");
        };
        compact_legacy_structured_history(
            &mut connection,
            profile(),
            &root.anchor_key,
            second_anchor,
            &reconstructed,
        )
        .unwrap();
        let legacy_rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM structured_commits", [], |row| {
                row.get(0)
            })
            .unwrap();
        let snapshots: i64 = connection
            .query_row("SELECT COUNT(*) FROM structured_snapshots", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(legacy_rows, 0);
        assert_eq!(snapshots, 1);
        let retained: Vec<u8> = connection
            .query_row(
                "SELECT snapshot_bytes FROM structured_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            !retained
                .windows(content_canary.len())
                .any(|window| window == content_canary)
        );
        assert!(
            !retained
                .windows(key_canary.len())
                .any(|window| window == key_canary)
        );
        assert!(!reconstructed.has_content_material(target));
        assert!(reconstructed.has_tombstone(target));
    }

    #[tokio::test]
    async fn live_secret_service_sqlcipher_round_trip_when_requested() {
        if std::env::var_os("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST").is_none() {
            return;
        }
        let root = std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").unwrap();
        let database_path = PathBuf::from(root).join("native-storage.db");
        let handle = SecretStoreHandle::generate().unwrap();
        let config = NativeRepositoryConfig::new(&database_path, handle, profile()).unwrap();
        let mut repository = Backend::create(config.clone()).await.unwrap();
        let first = repository.anchor();
        let sealed = SealedState::from_sealed_bytes(b"sealed-test-canary").unwrap();
        let commit = repository.commit(first, &sealed).await.unwrap();
        assert!(!commit.may_report_local_durable());

        let Err(concurrent) = Backend::open(config.clone()).await else {
            panic!("a second writer unexpectedly acquired the repository");
        };
        assert_eq!(concurrent.code(), ErrorKind::ConcurrentWriter.code());
        let committed_generation = commit.anchor().generation();
        drop(repository);
        super::custody_tests::wait_for_handle_release(handle).await;

        let reopened = Backend::open(config).await.unwrap();
        assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
        let recovered = reopened.read_sealed(committed_generation).unwrap().unwrap();
        assert_eq!(recovered.as_bytes(), sealed.as_bytes());

        let structured_path =
            PathBuf::from(std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").unwrap())
                .join("native-structured-storage.db");
        let structured_config = NativeRepositoryConfig::new(
            &structured_path,
            SecretStoreHandle::generate().unwrap(),
            profile(),
        )
        .unwrap();
        let mut structured = Backend::create(structured_config.clone()).await.unwrap();
        let claim = OpaqueStateHandle::from_opaque_bytes([91; 32]).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            profile(),
            structured.anchor().as_store_anchor(),
            vec![RepositoryMutation::ConsumePrekey(claim)],
        )
        .unwrap();
        let evidence = structured
            .commit_transaction(structured.anchor(), transaction)
            .await
            .unwrap();
        assert!(!evidence.may_report_local_durable());
        drop(structured);
        super::custody_tests::wait_for_handle_release(structured_config.secret_handle()).await;
        let reopened = Backend::open(structured_config).await.unwrap();
        assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
        assert!(reopened.contract_model().unwrap().has_prekey_claim(claim));
    }
}
