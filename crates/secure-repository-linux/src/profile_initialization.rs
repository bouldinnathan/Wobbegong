//! Profile-owned, one-shot genesis storage; never a human-authentication receipt.
use super::{
    Fence, NativeProfileAttachmentV1, NativeRepositoryConfig, ProfileRegistryErrorV1,
    ProfileSlotIntentV1, ProfileSlotV1, Rc, Result, Shared, State,
};
use crate::{ErrorKind, ErrorStage, EvidenceAnchor, LinuxStorageError, platform::Backend};
use std::{
    fmt,
    future::Future,
    time::{Duration, Instant},
};
use wobbegong_secure_repository::{
    RepositoryContractModel, RepositoryProfile, RepositoryTransaction,
};

const INITIALIZATION_LIMIT: Duration = Duration::from_secs(30);
const LOST: ProfileRegistryErrorV1 = ProfileRegistryErrorV1::Unavailable;

// A clone retains checks only, never an attachment, public authority or config.
#[derive(Clone)]
pub(crate) struct Witness {
    shared: Rc<Shared>,
    id: u64,
    slot: ProfileSlotV1,
    deadline: Instant,
}
impl Witness {
    fn reserved(&self, state: &State) -> Result<()> {
        let owner = state.attachments[state.index(self.id)?]
            .as_ref()
            .ok_or(LOST)?;
        let slot = state.slots[self.slot.index()].as_ref().ok_or(LOST)?;
        if owner.selected != Some(self.slot)
            || slot.owner != Some(self.id)
            || slot.intent != ProfileSlotIntentV1::ResumeInitialization
            || !slot.initializing
            || slot.creation.is_some()
        {
            return Err(LOST);
        }
        Ok(())
    }
    fn timely(&self) -> Result<()> {
        if self.shared.active.get() && Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(LOST)
        }
    }
    fn current(&self) -> Result<()> {
        let mut fence = Fence {
            shared: &self.shared,
            armed: true,
        };
        self.timely()?;
        self.shared.run(|state| self.reserved(state))?;
        self.timely()?;
        fence.armed = false;
        Ok(())
    }
    pub(crate) fn check(&self) -> std::result::Result<(), LinuxStorageError> {
        self.current()
            .map_err(|_| LinuxStorageError::new(ErrorKind::RepositoryFenced, ErrorStage::Configure))
    }
}

struct Operation {
    witness: Witness,
    attachment: Option<NativeProfileAttachmentV1>,
}
impl Operation {
    fn begin(
        attachment: NativeProfileAttachmentV1,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> Result<(Self, NativeRepositoryConfig)> {
        if Instant::now() >= deadline {
            return Err(LOST);
        }
        let config = attachment.run(|state, id| {
            if state.selection(id)?.is_some() {
                return Err(LOST);
            }
            if state.select(id, slot)?.intent != ProfileSlotIntentV1::ResumeInitialization {
                return Err(LOST);
            }
            let selected = state.slots[slot.index()].as_mut().ok_or(LOST)?;
            // Resume intent can pin absence for reconciliation elsewhere. This
            // operation opens only an already-present exact ready repository.
            selected.pin.check(
                &state.scope,
                selected.config.database_path(),
                ProfileSlotIntentV1::OpenExisting,
            )?;
            selected.initializing = true;
            Ok(selected.config.clone())
        })?;
        let operation = Self {
            witness: Witness {
                shared: Rc::clone(&attachment.shared),
                id: attachment.id,
                slot,
                deadline,
            },
            attachment: Some(attachment),
        };
        operation.witness.current()?;
        Ok((operation, config))
    }
    fn finish(mut self) -> Result<NativeProfileAttachmentV1> {
        self.witness.current()?;
        self.witness.shared.run(|state| {
            self.witness.reserved(state)?;
            let slot = state.slots[self.witness.slot.index()]
                .as_mut()
                .ok_or(LOST)?;
            slot.initializing = false;
            slot.intent = ProfileSlotIntentV1::OpenExisting;
            state.deselect(state.index(self.witness.id)?)
        })?;
        self.witness.timely()?;
        self.attachment.take().ok_or(LOST)
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        if self.attachment.is_some() {
            self.witness.shared.close();
        }
    }
}

fn pristine(model: &RepositoryContractModel) -> Result<()> {
    let anchor = model.anchor();
    if anchor.generation().get() != 1
        || model.profile() != RepositoryProfile::new(1, 1).map_err(|_| LOST)?
    {
        return Err(LOST);
    }
    if !model.has_no_records() {
        return Err(LOST);
    }
    Ok(())
}

// Storage structure only. The endpoint must restore and authenticate the roles
// and complete history with actual custodied keys before reporting success.
fn initialized(model: &RepositoryContractModel, expected: EvidenceAnchor) -> Result<()> {
    if model.profile() != RepositoryProfile::new(1, 1).map_err(|_| LOST)?
        || model.anchor() != expected.as_store_anchor()
        || expected.generation().get() < 2
        || model.identity_state().is_none()
        || model.identity_history_state().is_none()
    {
        return Err(LOST);
    }
    Ok(())
}

/// Narrow evidence-only storage owner for one first-device genesis transaction.
/// No raw repository, configuration, native handle or key getter is provided.
/// The trusted synchronous key-borrow seam mirrors the existing repository API;
/// Rust callers can copy borrowed keys, so this is not a plugin sandbox.
/// It neither authenticates a person nor authorizes a GUI or private output.
pub struct NativeProfileInitializationStoreV1 {
    // Native resources die before the unique attachment reservation is released.
    backend: Option<Backend>,
    operation: Operation,
    ready_anchor: Option<EvidenceAnchor>,
}
impl fmt::Debug for NativeProfileInitializationStoreV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileInitializationStoreV1([redacted])")
    }
}
impl Drop for NativeProfileInitializationStoreV1 {
    fn drop(&mut self) {
        if self.operation.attachment.is_some() {
            self.operation.witness.shared.close();
        }
    }
}
impl NativeProfileAttachmentV1 {
    /// Consume an unselected owner and open its exact ready, pristine
    /// `ResumeInitialization` repository. This never creates or rebinds a file.
    /// The deadline is capped at 30 seconds from invocation, not first polling.
    /// Started cancellation fences the registry and retains uncertain state.
    /// # Errors
    /// Wrong intent, used owner, stale topology, nonpristine/locked custody,
    /// deadline or any native failure refuses without returning authority.
    pub fn open_initialization(
        self,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> impl Future<Output = Result<NativeProfileInitializationStoreV1>> {
        let deadline = deadline.min(Instant::now() + INITIALIZATION_LIMIT);
        async move {
            let (operation, config) = Operation::begin(self, slot, deadline)?;
            let backend = Backend::open_initialization(config, operation.witness.clone())
                .await
                .map_err(|_| LOST)?;
            operation.witness.current()?;
            pristine(backend.contract_model().map_err(|_| LOST)?)?;
            operation.witness.current()?;
            Ok(NativeProfileInitializationStoreV1 {
                backend: Some(backend),
                operation,
                ready_anchor: None,
            })
        }
    }

    /// Open only an existing, initialized `ResumeInitialization` repository for
    /// explicit interrupted-outcome reconciliation. Original pins and the
    /// invocation-capped deadline remain checked. Native pending-commit recovery
    /// may complete or roll back its original journal; no new genesis, keys,
    /// missing file or caller-chosen transaction can be created by this owner.
    /// The endpoint must still authenticate existing roles through the trusted
    /// synchronous key-borrow seam. No human or private-output permission follows.
    /// # Errors
    /// Wrong intent, missing/empty/invalid state, stale ownership or native failure
    /// refuses and retains uncertain state. Started cancellation fences ownership.
    pub fn open_identity_reconciliation(
        self,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> impl Future<Output = Result<NativeProfileReconciliationStoreV1>> {
        let deadline = deadline.min(Instant::now() + INITIALIZATION_LIMIT);
        async move {
            let (operation, config) = Operation::begin(self, slot, deadline)?;
            let backend = Backend::open_initialization(config, operation.witness.clone())
                .await
                .map_err(|_| LOST)?;
            operation.witness.current()?;
            let expected = backend.anchor();
            initialized(backend.contract_model().map_err(|_| LOST)?, expected)?;
            operation.witness.current()?;
            Ok(NativeProfileReconciliationStoreV1 {
                inner: NativeProfileInitializationStoreV1 {
                    backend: Some(backend),
                    operation,
                    ready_anchor: Some(expected),
                },
            })
        }
    }
}
impl NativeProfileInitializationStoreV1 {
    /// Return the observed anchor only after current owner/topology checks.
    /// # Errors
    /// Lost ownership, deadline, topology or native state refuses.
    pub fn anchor(&self) -> Result<EvidenceAnchor> {
        self.operation.witness.current()?;
        Ok(self.backend.as_ref().ok_or(LOST)?.anchor())
    }

    /// Borrow actual custodied keys for existing trusted synchronous endpoint
    /// preparation/restoration. Effects must stay staged until this succeeds.
    /// No async provider, caller authentication result or keys are accepted.
    /// Reentrant revocation and cancellation fence the operation and its result.
    /// # Errors
    /// Any ownership/custody/anchor failure refuses and fences the registry.
    pub async fn with_endpoint_wrapping_keys<T>(
        &mut self,
        operation: impl FnOnce(&RepositoryContractModel, [&[u8; 32]; 3]) -> T,
    ) -> Result<T> {
        let shared = Rc::clone(&self.operation.witness.shared);
        let mut fence = Fence {
            shared: &shared,
            armed: true,
        };
        self.operation.witness.current()?;
        let backend = self.backend.as_mut().ok_or(LOST)?;
        let result = backend
            .with_endpoint_wrapping_keys(backend.anchor(), operation)
            .await
            .map_err(|_| LOST)?;
        self.operation.witness.current()?;
        fence.armed = false;
        Ok(result)
    }

    /// Commit exactly one canonical genesis-shaped transaction against the
    /// actually opened pristine store. This checks storage structure, not the
    /// cryptographic validity of endpoint ciphertext or human authorization.
    /// The endpoint must authenticate restored roles before publishing success.
    /// # Errors
    /// Wrong shape, repeats, stale anchor, cancellation or uncertainty fences
    /// the registry; it never retries or discards retained state.
    pub async fn commit_initialization(
        &mut self,
        transaction: RepositoryTransaction,
    ) -> Result<()> {
        let shared = Rc::clone(&self.operation.witness.shared);
        let mut fence = Fence {
            shared: &shared,
            armed: true,
        };
        self.operation.witness.current()?;
        if self.ready_anchor.is_some() || !transaction.is_identity_initialization_v1() {
            return Err(LOST);
        }
        let backend = self.backend.as_mut().ok_or(LOST)?;
        pristine(backend.contract_model().map_err(|_| LOST)?)?;
        let expected = backend.anchor();
        backend
            .commit_transaction(expected, transaction)
            .await
            .map_err(|_| LOST)?;
        self.operation.witness.current()?;
        self.ready_anchor = Some(backend.anchor());
        fence.armed = false;
        Ok(())
    }

    /// Reauthenticate the committed store, retire native resources, and return
    /// the same unselected owner with `OpenExisting` storage intent. That intent
    /// is not a validated endpoint identity, unlock or human-auth receipt.
    /// No success flag, replacement config, external receipt or pin is accepted.
    /// # Errors
    /// No completed genesis, stale custody/owner/deadline or uncertain cleanup
    /// fences the registry. Private stores and custody records are retained.
    pub async fn finish(self) -> Result<NativeProfileAttachmentV1> {
        if self.ready_anchor.ok_or(LOST)?.generation().get() != 2 {
            return Err(LOST);
        }
        self.retire().await
    }

    async fn retire(mut self) -> Result<NativeProfileAttachmentV1> {
        self.operation.witness.current()?;
        let expected = self.ready_anchor.ok_or(LOST)?;
        let backend = self.backend.as_mut().ok_or(LOST)?;
        backend
            .verify_secure_state(expected)
            .await
            .map_err(|_| LOST)?;
        self.operation.witness.current()?;
        initialized(backend.contract_model().map_err(|_| LOST)?, expected)?;
        self.backend
            .take()
            .ok_or(LOST)?
            .close_profile(None)
            .await
            .map_err(|_| LOST)?;
        // Move only the unique owner out; the store's Drop must remain armed
        // throughout cleanup and cannot publish after cancellation or expiry.
        self.operation.witness.current()?;
        let attachment = self.operation.attachment.take().ok_or(LOST)?;
        Operation {
            witness: self.operation.witness.clone(),
            attachment: Some(attachment),
        }
        .finish()
    }
}

/// Existing-state reconciliation owner with no transaction or creation API.
/// It retains the same native writer/custody and registry checks as initialization,
/// but can only borrow keys for trusted synchronous endpoint authentication and
/// retire. Native journal reconciliation is not a new application transaction.
/// This is trusted Rust, not a sandbox, endpoint validator or human permit.
pub struct NativeProfileReconciliationStoreV1 {
    inner: NativeProfileInitializationStoreV1,
}
impl fmt::Debug for NativeProfileReconciliationStoreV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileReconciliationStoreV1([redacted])")
    }
}
impl NativeProfileReconciliationStoreV1 {
    /// Observe the existing native anchor under current ownership checks.
    /// # Errors
    /// Stale owner, topology, deadline or native state refuses.
    pub fn anchor(&self) -> Result<EvidenceAnchor> {
        self.inner.anchor()
    }

    /// Borrow existing custodied keys to authenticate retained endpoint roles.
    /// Reentrant revocation or cancelled borrowed work fences ownership, even
    /// if the caller retains this store. No new application transaction is admitted.
    /// # Errors
    /// Any custody, ownership, deadline or state failure refuses the result.
    pub async fn with_endpoint_wrapping_keys<T>(
        &mut self,
        operation: impl FnOnce(&RepositoryContractModel, [&[u8; 32]; 3]) -> T,
    ) -> Result<T> {
        self.inner.with_endpoint_wrapping_keys(operation).await
    }

    /// Recheck native state and retire writer/custody before returning the same
    /// unselected owner with in-memory `OpenExisting` intent. This checks storage,
    /// not endpoint cryptography, a human ceremony or installed configuration.
    /// # Errors
    /// Stale custody/owner/deadline or uncertain cleanup fences the registry;
    /// retained state is not deleted, recreated or retried.
    pub async fn finish(self) -> Result<NativeProfileAttachmentV1> {
        self.inner.retire().await
    }
}

#[cfg(test)]
#[path = "profile_initialization_tests.rs"]
mod tests;
