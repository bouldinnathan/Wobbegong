//! Concrete storage-owned creation/recovery transitions, never human authentication.
use super::{
    Fence, NativeProfileAttachmentV1, NativeRepositoryConfig, ProfileRegistryErrorV1,
    ProfileSlotIntentV1, ProfileSlotV1, Rc, Result, Shared, State,
};
use crate::{ErrorKind, ErrorStage, LinuxStorageError, platform::Backend};
use std::{
    fs::File,
    future::Future,
    time::{Duration, Instant},
};

const CREATION_LIMIT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Phase {
    AwaitingFile,
    ExistingFile,
    FileBound,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Create,
    Resume,
}
impl Mode {
    fn intent(self) -> ProfileSlotIntentV1 {
        match self {
            Self::Create => ProfileSlotIntentV1::CreateNew,
            Self::Resume => ProfileSlotIntentV1::ResumeInitialization,
        }
    }
}

// Not exported: only the fixed native storage creation path can supply its
// still-held exclusively created file. No public callback or caller receipt.
pub(crate) struct Witness {
    shared: Rc<Shared>,
    id: u64,
    slot: ProfileSlotV1,
    deadline: Instant,
    mode: Mode,
}

impl Witness {
    fn timely(&self) -> Result<()> {
        if self.shared.active.get() && Instant::now() < self.deadline {
            Ok(())
        } else {
            Err(ProfileRegistryErrorV1::Unavailable)
        }
    }

    fn phase(&self, state: &State) -> Result<Phase> {
        let attachment = state.attachments[state.index(self.id)?]
            .as_ref()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let slot = state.slots[self.slot.index()]
            .as_ref()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        if attachment.selected != Some(self.slot)
            || slot.owner != Some(self.id)
            || slot.intent != self.mode.intent()
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        slot.creation.ok_or(ProfileRegistryErrorV1::Unavailable)
    }

    fn check_registry(&self) -> Result<()> {
        let mut fence = Fence {
            shared: &self.shared,
            armed: true,
        };
        self.timely()?;
        self.shared.run(|state| self.phase(state).map(|_| ()))?;
        self.timely()?;
        fence.armed = false;
        Ok(())
    }

    pub(crate) fn check(&self) -> std::result::Result<(), LinuxStorageError> {
        self.check_registry().map_err(storage_error)
    }

    pub(crate) fn check_file_intent(
        &self,
        fresh: bool,
    ) -> std::result::Result<(), LinuxStorageError> {
        let mut fence = Fence {
            shared: &self.shared,
            armed: true,
        };
        self.timely().map_err(storage_error)?;
        self.shared
            .run(|state| {
                let expected = if fresh {
                    Phase::AwaitingFile
                } else {
                    Phase::ExistingFile
                };
                if self.phase(state)? != expected {
                    return Err(ProfileRegistryErrorV1::Unavailable);
                }
                Ok(())
            })
            .map_err(storage_error)?;
        self.timely().map_err(storage_error)?;
        fence.armed = false;
        Ok(())
    }

    pub(crate) fn bind_created(&self, file: &File) -> std::result::Result<(), LinuxStorageError> {
        self.bind(file).map_err(storage_error)
    }

    pub(crate) fn confirm_existing(
        &self,
        file: &File,
    ) -> std::result::Result<(), LinuxStorageError> {
        self.confirm(file).map_err(storage_error)
    }

    fn confirm(&self, file: &File) -> Result<()> {
        let mut fence = Fence {
            shared: &self.shared,
            armed: true,
        };
        self.timely()?;
        self.shared.run(|state| {
            if self.mode != Mode::Resume || self.phase(state)? != Phase::ExistingFile {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            let slot = state.slots[self.slot.index()]
                .as_mut()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            // Keep the original descriptor pin. Authentication of an existing
            // database never licenses a pathname refresh or replacement inode.
            slot.pin
                .check_existing(&state.scope, slot.config.database_path(), file)?;
            slot.creation = Some(Phase::FileBound);
            Ok(())
        })?;
        self.timely()?;
        fence.armed = false;
        Ok(())
    }

    fn bind(&self, file: &File) -> Result<()> {
        let mut fence = Fence {
            shared: &self.shared,
            armed: true,
        };
        self.timely()?;
        {
            // The named file has just appeared, so Shared::run's ordinary
            // absence check must not run first. Only this one-shot transition
            // substitutes a backend-held file check; every other pin stays exact.
            let mut state = self
                .shared
                .state
                .try_borrow_mut()
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            let state = state.as_mut().ok_or(ProfileRegistryErrorV1::Unavailable)?;
            state.scope.check()?;
            if self.phase(state)? != Phase::AwaitingFile {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            for (index, slot) in state.slots.iter().enumerate() {
                if index != self.slot.index()
                    && let Some(slot) = slot
                {
                    slot.pin
                        .check(&state.scope, slot.config.database_path(), slot.pin_intent())?;
                }
            }
            let slot = state.slots[self.slot.index()]
                .as_mut()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            let pin = slot
                .pin
                .bind_created(&state.scope, slot.config.database_path(), file)?;
            slot.pin = pin;
            slot.creation = Some(Phase::FileBound);
            state.check()?;
        }
        self.timely()?;
        fence.armed = false;
        Ok(())
    }
}

fn storage_error(_: ProfileRegistryErrorV1) -> LinuxStorageError {
    LinuxStorageError::new(ErrorKind::RepositoryFenced, ErrorStage::Configure)
}

struct Creation {
    witness: Witness,
    attachment: Option<NativeProfileAttachmentV1>,
}
impl Creation {
    fn begin(
        attachment: NativeProfileAttachmentV1,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> Result<(Self, NativeRepositoryConfig)> {
        Self::begin_mode(attachment, slot, deadline, Mode::Create)
    }

    fn begin_mode(
        attachment: NativeProfileAttachmentV1,
        slot: ProfileSlotV1,
        deadline: Instant,
        mode: Mode,
    ) -> Result<(Self, NativeRepositoryConfig)> {
        if Instant::now() >= deadline {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let config = attachment.run(|state, id| {
            if state.selection(id)?.is_some() {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            let selected = state.select(id, slot)?;
            if selected.intent != mode.intent() {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            let slot = state.slots[slot.index()]
                .as_mut()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            slot.creation = Some(if slot.pin.is_present() {
                Phase::ExistingFile
            } else {
                Phase::AwaitingFile
            });
            Ok(slot.config.clone())
        })?;
        let creation = Self {
            witness: Witness {
                shared: Rc::clone(&attachment.shared),
                id: attachment.id,
                slot,
                deadline,
                mode,
            },
            attachment: Some(attachment),
        };
        creation.witness.check_registry()?;
        Ok((creation, config))
    }

    fn finish(mut self) -> Result<NativeProfileAttachmentV1> {
        self.witness.check_registry()?;
        self.witness.shared.run(|state| {
            if self.witness.phase(state)? != Phase::FileBound {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            let slot = state.slots[self.witness.slot.index()]
                .as_mut()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            slot.intent = ProfileSlotIntentV1::ResumeInitialization;
            slot.creation = None;
            state.deselect(state.index(self.witness.id)?)
        })?;
        self.witness.timely()?;
        self.attachment
            .take()
            .ok_or(ProfileRegistryErrorV1::Unavailable)
    }
}
impl Drop for Creation {
    fn drop(&mut self) {
        if self.attachment.is_some() {
            // No file/secret deletion and no implicit retry or pin refresh.
            self.witness.shared.close();
        }
    }
}

impl NativeProfileAttachmentV1 {
    /// Explicitly resume pending custodied creation through the same owner.
    ///
    /// Requires unselected `ResumeInitialization` intent, the original pending
    /// path-bound generation-one root with wrapping keys, and either the pinned
    /// absence or the exact pinned authenticated empty database. No new custody
    /// keys, replacement file, genesis, implicit fallback or pin refresh occurs.
    /// Success returns the same unselected `ResumeInitialization` owner only
    /// after checked native retirement. An already ready root is refused and
    /// requires the separate initialization or identity-reconciliation operation.
    ///
    /// The original deadline is capped at 30 seconds from invocation. Checks are
    /// cooperative, not hard real-time I/O preemption. Started cancellation or
    /// failure fences ownership and retains uncertain state for explicit recovery.
    /// This separate evidence API is not human authentication or GUI admission.
    /// # Errors
    /// Wrong intent, missing/legacy/ready root, nonpristine or substituted state,
    /// custody/ownership/deadline loss or uncertain cleanup refuses.
    pub fn resume_repository_creation(
        self,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self>> {
        let deadline = deadline.min(Instant::now() + CREATION_LIMIT);
        async move {
            let (creation, config) = Creation::begin_mode(self, slot, deadline, Mode::Resume)?;
            let backend = Backend::resume_profile_creation(config, &creation.witness)
                .await
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            creation.witness.check_registry()?;
            backend
                .close_created_profile(&creation.witness)
                .await
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            creation.finish()
        }
    }

    /// Create one empty custodied repository through an unselected attachment.
    ///
    /// Separately opt-in evidence API for a future authenticated native core,
    /// never a GUI command or proof of human approval. Consumes the sole owner;
    /// no raw configuration, repository, key or callback is returned. Success
    /// returns the same unselected attachment with this slot explicitly requiring
    /// `ResumeInitialization`, not an installed endpoint identity or unlocked view.
    /// The native writer/handle reservation is retired before that publication.
    ///
    /// The caller's original deadline is retained and capped at 30 seconds from
    /// this call, not first polling. Passing an expired deadline cannot start I/O.
    /// Checks are cooperative boundaries, not hard real-time filesystem/I/O
    /// preemption. The caller must continue driving or cancel the owned future.
    /// Dropping a started operation fences the registry and retains any uncertain
    /// on-disk/custody state for explicit reconciliation; it never retries creation.
    /// # Errors
    /// Selected owner, non-creation intent, conflict, stale scope/topology,
    /// custody/storage failure, cancellation, deadline or uncertain cleanup.
    pub fn create_repository(
        self,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> impl Future<Output = Result<Self>> {
        let deadline = deadline.min(Instant::now() + CREATION_LIMIT);
        async move {
            let (creation, config) = Creation::begin(self, slot, deadline)?;
            let backend = Backend::create_profile(config, &creation.witness)
                .await
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            creation.witness.check_registry()?;
            backend
                .close_created_profile(&creation.witness)
                .await
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            creation.finish()
        }
    }
}

#[cfg(test)]
#[path = "profile_creation_native_tests.rs"]
mod native_tests;
#[cfg(test)]
#[path = "profile_creation_tests.rs"]
mod tests;
