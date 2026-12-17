//! Private narrowing counter; never custody, a snapshot reader or write permission.
use super::{NativeLifecycleControllerV1, NativeLifecycleErrorV1};
use std::{
    cell::Cell,
    rc::{Rc, Weak},
};

pub(super) struct Owner(Rc<Cell<Option<u64>>>);
pub(super) type WeakOwner = Weak<Cell<Option<u64>>>;
#[derive(Clone)]
pub(super) struct Fence {
    owner: WeakOwner,
    generation: u64,
}
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum MutationPhase {
    Armed,
    Entered(u64),
    Failed,
}
/// Restriction only: the same weak snapshot through one serialized dispatch.
/// It cannot refresh a snapshot, hold custody or authorize any command.
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(super) struct Mutation {
    original: Fence,
    phase: Cell<MutationPhase>,
}
impl Owner {
    pub(super) fn new() -> Self {
        Self(Rc::new(Cell::new(Some(0))))
    }
    pub(super) fn weak(&self) -> WeakOwner {
        Rc::downgrade(&self.0)
    }
    pub(super) fn invalidate(&self) -> Result<(), NativeLifecycleErrorV1> {
        let next = self.0.get().and_then(|v| v.checked_add(1));
        self.0.set(next);
        next.map(|_| ()).ok_or(NativeLifecycleErrorV1::Interrupted)
    }
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(super) fn enter(&self, mutation: &Mutation) -> Result<(), NativeLifecycleErrorV1> {
        let result = (|| {
            mutation.check()?;
            if mutation.phase.get() != MutationPhase::Armed
                || !Weak::ptr_eq(&self.weak(), &mutation.original.owner)
            {
                return Err(NativeLifecycleErrorV1::Interrupted);
            }
            // Invalidate every old fence at the actual serialized dispatch edge.
            // Overflow retires the owner and never creates a replacement fence.
            self.invalidate()?;
            mutation.phase.set(MutationPhase::Entered(
                self.0.get().ok_or(NativeLifecycleErrorV1::Interrupted)?,
            ));
            mutation.check_entered()
        })();
        if result.is_err() {
            mutation.phase.set(MutationPhase::Failed);
        }
        result
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.set(None);
    }
}
impl Fence {
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(super) fn arm_mutation(&self) -> Result<Mutation, NativeLifecycleErrorV1> {
        self.check()?;
        Ok(Mutation {
            original: self.clone(),
            phase: Cell::new(MutationPhase::Armed),
        })
    }
    pub(super) fn capture(
        controller: &NativeLifecycleControllerV1,
    ) -> Result<Self, NativeLifecycleErrorV1> {
        let owner = controller
            .snapshot
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let generation = owner.get().ok_or(NativeLifecycleErrorV1::Interrupted)?;
        Ok(Self {
            owner: controller.snapshot.clone(),
            generation,
        })
    }
    pub(super) fn check(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.owner
            .upgrade()
            .filter(|o| o.get() == Some(self.generation))
            .map(|_| ())
            .ok_or(NativeLifecycleErrorV1::Interrupted)
    }
}
#[cfg(feature = "native-linux-authentication-host-evidence")]
impl Mutation {
    pub(super) fn matches_original(&self, fence: &Fence) -> Result<(), NativeLifecycleErrorV1> {
        self.check()?;
        if self.phase.get() != MutationPhase::Armed
            || self.original.generation != fence.generation
            || !Weak::ptr_eq(&self.original.owner, &fence.owner)
        {
            self.phase.set(MutationPhase::Failed);
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        fence.check()
    }
    pub(super) fn check(&self) -> Result<(), NativeLifecycleErrorV1> {
        let expected = match self.phase.get() {
            MutationPhase::Armed => Some(self.original.generation),
            MutationPhase::Entered(generation) => Some(generation),
            MutationPhase::Failed => None,
        };
        if expected.is_none()
            || self
                .original
                .owner
                .upgrade()
                .is_none_or(|o| o.get() != expected)
        {
            self.phase.set(MutationPhase::Failed);
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }
    pub(super) fn check_entered(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.check()?;
        if !matches!(self.phase.get(), MutationPhase::Entered(_)) {
            self.phase.set(MutationPhase::Failed);
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }
}
#[cfg(test)]
#[path = "native_snapshot_fence_tests.rs"]
mod tests;
