//! Fixed contact mutation under the exact consumed prompt, not a success-view grant.
use super::super::{Ceremony, Retained, backing};
use super::{ContactTime, LOST, NativeProfileContactPromptV1, NativeProfileLifecycleV1, Result};
use crate::EndpointError;
use crate::integration_evidence::{
    ContractCommit, EvidenceStorageKeys, NativeContactComparisonCheckV1, NativeLifecycleErrorV1,
    OwnedContactPinOutcomeV1, RepositoryContractModel, StoreAnchor,
    contact_confirmation_intent::{
        Identity as JournalIdentity, Plan as JournalPlan, prepare_start,
    },
};
use rustix::fd::OwnedFd;
use std::{
    cell::{Cell, RefCell},
    future::Future,
    mem,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use wobbegong_secure_client_session::{
    CoreContactConfirmationWorkV1, CoreContactPromptBackingV1, CoreUnlockIntentV1,
    LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};
use wobbegong_secure_identity::VerifiedContact;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;

#[path = "native_profile_contact_outcome.rs"]
mod outcome;
pub use outcome::{
    NativeProfileConversationReadV1, NativeProfileConversationV1, NativeProfileSelectedDraftReadV1,
    NativeProfileSelectedDraftV1, NativeProfileSelectedMessagePageV1,
    NativeProfileSelectedMessageReadV1,
};

struct Checks {
    observation: NativeContactComparisonCheckV1,
    time: ContactTime,
}

fn adapter_bytes(journal_bytes: usize) -> usize {
    mem::size_of::<NativeProfileContactPromptV1>()
        + mem::size_of::<ConfirmedContact>()
        + super::SUPERVISION_BACKING
        + journal_bytes
        + 4096
}

macro_rules! contact_guard {
    ($result:expr, $label:literal) => {
        $result.inspect_err(|_| {
            #[cfg(test)]
            eprintln!($label);
        })
    };
}

// Constructor is private to this module and accepts no replacement snapshot or
// approval callback. Rc shares original ownership with only the fixed native job;
// no history is copied and all retained charges follow the last actual owner.
pub(in crate::integration_evidence) struct ConfirmedContact {
    retained: Retained,
    checks: RefCell<Checks>,
    renderer: OwnedFd,
    scope: [u8; 32],
    verified: VerifiedContact,
    journal_identity: JournalIdentity,
    adapter_bytes: Cell<usize>,
    cancelled: Cell<bool>,
    work: RefCell<CoreContactConfirmationWorkV1>,
    backing: CoreContactPromptBackingV1,
}
impl ConfirmedContact {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn retained_backing_totals_for_test(
        &self,
    ) -> (usize, usize, usize, usize) {
        self.check().unwrap();
        assert_eq!(self.adapter_bytes.get(), 0);
        assert_eq!(
            self.backing.backing_limit(),
            self.backing.retained_backing_limit()
        );
        let output = self.retained.scope.core.output_backing_limit();
        let total = backing::finish_preparation_bound(
            &self.retained.data,
            adapter_bytes(mem::size_of::<
                crate::integration_evidence::contact_confirmation_intent::Receipt,
            >()),
            output,
        )
        .unwrap();
        (
            self.retained.scope.core.retained_backing_limit(),
            self.backing.retained_backing_limit(),
            total,
            output,
        )
    }

    #[cfg(test)]
    pub(in crate::integration_evidence) fn assert_retired_operation_backing(&self) {
        assert_eq!(
            self.backing.backing_limit(),
            self.backing.retained_backing_limit()
        );
        self.check().unwrap();
        assert!(self.check_operation_backing(0).is_err());
        assert!(self.retire_operation_backing().is_err());
        self.check().unwrap();
    }

    fn retire_operation_backing(&self) -> Result<()> {
        self.check()?;
        let bytes = self.adapter_bytes.get();
        if bytes == 0 {
            return Err(LOST);
        }
        backing::check_retained_confirmation_backing(
            &self.retained.scope.core,
            &*self.work.try_borrow().map_err(|_| LOST)?,
            &self.retained.data,
            &self.backing,
            bytes,
        )
        .map_err(|_| LOST)?;
        self.backing
            .retire_operation_backing(&*self.work.try_borrow().map_err(|_| LOST)?)
            .map_err(|_| LOST)?;
        backing::reduce_retained_confirmation_backing(
            &self.retained.scope.core,
            &*self.work.try_borrow().map_err(|_| LOST)?,
            &self.retained.data,
            &self.backing,
            // The native operation consumed both plans before publishing the
            // receipt; Commit::advance then destroyed its completed future.
            // Retain the receipt and every other fixed adapter allowance.
            adapter_bytes(mem::size_of::<
                crate::integration_evidence::contact_confirmation_intent::Receipt,
            >()),
        )
        .map_err(|_| LOST)?;
        // A completed confirmation cannot admit another mutation future.
        self.adapter_bytes.set(0);
        self.check()
    }

    #[cfg(test)]
    pub(in crate::integration_evidence) fn concrete_adapter_bytes(
        &self,
        native_future: usize,
    ) -> usize {
        self.adapter_bytes.get().checked_add(native_future).unwrap()
    }
    pub(in crate::integration_evidence) fn check_operation_backing(
        &self,
        native_future: usize,
    ) -> std::result::Result<(), EndpointError> {
        self.check()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let bytes = self
            .adapter_bytes
            .get()
            .checked_add(native_future)
            .filter(|_| self.adapter_bytes.get() != 0)
            .ok_or(EndpointError::EnvelopeBounds)?;
        backing::check_confirmation_backing(
            &self.retained.scope.core,
            &*self
                .work
                .try_borrow()
                .map_err(|_| EndpointError::AuthorizationRejected)?,
            &self.retained.data,
            &self.backing,
            bytes,
        )
    }
    pub(in crate::integration_evidence) fn check(&self) -> Result<()> {
        let result = (|| {
            if self.cancelled.get() || self.retained.retirement.0.get() {
                return contact_guard!(Err(LOST), "native-confirmed-retired");
            }
            let work = contact_guard!(
                self.work.try_borrow().map_err(|_| LOST),
                "native-confirmed-work-borrow"
            )?;
            contact_guard!(
                work.matches_comparison(&self.retained.scope.core)
                    .map_err(|_| LOST),
                "native-confirmed-comparison"
            )?;
            contact_guard!(
                self.backing.check_request(&work).map_err(|_| LOST),
                "native-confirmed-backing"
            )?;
            contact_guard!(
                super::super::super::CatalogueScope(self.retained.scope.native.clone()).check(),
                "native-confirmed-profile"
            )?;
            contact_guard!(
                self.retained.scope.check_read(true),
                "native-confirmed-read-before"
            )?;
            let mut event = [rustix::event::PollFd::new(
                &self.renderer,
                rustix::event::PollFlags::IN,
            )];
            if rustix::event::poll(
                &mut event,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .map_err(|_| LOST)?
                != 0
                || !event[0].revents().is_empty()
            {
                #[cfg(test)]
                eprintln!("native-confirmed-renderer");
                return Err(LOST);
            }
            let direction = self.retained.scope.context.direction;
            let mut checks = self.checks.try_borrow_mut().map_err(|_| LOST)?;
            contact_guard!(
                checks
                    .observation
                    .check_comparison(&self.retained.data, self.scope, direction)
                    .map_err(|_| LOST),
                "native-confirmed-receipt"
            )?;
            contact_guard!(
                checks
                    .time
                    .check_candidate(self.retained.data.candidate(), direction)
                    .map_err(|_| LOST),
                "native-confirmed-time"
            )?;
            contact_guard!(
                self.retained.scope.check_read(true),
                "native-confirmed-read-after"
            )?;
            contact_guard!(
                work.check_current().map_err(|_| LOST),
                "native-confirmed-work-current"
            )
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check()?;
        contact_guard!(
            self.retained.check_confirmation(
                &*self.work.try_borrow().map_err(|_| LOST)?,
                native,
                intent,
            ),
            "native-confirm-retained-scope"
        )?;
        // check_confirmation already checks this exact work/intent before and
        // after its native owner/read checks. There is no callback or mutation
        // between its return and this closing full confirmation check.
        self.check()
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        {
            // Preserve the original shared-work borrow across the core callback.
            let _work = self.work.try_borrow().map_err(|_| LOST)?;
            self.retained
                .scope
                .check_confirmation_attachment(child, native, intent, desktop)?;
        }
        self.check_native(native, intent)
    }
    fn cancel(&self) {
        // Stop native work immediately, while retaining the original preview's
        // data/output owner until the core has drained and retired that source.
        self.cancelled.set(true);
        if let Ok(mut work) = self.work.try_borrow_mut() {
            let _ = work.refuse_unavailable();
        }
    }
    pub(in crate::integration_evidence) fn prepare(
        &self,
        repository: &RepositoryContractModel,
        anchor: StoreAnchor,
        local: &CanonicalIdentityHistoryV2,
        keys: &EvidenceStorageKeys<'_>,
    ) -> std::result::Result<JournalPlan, EndpointError> {
        self.check()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let plan = prepare_start(
            repository,
            anchor,
            local,
            &self.retained.data,
            self.verified,
            self.journal_identity,
            keys,
        )?;
        // Preparation can do substantial synchronous crypto. Recheck before the
        // native caller may start committing, not merely after its future returns.
        self.check()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        Ok(plan)
    }
    pub(in crate::integration_evidence) fn advance(
        &self,
        plan: JournalPlan,
        begin: ContractCommit,
        repository: &RepositoryContractModel,
        local: &CanonicalIdentityHistoryV2,
        keys: &EvidenceStorageKeys<'_>,
    ) -> std::result::Result<JournalPlan, EndpointError> {
        self.check()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let plan = plan.advance(
            begin,
            repository,
            local,
            &self.retained.data,
            (self.verified, self.journal_identity),
            keys,
        )?;
        self.check()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        Ok(plan)
    }
    fn check_outcome(&self, outcome: &OwnedContactPinOutcomeV1) -> Result<()> {
        self.check()?;
        if !outcome.matches_confirmation(self.journal_identity) {
            return Err(LOST);
        }
        self.check()
    }
}

type Operation = Pin<
    Box<dyn Future<Output = std::result::Result<OwnedContactPinOutcomeV1, NativeLifecycleErrorV1>>>,
>;
pub(super) struct Commit {
    operation: Option<Operation>,
    outcome: Option<OwnedContactPinOutcomeV1>,
    delivery: Option<Rc<outcome::Retained>>,
    shared: Rc<ConfirmedContact>,
}
impl Commit {
    pub(super) fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.shared.check_native(native, intent)
    }
    pub(super) fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.shared.check_child(child, native, intent, desktop)
    }
    pub(super) fn is_core_current(&self) -> Result<bool> {
        self.shared
            .retained
            .scope
            .core
            .is_current()
            .map_err(|_| LOST)
    }
    pub(super) fn cancel(&mut self) {
        self.shared.cancel();
        self.operation = None;
        self.outcome = None;
        self.delivery = None;
    }
    // Both callers retain prompt.run's complete opening and closing checks.
    fn advance_between_confirmation_checks(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if let Some(delivery) = &self.delivery {
            return Poll::Ready(delivery.check_resources_between_confirmation_checks());
        }
        if self.outcome.is_some() {
            return Poll::Ready(Ok(()));
        }
        let Some(operation) = &mut self.operation else {
            #[cfg(test)]
            eprintln!("native-contact-commit-missing-operation");
            return Poll::Ready(Err(LOST));
        };
        match operation.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(outcome)) => {
                if self.shared.check_outcome(&outcome).is_err() {
                    #[cfg(test)]
                    eprintln!("native-contact-commit-outcome-refused");
                    self.cancel();
                    return Poll::Ready(Err(LOST));
                }
                self.operation = None;
                // The completed operation and prompt transport are gone. Keep
                // every original data/authority owner, retiring only scratch.
                if self.shared.retire_operation_backing().is_err() {
                    #[cfg(test)]
                    eprintln!("native-contact-commit-backing-refused");
                    self.cancel();
                    return Poll::Ready(Err(LOST));
                }
                self.outcome = Some(outcome);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(_)) => {
                #[cfg(test)]
                eprintln!("native-contact-commit-operation-refused");
                self.cancel();
                Poll::Ready(Err(LOST))
            }
        }
    }
}
impl Drop for Commit {
    fn drop(&mut self) {
        self.cancel();
    }
}

impl NativeProfileContactPromptV1 {
    /// Consume the exact checked prompt once into fixed native contact dispatch.
    ///
    /// The same receipt/time/request/data charges survive native queueing. No
    /// committed GUI terminal or contact reference is published by this method.
    /// The original preview must already have drained through output retirement.
    /// Keep this owner through original-preview retirement even after failure.
    /// An already-started storage commit cannot be rolled back on later loss.
    /// Full authenticated histories use bounded streaming transaction encoding;
    /// concrete adapter sizes must fit the original retained and prompt charges.
    /// The queued confirmation is private and cannot be supplied by a caller:
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::ConfirmedContact;
    /// ```
    /// # Errors
    /// Missing/reused receipt, original owner/clock/child/desktop loss or capacity.
    pub fn begin_commit(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut guard = super::Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let (_, renderer) = child.process_observation().map_err(|_| LOST)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard
            .owner
            .prepare_retired_commit(renderer, native, intent)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(())
    }

    fn prepare_retired_commit(
        &mut self,
        renderer: OwnedFd,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        self.ceremony
            .ceremony
            .as_ref()
            .ok_or(LOST)?
            .work
            .check_retired_output()
            .map_err(|_| LOST)?;
        self.prepare_commit(renderer, native, intent)
    }

    // Runtime dispatch reaches this only through prepare_retired_commit. The
    // private legacy component fixtures retain their pre-retirement transcript.
    fn prepare_commit(
        &mut self,
        renderer: OwnedFd,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        if self.commit.is_some() || self.observation.is_none() {
            return Err(LOST);
        }
        self.check_native(native, intent)?;
        let c = self.ceremony.ceremony.as_ref().ok_or(LOST)?;
        let verified = self
            .time
            .as_mut()
            .ok_or(LOST)?
            .verify_candidate(
                c.retained.data.candidate(),
                c.retained.scope.context.direction,
            )
            .map_err(|_| LOST)?;
        self.check_native(native, intent)?;
        let c = self.ceremony.ceremony.as_ref().ok_or(LOST)?;
        let context = self
            .observation
            .as_mut()
            .ok_or(LOST)?
            .persistent_context(
                &c.retained.data,
                self.scope,
                c.retained.scope.context.direction,
            )
            .map_err(|_| LOST)?;
        let journal_identity = JournalIdentity::fresh(context).map_err(|_| LOST)?;
        self.check_native(native, intent)?;
        // The observation exists only after the exact child was reaped. Destroy
        // its old transport allocations before reusing that fixed backing charge.
        self.process = None;
        let Ceremony { retained, work } = self.ceremony.ceremony.take().ok_or(LOST)?;
        let shared = Rc::new(ConfirmedContact {
            retained,
            renderer,
            scope: self.scope,
            verified,
            journal_identity,
            adapter_bytes: Cell::new(0),
            cancelled: Cell::new(false),
            checks: RefCell::new(Checks {
                observation: self.observation.take().ok_or(LOST)?,
                time: self.time.take().ok_or(LOST)?,
            }),
            work: RefCell::new(work),
            backing: self.backing.take().ok_or(LOST)?,
        });
        // Retain the original data even if sizing/admission subsequently fails.
        self.commit = Some(Commit {
            operation: None,
            outcome: None,
            delivery: None,
            shared: Rc::clone(&shared),
        });
        let operation = shared
            .retained
            .scope
            .read
            .clone()
            .execute_confirmed_contact(Rc::clone(&shared));
        let bytes = mem::size_of_val(&operation)
            + adapter_bytes(
                crate::integration_evidence::contact_confirmation_intent::RETAINED_ADAPTER_BYTES,
            );
        backing::check_confirmation_backing(
            &shared.retained.scope.core,
            &*shared.work.try_borrow().map_err(|_| LOST)?,
            &shared.retained.data,
            &shared.backing,
            bytes,
        )
        .map_err(|_| LOST)?;
        shared.adapter_bytes.set(bytes);
        shared.check_native(native, intent)?;
        shared
            .work
            .try_borrow_mut()
            .map_err(|_| LOST)?
            .begin_dispatch_attempt(&shared.backing)
            .map_err(|_| LOST)?;
        self.commit.as_mut().ok_or(LOST)?.operation = Some(Box::pin(operation));
        shared.check_native(native, intent)
    }

    /// Drive the fixed native transaction, retaining its exact result on success.
    /// `Ready(Ok(()))` is native component completion, not a published contact view
    /// or a durable original receipt. Loss after dispatch remains Indeterminate.
    /// # Errors
    /// Original ownership/time/renderer loss, native refusal or unknown completion.
    pub fn poll_commit_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<()>> {
        match self.run(
            |owner| {
                owner
                    .check_child(child, native, intent, desktop)
                    .inspect_err(|_| {
                        #[cfg(test)]
                        eprintln!("native-contact-commit-owner-refused");
                    })
            },
            |owner| {
                Ok(owner
                    .commit
                    .as_mut()
                    .ok_or(LOST)?
                    .advance_between_confirmation_checks(cx))
            },
        ) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.cancel();
                Poll::Ready(Err(LOST))
            }
        }
    }

    // Component fixtures still require an actual dedicated prompt-child receipt.
    // Only the renderer pidfd/native replies are controlled here. Runtime callers
    // use begin_commit, which obtains the pidfd from the original attachment.
    #[cfg(test)]
    pub(in super::super::super) fn begin_retired_commit_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        renderer: OwnedFd,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| owner.prepare_retired_commit(renderer, native, intent),
        )
    }

    #[cfg(test)]
    pub(in super::super::super) fn begin_commit_component(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        renderer: OwnedFd,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| owner.prepare_commit(renderer, native, intent),
        )
    }

    #[cfg(test)]
    pub(in super::super::super) fn poll_commit_component(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<()>> {
        match self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                Ok(owner
                    .commit
                    .as_mut()
                    .ok_or(LOST)?
                    .advance_between_confirmation_checks(cx))
            },
        ) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.cancel();
                Poll::Ready(Err(LOST))
            }
        }
    }
}
