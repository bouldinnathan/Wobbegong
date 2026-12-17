//! Fixed journal-operation dispatch; every transition uses the original typed owner.
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileJournalV1,
    NativeProfileLifecycleV1, Result, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{
    NativeProfileAbandonmentCheckV1, NativeProfileAbandonmentConfirmationV1,
    NativeProfileAbandonmentReadV1,
};
use std::{future::poll_fn, task::Poll};
use wobbegong_secure_client_session::{
    CoreContactAbandonmentConfirmationHandoffV1, CoreContactAbandonmentPreviewHandoffV1,
    CoreContactAbandonmentPreviewWorkV1, CoreContactJournalHandoffV1,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Authenticating,
    Draining,
    Committing,
    Delivering,
}
struct Operation {
    phase: Phase,
    owner: Box<NativeProfileAbandonmentConfirmationV1>,
}

// Concrete readers/results precharge their allocations. These fixed slots live
// within the enclosing content driver's original metadata allowance. Drop data
// and pending work before their intake, including on supervisor cancellation.
pub(super) struct Abandonment {
    read: Option<Box<NativeProfileAbandonmentReadV1>>,
    preview: Option<Box<NativeProfileAbandonmentCheckV1>>,
    operation: Option<Operation>,
    confirmation: CoreContactAbandonmentConfirmationHandoffV1,
    preparation: CoreContactAbandonmentPreviewHandoffV1,
}
impl Abandonment {
    pub(super) fn install(
        child: &mut LinuxClientAttachmentV1,
        journal: &CoreContactJournalHandoffV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self> {
        let preparation = child
            .install_contact_abandonment_preview_handoff(journal, desktop)
            .map_err(|_| LOST)?;
        let confirmation = child
            .install_contact_abandonment_confirmation_handoff(&preparation, desktop)
            .map_err(|_| LOST)?;
        Ok(Self {
            read: None,
            preview: None,
            operation: None,
            confirmation,
            preparation,
        })
    }

    pub(super) fn check_handoffs(&self, journal_current: bool) -> Result<()> {
        let phase = self.operation.as_ref().map(|operation| operation.phase);
        let drained = matches!(phase, Some(Phase::Committing | Phase::Delivering));
        if journal_current == drained
            || self.preparation.is_current().map_err(|_| LOST)? == drained
            || (self.read.is_some() && self.preview.is_some())
            || (self.operation.is_some() && (self.read.is_some() || self.preview.is_some()))
        {
            return Err(LOST);
        }
        let confirmation_current = self.confirmation.is_current().map_err(|_| LOST)?;
        if !confirmation_current && phase != Some(Phase::Delivering) {
            return Err(LOST);
        }
        // A collected outcome may schedule only consuming disposal. No new
        // request is taken until retire_completed succeeds and intake is rebuilt.
        Ok(())
    }

    pub(super) fn collect(&mut self) -> Result<bool> {
        if let Some(preview) = &self.preview
            && !preview.is_core_current().map_err(|_| LOST)?
        {
            self.preview = None;
        }
        Ok(self.preview.is_some() || self.operation.is_some())
    }
    pub(super) const fn pending(&self) -> bool {
        self.read.is_some() || self.operation.is_some()
    }
    pub(super) const fn operating(&self) -> bool {
        self.operation.is_some()
    }

    fn journal(
        pages: &[Option<Box<NativeProfileJournalV1>>],
        work: &CoreContactAbandonmentPreviewWorkV1,
    ) -> Result<usize> {
        let mut found = None;
        for (index, page) in pages.iter().enumerate() {
            if let Some(page) = page
                && page.matches_abandonment(work).map_err(|_| LOST)?
                && found.replace(index).is_some()
            {
                return Err(LOST);
            }
        }
        found.ok_or(LOST)
    }

    pub(super) fn take(
        &mut self,
        pages: &mut [Option<Box<NativeProfileJournalV1>>],
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.operation.is_some() || self.read.is_some() {
            return Ok(());
        }
        if let Some(work) = self.confirmation.take_request().map_err(|_| LOST)? {
            let mut preview = self.preview.take().ok_or(LOST)?;
            let owner = preview
                .begin_confirmation(child, native, intent, desktop, work)
                .map_err(|_| LOST)?;
            self.operation = Some(Operation {
                phase: Phase::Authenticating,
                owner: Box::new(owner),
            });
            self.operation
                .as_mut()
                .ok_or(LOST)?
                .owner
                .begin_fresh_authentication(child, native, intent, desktop)
                .map_err(|_| LOST)?;
            return Ok(());
        }
        let Some(work) = self.preparation.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        if self.preview.is_some() {
            return Err(LOST);
        }
        let index = Self::journal(pages, &work)?;
        let read = pages[index]
            .as_mut()
            .ok_or(LOST)?
            .begin_abandonment_preflight_v1(child, native, intent, work, desktop)
            .map_err(|_| LOST)?;
        self.read = Some(Box::new(read));
        Ok(())
    }

    pub(super) async fn poll(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        if let Some(read) = &mut self.read {
            let ready =
                poll_fn(|cx| Poll::Ready(read.poll_checked(cx, child, native, intent, desktop)))
                    .await;
            if let Poll::Ready(result) = ready {
                self.preview = Some(Box::new(result.map_err(|_| LOST)?));
                self.read = None;
                self.preview
                    .as_mut()
                    .ok_or(LOST)?
                    .record_completion(child, native, intent, desktop)
                    .map_err(|_| LOST)?;
            }
        }
        let Some(operation) = &mut self.operation else {
            return Ok(false);
        };
        match operation.phase {
            Phase::Authenticating => {
                if operation
                    .owner
                    .poll_fresh_authentication(child, native, intent, desktop)
                    .map_err(|_| LOST)?
                {
                    operation
                        .owner
                        .begin_output_retirement(child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                    operation.phase = Phase::Draining;
                }
            }
            Phase::Draining => {
                if operation
                    .owner
                    .poll_output_retirement(child, native, intent, desktop)
                    .map_err(|_| LOST)?
                {
                    operation
                        .owner
                        .begin_commit(child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                    operation.phase = Phase::Committing;
                }
            }
            Phase::Committing => {
                let ready = poll_fn(|cx| {
                    Poll::Ready(
                        operation
                            .owner
                            .poll_commit_checked(cx, child, native, intent, desktop),
                    )
                })
                .await;
                if let Poll::Ready(result) = ready {
                    result.map_err(|_| LOST)?;
                    operation
                        .owner
                        .record_completion(child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                    operation.phase = Phase::Delivering;
                }
            }
            Phase::Delivering => {
                if !operation.owner.is_core_current().map_err(|_| LOST)? {
                    let completed = self.operation.take().ok_or(LOST)?;
                    completed
                        .owner
                        .retire_completed(child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                    return Ok(true);
                }
                let ready = poll_fn(|cx| {
                    Poll::Ready(
                        operation
                            .owner
                            .poll_commit_checked(cx, child, native, intent, desktop),
                    )
                })
                .await;
                if let Poll::Ready(result) = ready {
                    result.map_err(|_| LOST)?;
                }
            }
        }
        Ok(false)
    }
}
