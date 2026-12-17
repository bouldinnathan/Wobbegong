//! Fixed comparison and explicitly configured fresh-confirmation dispatch.
use super::super::contact_supervision::{ContactOwner, Phase};
use super::{
    CoreConversationListHandoffV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileLifecycleV1, Poll, Result, TrustedDesktopWaylandV1, poll_fn,
};
use crate::integration_evidence::{
    NativeProfileContactComparisonV1, NativeProfileContactReadV1,
    native_contact_prompt::invite_time::ContactTime,
};
use std::time::Instant;
use wobbegong_secure_client_session::{
    CoreContactComparisonHandoffV1, CoreContactConfirmationHandoffV1,
};
use wobbegong_secure_identity::InviteDirectionV1;

// Concrete readers/data precharge their own backing. Only these fixed slots
// are covered by the enclosing driver. Drop data and work before intake.
pub(super) struct Contacts {
    read: Option<Box<NativeProfileContactReadV1>>,
    comparison: Option<Box<NativeProfileContactComparisonV1>>,
    confirmation: Option<CoreContactConfirmationHandoffV1>,
    owner: ContactOwner,
    handoff: CoreContactComparisonHandoffV1,
}
impl Contacts {
    pub(super) fn install(
        child: &mut LinuxClientAttachmentV1,
        catalogue: &CoreConversationListHandoffV1,
        desktop: &TrustedDesktopWaylandV1,
        owner: ContactOwner,
    ) -> Result<Self> {
        let handoff = child
            .install_contact_comparison_handoff(catalogue, desktop)
            .map_err(|_| LOST)?;
        let confirmation = if owner.configured()? {
            Some(
                child
                    .install_contact_confirmation_handoff(&handoff, desktop)
                    .map_err(|_| LOST)?,
            )
        } else {
            None
        };
        Ok(Self {
            read: None,
            comparison: None,
            confirmation,
            owner,
            handoff,
        })
    }
    pub(super) fn check_handoff(&self) -> Result<()> {
        self.check_handoff_inner().inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-contact-handoff-refused");
        })
    }
    fn check_handoff_inner(&self) -> Result<()> {
        let phase = self.owner.phase()?;
        let drained = matches!(phase, Some(Phase::Committing | Phase::Delivering));
        if self.handoff.is_current().map_err(|_| LOST)? == drained
            || (self.read.is_some() && self.comparison.is_some())
            || (phase.is_some() && (self.read.is_some() || self.comparison.is_some()))
        {
            return Err(LOST);
        }
        match &self.confirmation {
            Some(handoff)
                if !handoff.is_current().map_err(|_| LOST)? && phase != Some(Phase::Delivering) =>
            {
                Err(LOST)
            }
            None if phase.is_some() => Err(LOST),
            _ => Ok(()),
        }
    }
    pub(super) fn collect(&mut self) -> Result<bool> {
        self.check_handoff()?;
        self.owner.collect_selection()?;
        if let Some(comparison) = &self.comparison
            && !comparison.is_core_current().map_err(|_| LOST)?
        {
            self.comparison = None;
        }
        self.check_handoff()?;
        Ok(self.comparison.is_some() || self.owner.has_job())
    }
    pub(super) fn pending(&self) -> bool {
        self.read.is_some() || self.owner.has_job()
    }

    pub(super) fn has_selection(&self) -> Result<bool> {
        self.owner.has_selection()
    }
    pub(super) fn matches_message(
        &self,
        work: &wobbegong_secure_client_session::CoreMessagePageWorkV1,
    ) -> Result<bool> {
        self.owner.matches_message(work)
    }
    pub(super) fn begin_selected_message(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: wobbegong_secure_client_session::CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<crate::integration_evidence::NativeProfileSelectedMessageReadV1> {
        self.owner
            .begin_selected_message(child, native, intent, work, desktop)
    }

    pub(super) fn matches_draft(
        &self,
        work: &wobbegong_secure_client_session::CoreMessageDraftWorkV1,
    ) -> Result<bool> {
        self.owner.matches_draft(work)
    }
    pub(super) fn begin_selected_draft(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: wobbegong_secure_client_session::CoreMessageDraftWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<crate::integration_evidence::NativeProfileSelectedDraftReadV1> {
        self.owner
            .begin_selected_draft(child, native, intent, work, desktop)
    }

    pub(super) fn take(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.read.is_some() || self.owner.has_job() {
            return Ok(());
        }
        if let Some(confirmation) = &mut self.confirmation
            && let Some(work) = confirmation.take_request().map_err(|_| LOST)?
        {
            let mut comparison = self.comparison.take().ok_or(LOST)?;
            let ceremony = comparison
                .begin_confirmation(child, native, intent, desktop, work)
                .map_err(|_| LOST)?;
            self.owner.begin(ceremony, child, native, intent, desktop)?;
            return Ok(());
        }
        let Some(work) = self.handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        if self.comparison.is_some() {
            return Err(LOST);
        }
        // Sample before reading the remaining original request/upload bound.
        // This is preparation data, not a prompt receipt or pin authority.
        let before = Instant::now();
        let deadline = before
            .checked_add(work.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        let mut time = ContactTime::new(deadline).map_err(|_| LOST)?;
        let bucket = time.bucket().map_err(|_| LOST)?;
        let read = native
            .begin_client_contact_comparison_v1(
                child,
                intent,
                work,
                desktop,
                InviteDirectionV1::Offer,
                bucket,
            )
            .map_err(|_| LOST)?;
        // A bucket boundary or clock failure during preparation refuses.
        // Any later confirmation still owes its own live time/receipt checks.
        if time.bucket().map_err(|_| LOST)? != bucket {
            return Err(LOST);
        }
        self.read = Some(Box::new(read));
        Ok(())
    }
    pub(super) async fn poll(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<()> {
        self.poll_comparison(child, native, intent, desktop).await?;
        let complete =
            poll_fn(|cx| Poll::Ready(self.owner.poll(cx, child, native, intent, desktop))).await?;
        if complete {
            // Exact consuming disposal precedes rebuilding retired intakes.
            *self = Self::install(child, catalogue, desktop, self.owner.clone())?;
        }
        Ok(())
    }
    async fn poll_comparison(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let Some(read) = &mut self.read else {
            return Ok(());
        };
        let ready =
            poll_fn(|cx| Poll::Ready(read.poll_checked(cx, child, native, intent, desktop))).await;
        if let Poll::Ready(result) = ready {
            if self.comparison.is_some() {
                return Err(LOST);
            }
            self.comparison = Some(Box::new(result.map_err(|_| LOST)?));
            self.read = None;
            self.comparison
                .as_mut()
                .ok_or(LOST)?
                .record_completion(child, native, intent, desktop)
                .map_err(|_| LOST)?;
        }
        Ok(())
    }
}

impl Drop for Contacts {
    fn drop(&mut self) {
        if self.owner.has_job() {
            // The supervisor retains the actual child through checked cleanup.
            // Dropping application driving can never authorize another request.
            self.owner.begin_cleanup();
        }
    }
}
