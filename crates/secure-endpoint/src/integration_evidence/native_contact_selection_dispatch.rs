//! Fixed selection driving inside its original retained contact job.
#[cfg(test)]
use super::Job;
use super::{
    ContactOwner, Context, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileContactPromptV1, NativeProfileLifecycleV1, Phase, Poll, Result,
    TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{
    NativeProfileConversationReadV1, NativeProfileConversationV1, NativeProfileSelectedDraftReadV1,
    NativeProfileSelectedMessageReadV1,
};
use wobbegong_secure_client_session::{
    CoreConversationSelectionHandoffV1, CoreMessageDraftWorkV1, CoreMessagePageWorkV1,
};

// The concrete read/result precharges its own backing. Drop work and descriptor
// before intake, and this entire owner before the original contact job.
#[derive(Default)]
pub(super) struct Selection {
    read: Option<Box<NativeProfileConversationReadV1>>,
    selected: Option<NativeProfileConversationV1>,
    intake: Option<CoreConversationSelectionHandoffV1>,
}
impl Selection {
    pub(super) fn install(
        owner: &mut NativeProfileContactPromptV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self> {
        Ok(Self {
            intake: Some(
                owner
                    .install_conversation_selection_handoff(child, native, intent, desktop)
                    .map_err(|_| LOST)?,
            ),
            ..Self::default()
        })
    }
    pub(super) fn clear(&mut self) {
        self.read = None;
        self.selected = None;
        self.intake = None;
    }
    pub(super) fn is_empty(&self) -> bool {
        self.read.is_none() && self.selected.is_none() && self.intake.is_none()
    }
    // Disposal only. Actual native/data/output edges retain their full guards.
    pub(super) fn collect(&mut self) -> Result<()> {
        if self.read.is_some() && self.selected.is_some() {
            return Err(LOST);
        }
        if let Some(selected) = &self.selected
            && !selected.is_core_current().map_err(|_| LOST)?
        {
            self.selected = None;
        }
        if let Some(intake) = &self.intake
            && !intake.is_current().map_err(|_| LOST)?
        {
            if self.read.is_some() || self.selected.is_some() {
                return Err(LOST);
            }
            self.intake = None;
        }
        Ok(())
    }
    pub(super) fn advance(
        &mut self,
        owner: &mut NativeProfileContactPromptV1,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.collect()?;
        if self.read.is_none()
            && self.selected.is_none()
            && let Some(work) = self
                .intake
                .as_mut()
                .ok_or(LOST)?
                .take_request()
                .map_err(|_| LOST)?
        {
            self.read = Some(Box::new(
                owner
                    .begin_conversation_selection(child, native, intent, work, desktop)
                    .map_err(|_| LOST)?,
            ));
        }
        if let Some(read) = &mut self.read
            && let Poll::Ready(result) = read.poll_checked(cx, child, native, intent, desktop)
        {
            if self.selected.is_some() {
                return Err(LOST);
            }
            self.selected = Some(result.map_err(|_| LOST)?);
            self.read = None;
            self.selected
                .as_mut()
                .ok_or(LOST)?
                .record_completion(child, native, intent, desktop)
                .map_err(|_| LOST)?;
        }
        self.collect()
    }
}
impl ContactOwner {
    pub(in super::super) fn matches_draft(&self, work: &CoreMessageDraftWorkV1) -> Result<bool> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let Some(job) = &mut state.job else {
                return Ok(false);
            };
            if job.phase != Phase::Delivering {
                return Ok(false);
            }
            job.selection.collect()?;
            let Some(selected) = &job.selection.selected else {
                return Ok(false);
            };
            selected.matches_draft_request(work).map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in super::super) fn begin_selected_draft(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageDraftWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileSelectedDraftReadV1> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let job = state
                .job
                .as_mut()
                .filter(|job| job.phase == Phase::Delivering)
                .ok_or(LOST)?;
            job.selection.collect()?;
            job.selection
                .selected
                .as_ref()
                .ok_or(LOST)?
                .begin_message_draft_checked(child, native, intent, work, desktop)
                .map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in super::super) fn collect_selection(&self) -> Result<()> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            if let Some(job) = &mut state.job {
                job.selection.collect()?;
            }
            Ok(())
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in super::super) fn has_selection(&self) -> Result<bool> {
        let state = self.0.borrow();
        state.check()?;
        Ok(state
            .job
            .as_ref()
            .is_some_and(|job| job.selection.selected.is_some()))
    }
    pub(in super::super) fn matches_message(&self, work: &CoreMessagePageWorkV1) -> Result<bool> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let Some(job) = &mut state.job else {
                return Ok(false);
            };
            if job.phase != Phase::Delivering {
                return Ok(false);
            }
            job.selection.collect()?;
            let Some(selected) = &job.selection.selected else {
                return Ok(false);
            };
            selected.matches_message_request(work).map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in super::super) fn begin_selected_message(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let job = state
                .job
                .as_mut()
                .filter(|job| job.phase == Phase::Delivering)
                .ok_or(LOST)?;
            job.selection.collect()?;
            job.selection
                .selected
                .as_ref()
                .ok_or(LOST)?
                .begin_message_page_checked(child, native, intent, work, desktop)
                .map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
}

// Exact component entry points omit only actual child/desktop composition.
// They retain actual prompt, core work and fixed readers, never supplied data.
#[cfg(test)]
impl ContactOwner {
    pub(in crate::integration_evidence) fn begin_selected_draft_component(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessageDraftWorkV1,
    ) -> Result<NativeProfileSelectedDraftReadV1> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let job = state
                .job
                .as_mut()
                .filter(|job| job.phase == Phase::Delivering)
                .ok_or(LOST)?;
            job.selection.collect()?;
            job.selection
                .selected
                .as_ref()
                .ok_or(LOST)?
                .prepare_draft_component(native, intent, work)
                .map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn retain_recorded_component(
        &self,
        mut owner: NativeProfileContactPromptV1,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        state.check()?;
        if state.job.is_some() || !owner.is_outcome_current().map_err(|_| LOST)? {
            return Err(LOST);
        }
        let intake = owner
            .install_selection_component(core, native, intent)
            .map_err(|_| LOST)?;
        state.job = Some(Job {
            selection: Selection {
                intake: Some(intake),
                ..Selection::default()
            },
            owner: Box::new(owner),
            phase: Phase::Delivering,
            #[cfg(test)]
            phase_started: std::time::Instant::now(),
            #[cfg(test)]
            phase_times_ms: [60_001; 4],
        });
        Ok(())
    }
    pub(in crate::integration_evidence) fn advance_selection_component(
        &self,
        cx: &mut Context<'_>,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<bool> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let job = state
                .job
                .as_mut()
                .filter(|job| job.phase == Phase::Delivering)
                .ok_or(LOST)?;
            let selection = &mut job.selection;
            selection.collect()?;
            if selection.read.is_none()
                && selection.selected.is_none()
                && let Some(work) = selection
                    .intake
                    .as_mut()
                    .ok_or(LOST)?
                    .take_request()
                    .map_err(|_| LOST)?
            {
                selection.read = Some(Box::new(
                    NativeProfileConversationReadV1::prepare(&mut job.owner, native, intent, work)
                        .map_err(|_| LOST)?,
                ));
            }
            if let Some(read) = &mut selection.read
                && let Poll::Ready(result) = read.poll_component(cx, native, intent)
            {
                if selection.selected.is_some() {
                    return Err(LOST);
                }
                selection.selected = Some(result.map_err(|_| LOST)?);
                selection.read = None;
                selection
                    .selected
                    .as_mut()
                    .ok_or(LOST)?
                    .record_core_completion(core, native, intent)
                    .map_err(|_| LOST)?;
            }
            selection.collect()?;
            Ok(selection.read.is_some())
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn begin_selected_message_component(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreMessagePageWorkV1,
    ) -> Result<NativeProfileSelectedMessageReadV1> {
        let mut state = self.0.borrow_mut();
        let result = (|| {
            state.check()?;
            let job = state
                .job
                .as_mut()
                .filter(|job| job.phase == Phase::Delivering)
                .ok_or(LOST)?;
            job.selection.collect()?;
            job.selection
                .selected
                .as_ref()
                .ok_or(LOST)?
                .prepare_selected_message(native, intent, work)
                .map_err(|_| LOST)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(in crate::integration_evidence) fn take_collected_component(
        &self,
    ) -> Result<Option<NativeProfileContactPromptV1>> {
        let mut state = self.0.borrow_mut();
        state.check()?;
        let job = state
            .job
            .as_mut()
            .filter(|job| job.phase == Phase::Delivering)
            .ok_or(LOST)?;
        job.selection.collect()?;
        if job.owner.is_outcome_current().map_err(|_| LOST)? {
            return Ok(None);
        }
        if !job.selection.is_empty() {
            return Err(LOST);
        }
        let Job {
            selection, owner, ..
        } = state.job.take().ok_or(LOST)?;
        drop(selection);
        Ok(Some(*owner))
    }
}
