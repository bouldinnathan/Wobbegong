//! One concrete compose job under exact catalogue or selected-conversation ancestry.
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
use super::PHASE;
use super::{
    CATALOGUES, Contents, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileCatalogueV1, NativeProfileLifecycleV1, Poll, Result, TrustedDesktopWaylandV1,
    messages::Parent, poll_fn,
};
use crate::integration_evidence::{NativeProfileMessageDraftReadV1, NativeProfileMessageDraftV1};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use crate::integration_evidence::{NativeProfileSelectedDraftReadV1, NativeProfileSelectedDraftV1};
use wobbegong_secure_client_session::CoreMessageDraftWorkV1;

// Internal lifecycle visibility permits exact component tests, not external
// providers or manufactured success. The public adapters still own all data.
pub(in super::super) enum Job {
    Reading(Read),
    // The driver's fixed allowance includes this allocation and its overhead.
    // Native payloads keep their separate original request charge.
    Recorded(Box<Draft>),
}
pub(in super::super) enum Read {
    Catalogue {
        parent: usize,
        read: NativeProfileMessageDraftReadV1,
    },
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected(NativeProfileSelectedDraftReadV1),
}
pub(in super::super) enum Draft {
    Catalogue {
        parent: usize,
        draft: NativeProfileMessageDraftV1,
    },
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected(NativeProfileSelectedDraftV1),
}
impl Job {
    pub(super) fn pending(&self) -> bool {
        matches!(self, Self::Reading(_))
    }
    fn parent(&self) -> Parent {
        match self {
            Self::Reading(Read::Catalogue { parent, .. }) => Parent::Catalogue(*parent),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Reading(Read::Selected(_)) => Parent::Selected,
            Self::Recorded(draft) => match draft.as_ref() {
                Draft::Catalogue { parent, .. } => Parent::Catalogue(*parent),
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                Draft::Selected(_) => Parent::Selected,
            },
        }
    }
}
impl Draft {
    pub(super) fn parent(&self) -> Parent {
        match self {
            Self::Catalogue { parent, .. } => Parent::Catalogue(*parent),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(_) => Parent::Selected,
        }
    }
    fn is_core_current(&self) -> Result<bool> {
        match self {
            Self::Catalogue { draft, .. } => draft.is_core_current(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(draft) => draft.is_core_current(),
        }
        .map_err(|_| LOST)
    }
    fn finish(self) -> Result<()> {
        match self {
            Self::Catalogue { draft, .. } => draft.finish(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(draft) => draft.finish(),
        }
        .map_err(|_| LOST)
    }
}
// Disposal observation only. The enclosing driver must still perform its full
// child/native check for every retained or pending job; this grants no data use.
pub(in super::super) fn collect(job: &mut Option<Job>) -> Result<()> {
    if let Some(Job::Recorded(draft)) = job.as_ref()
        && !draft.is_core_current()?
    {
        let Some(Job::Recorded(draft)) = job.take() else {
            return Err(LOST);
        };
        (*draft).finish()?;
    }
    Ok(())
}
pub(in super::super) fn catalogue_parent(
    catalogues: &[Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
    work: &CoreMessageDraftWorkV1,
) -> Result<Option<usize>> {
    let mut found = None;
    for (index, catalogue) in catalogues.iter().enumerate() {
        if let Some(catalogue) = catalogue
            && catalogue.matches_draft_request(work).map_err(|_| LOST)?
            && found.replace(index).is_some()
        {
            return Err(LOST);
        }
    }
    Ok(found)
}
impl Contents {
    fn draft_parent(&self, work: &CoreMessageDraftWorkV1) -> Result<Parent> {
        let found = catalogue_parent(&self.catalogues, work)?.map(Parent::Catalogue);
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let found = if self.contacts.matches_draft(work)? {
            if found.is_some() {
                return Err(LOST);
            }
            Some(Parent::Selected)
        } else {
            found
        };
        found.ok_or(LOST)
    }
    pub(super) fn collect_draft(&mut self) -> Result<bool> {
        collect(&mut self.draft)?;
        let Some(job) = &self.draft else {
            return Ok(false);
        };
        match job.parent() {
            Parent::Catalogue(index) => {
                if self
                    .catalogues
                    .get(index)
                    .and_then(Option::as_ref)
                    .is_none()
                {
                    return Err(LOST);
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Parent::Selected => {
                if !self.contacts.has_selection()? {
                    return Err(LOST);
                }
            }
        }
        Ok(true)
    }
    pub(super) fn take_draft(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.draft.is_some() || self.send.is_some() {
            return Ok(());
        }
        let Some(work) = self.draft_handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        fixture_phase!("native-content-draft-prepare");
        let read = match self.draft_parent(&work)? {
            Parent::Catalogue(parent) => {
                let catalogue = self
                    .catalogues
                    .get_mut(parent)
                    .and_then(Option::as_mut)
                    .ok_or(LOST)?;
                let read = catalogue
                    .begin_message_draft_checked(child, native, intent, work, desktop)
                    .map_err(|_| LOST)?;
                Read::Catalogue { parent, read }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Parent::Selected => Read::Selected(
                self.contacts
                    .begin_selected_draft(child, native, intent, work, desktop)?,
            ),
        };
        self.draft = Some(Job::Reading(read));
        Ok(())
    }
    pub(super) async fn poll_draft(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let Some(Job::Reading(read)) = &mut self.draft else {
            return Ok(());
        };
        fixture_phase!("native-content-draft-poll");
        let ready = match read {
            Read::Catalogue { parent, read } => {
                let catalogue = self
                    .catalogues
                    .get(*parent)
                    .and_then(Option::as_ref)
                    .ok_or(LOST)?;
                poll_fn(|cx| {
                    Poll::Ready(read.poll_checked(cx, catalogue, child, native, intent, desktop))
                })
                .await
                .map(|result| {
                    result.map(|draft| Draft::Catalogue {
                        parent: *parent,
                        draft,
                    })
                })
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Read::Selected(read) => {
                poll_fn(|cx| Poll::Ready(read.poll_checked(cx, child, native, intent, desktop)))
                    .await
                    .map(|result| result.map(Draft::Selected))
            }
        };
        if let Poll::Ready(result) = ready {
            let mut draft = Box::new(result.map_err(|_| LOST)?);
            fixture_phase!("native-content-draft-complete");
            match draft.as_mut() {
                Draft::Catalogue { parent, draft } => {
                    let catalogue = self
                        .catalogues
                        .get(*parent)
                        .and_then(Option::as_ref)
                        .ok_or(LOST)?;
                    draft
                        .record_completion(catalogue, child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                }
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                Draft::Selected(draft) => draft
                    .record_completion(child, native, intent, desktop)
                    .map_err(|_| LOST)?,
            }
            self.draft = Some(Job::Recorded(draft));
        }
        Ok(())
    }
}
