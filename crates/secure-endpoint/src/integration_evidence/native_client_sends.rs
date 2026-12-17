//! Fixed ordinary send stages; original owners survive until actual disposal.
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
use super::PHASE;
use super::{
    CATALOGUES, Contents, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileCatalogueV1, NativeProfileLifecycleV1, Poll, Result, TrustedDesktopWaylandV1,
    drafts::{Draft, Job as DraftJob},
    messages::Parent,
    poll_fn,
};
use crate::integration_evidence::NativeProfileMessageSendV1;
use std::task::Context;
use wobbegong_secure_client_session::CoreMessageSendWorkV1;

// At most one boxed Draft exists across this slot and the compose slot. Native
// request/future/receipt backing is separately charged by its concrete owner.
pub(in super::super) struct Job(Stage);
enum Stage {
    Draining(Box<Draft>),
    Committing {
        parent: Parent,
        owner: NativeProfileMessageSendV1,
    },
    Recorded {
        parent: Parent,
        owner: NativeProfileMessageSendV1,
    },
}
impl Job {
    pub(super) fn pending(&self) -> bool {
        !matches!(self.0, Stage::Recorded { .. })
    }
    pub(super) fn parent(&self) -> Parent {
        match &self.0 {
            Stage::Draining(draft) => draft.parent(),
            Stage::Committing { parent, .. } | Stage::Recorded { parent, .. } => *parent,
        }
    }
    #[cfg(test)]
    pub(in super::super) fn phase(&self) -> u8 {
        match self.0 {
            Stage::Draining(_) => 0,
            Stage::Committing { .. } => 1,
            Stage::Recorded { .. } => 2,
        }
    }
}

enum Target<'a> {
    Child(&'a mut LinuxClientAttachmentV1, &'a TrustedDesktopWaylandV1),
    // Private catalogue-only component fixture. It uses the actual core and
    // fixed native owner; selected/desktop admission is never manufactured.
    #[cfg(test)]
    Component(&'a mut wobbegong_secure_client_session::LinuxCoreSessionV1),
}
pub(in super::super) struct Scope<'a> {
    catalogues: &'a [Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
    native: &'a NativeProfileLifecycleV1,
    intent: &'a CoreUnlockIntentV1,
    target: Target<'a>,
}
impl<'a> Scope<'a> {
    fn child(
        catalogues: &'a [Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
        native: &'a NativeProfileLifecycleV1,
        intent: &'a CoreUnlockIntentV1,
        child: &'a mut LinuxClientAttachmentV1,
        desktop: &'a TrustedDesktopWaylandV1,
    ) -> Self {
        Self {
            catalogues,
            native,
            intent,
            target: Target::Child(child, desktop),
        }
    }
    #[cfg(test)]
    pub(in super::super) fn component(
        catalogues: &'a [Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
        native: &'a NativeProfileLifecycleV1,
        intent: &'a CoreUnlockIntentV1,
        core: &'a mut wobbegong_secure_client_session::LinuxCoreSessionV1,
    ) -> Self {
        Self {
            catalogues,
            native,
            intent,
            target: Target::Component(core),
        }
    }
    fn stop(&mut self) {
        match &mut self.target {
            Target::Child(child, _) => child.request_stop(),
            #[cfg(test)]
            Target::Component(core) => core.close(),
        }
    }
    fn begin(&mut self, draft: &mut Draft, work: CoreMessageSendWorkV1) -> Result<()> {
        match draft {
            Draft::Catalogue { parent, draft } => {
                let catalogue = catalogue(self.catalogues, *parent)?;
                match &mut self.target {
                    Target::Child(child, desktop) => draft.begin_send_output_retirement(
                        catalogue,
                        child,
                        self.native,
                        self.intent,
                        work,
                        desktop,
                    ),
                    #[cfg(test)]
                    Target::Component(core) => {
                        draft.begin_send_core(catalogue, core, self.native, self.intent, work)
                    }
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Draft::Selected(draft) => match &mut self.target {
                Target::Child(child, desktop) => draft.begin_send_output_retirement(
                    child,
                    self.native,
                    self.intent,
                    work,
                    desktop,
                ),
                #[cfg(test)]
                Target::Component(_) => return Err(LOST),
            },
        }
        .map_err(|_| LOST)
    }
    fn drained(&mut self, draft: &mut Draft) -> Result<bool> {
        fixture_phase!("native-content-send-drain");
        match draft {
            Draft::Catalogue { parent, draft } => {
                let catalogue = catalogue(self.catalogues, *parent)?;
                match &mut self.target {
                    Target::Child(child, desktop) => draft.poll_send_output_retirement(
                        catalogue,
                        child,
                        self.native,
                        self.intent,
                        desktop,
                    ),
                    #[cfg(test)]
                    Target::Component(core) => {
                        draft.poll_send_core(catalogue, core, self.native, self.intent)
                    }
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Draft::Selected(draft) => match &mut self.target {
                Target::Child(child, desktop) => {
                    draft.poll_send_output_retirement(child, self.native, self.intent, desktop)
                }
                #[cfg(test)]
                Target::Component(_) => return Err(LOST),
            },
        }
        .map_err(|_| LOST)
    }
    fn commit(&mut self, draft: Draft) -> Result<NativeProfileMessageSendV1> {
        fixture_phase!("native-content-send-commit");
        match draft {
            Draft::Catalogue { parent, draft } => {
                let catalogue = catalogue(self.catalogues, parent)?;
                match &mut self.target {
                    Target::Child(child, desktop) => draft.begin_send_commit_checked(
                        catalogue,
                        child,
                        self.native,
                        self.intent,
                        desktop,
                    ),
                    #[cfg(test)]
                    Target::Component(_) => {
                        draft.prepare_send_component(catalogue, self.native, self.intent)
                    }
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Draft::Selected(draft) => match &mut self.target {
                Target::Child(child, desktop) => {
                    draft.begin_send_commit_checked(child, self.native, self.intent, desktop)
                }
                #[cfg(test)]
                Target::Component(_) => return Err(LOST),
            },
        }
        .map_err(|_| LOST)
    }
    fn poll(
        &mut self,
        parent: Parent,
        owner: &mut NativeProfileMessageSendV1,
        cx: &mut Context<'_>,
    ) -> Poll<Result<()>> {
        fixture_phase!("native-content-send-poll");
        let result = match parent {
            Parent::Catalogue(index) => {
                let catalogue = match catalogue(self.catalogues, index) {
                    Ok(value) => value,
                    Err(error) => return Poll::Ready(Err(error)),
                };
                match &mut self.target {
                    Target::Child(child, desktop) => owner.poll_catalogue_checked(
                        cx,
                        catalogue,
                        child,
                        self.native,
                        self.intent,
                        desktop,
                    ),
                    #[cfg(test)]
                    Target::Component(_) => {
                        owner.poll_component(cx, catalogue, self.native, self.intent)
                    }
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Parent::Selected => match &mut self.target {
                Target::Child(child, desktop) => {
                    owner.poll_selected_checked(cx, child, self.native, self.intent, desktop)
                }
                #[cfg(test)]
                Target::Component(_) => return Poll::Ready(Err(LOST)),
            },
        };
        result.map(|r| r.map_err(|_| LOST))
    }
    fn record(&mut self, parent: Parent, owner: &mut NativeProfileMessageSendV1) -> Result<()> {
        fixture_phase!("native-content-send-record");
        match parent {
            Parent::Catalogue(index) => {
                let catalogue = catalogue(self.catalogues, index)?;
                match &mut self.target {
                    Target::Child(child, desktop) => owner.record_catalogue_completion(
                        catalogue,
                        child,
                        self.native,
                        self.intent,
                        desktop,
                    ),
                    #[cfg(test)]
                    Target::Component(core) => {
                        owner.record_core_completion(catalogue, core, self.native, self.intent)
                    }
                }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Parent::Selected => match &mut self.target {
                Target::Child(child, desktop) => {
                    owner.record_selected_completion(child, self.native, self.intent, desktop)
                }
                #[cfg(test)]
                Target::Component(_) => return Err(LOST),
            },
        }
        .map_err(|_| LOST)
    }
    fn dispose(&mut self, owner: NativeProfileMessageSendV1) -> Result<()> {
        fixture_phase!("native-content-send-dispose");
        match &mut self.target {
            Target::Child(child, desktop) => {
                owner.retire_completed(child, self.native, self.intent, desktop)
            }
            #[cfg(test)]
            Target::Component(core) => owner.retire_completed_component(core),
        }
        .map_err(|_| LOST)
    }
}
fn catalogue(
    pages: &[Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
    index: usize,
) -> Result<&NativeProfileCatalogueV1> {
    pages.get(index).and_then(Option::as_deref).ok_or(LOST)
}

pub(in super::super) fn start(
    slot: &mut Option<Job>,
    draft: &mut Option<DraftJob>,
    work: CoreMessageSendWorkV1,
    scope: &mut Scope<'_>,
) -> Result<()> {
    let result = (|| {
        if slot.is_some() {
            return Err(LOST);
        }
        let Some(DraftJob::Recorded(mut value)) = draft.take() else {
            return Err(LOST);
        };
        scope.begin(&mut value, work)?;
        *slot = Some(Job(Stage::Draining(value)));
        Ok(())
    })();
    if result.is_err() {
        *slot = None;
        *draft = None;
        scope.stop();
    }
    result
}
pub(in super::super) fn collect(slot: &mut Option<Job>, scope: &mut Scope<'_>) -> Result<()> {
    fixture_phase!("native-content-send-collect");
    let result = (|| {
        if let Some(Job(Stage::Recorded { owner, .. })) = slot.as_ref()
            && !owner.is_outcome_current().map_err(|_| LOST)?
        {
            let Some(Job(Stage::Recorded { owner, .. })) = slot.take() else {
                return Err(LOST);
            };
            scope.dispose(owner)?;
        }
        Ok(())
    })();
    if result.is_err() {
        *slot = None;
        scope.stop();
    }
    result
}
pub(in super::super) fn advance(
    slot: &mut Option<Job>,
    scope: &mut Scope<'_>,
    cx: &mut Context<'_>,
) -> Result<()> {
    collect(slot, scope)?;
    let Some(Job(job)) = slot.take() else {
        return Ok(());
    };
    let result = (|| {
        Ok(match job {
            Stage::Draining(mut draft) => {
                if scope.drained(&mut draft)? {
                    let parent = draft.parent();
                    Stage::Committing {
                        parent,
                        owner: scope.commit(*draft)?,
                    }
                } else {
                    Stage::Draining(draft)
                }
            }
            Stage::Committing { parent, mut owner } => match scope.poll(parent, &mut owner, cx) {
                Poll::Pending => Stage::Committing { parent, owner },
                Poll::Ready(result) => {
                    result?;
                    scope.record(parent, &mut owner)?;
                    Stage::Recorded { parent, owner }
                }
            },
            value @ Stage::Recorded { .. } => value,
        })
    })();
    match result {
        Ok(job) => {
            *slot = Some(Job(job));
            Ok(())
        }
        Err(error) => {
            scope.stop();
            Err(error)
        }
    }
}

impl Contents {
    pub(super) fn collect_send(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        if self.send.is_some() && self.draft.is_some() {
            return Err(LOST);
        }
        collect(
            &mut self.send,
            &mut Scope::child(&self.catalogues, native, intent, child, desktop),
        )?;
        let Some(job) = &self.send else {
            return Ok(false);
        };
        match job.parent() {
            Parent::Catalogue(index) => {
                catalogue(&self.catalogues, index)?;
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
    pub(super) fn take_send(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.send.is_some() {
            return Ok(());
        }
        let Some(work) = self.send_handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        start(
            &mut self.send,
            &mut self.draft,
            work,
            &mut Scope::child(&self.catalogues, native, intent, child, desktop),
        )
    }
    pub(super) async fn poll_send(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut scope = Scope::child(&self.catalogues, native, intent, child, desktop);
        poll_fn(|cx| Poll::Ready(advance(&mut self.send, &mut scope, cx))).await
    }
}
