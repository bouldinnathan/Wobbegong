//! Exact catalogue/selected message routing through the same two retained slots.
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
use super::PHASE;
use super::{
    Contents, CoreMessagePageWorkV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileLifecycleV1, NativeProfileMessagePageV1, NativeProfileMessageReadV1, Poll, Result,
    TrustedDesktopWaylandV1, poll_fn,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use crate::integration_evidence::{
    NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1,
};

macro_rules! fixture_message_state {
    ($state:literal, $progress:literal) => {
        #[cfg(all(
            test,
            feature = "native-linux-core-credential-composition-tests",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        super::super::contact_supervision::fixture_message_state($state, $progress);
    };
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Parent {
    Catalogue(usize),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected,
}
pub(super) enum Message {
    Catalogue {
        parent: usize,
        page: NativeProfileMessagePageV1,
    },
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected(NativeProfileSelectedMessagePageV1),
}
pub(super) enum Read {
    Catalogue {
        slot: usize,
        parent: usize,
        read: NativeProfileMessageReadV1,
    },
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected {
        slot: usize,
        read: NativeProfileSelectedMessageReadV1,
    },
}
impl Message {
    pub(super) fn parent(&self) -> Parent {
        match self {
            Self::Catalogue { parent, .. } => Parent::Catalogue(*parent),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(_) => Parent::Selected,
        }
    }
    pub(super) fn is_core_current(&self) -> Result<bool> {
        match self {
            Self::Catalogue { page, .. } => page.is_core_current(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(page) => page.is_core_current(),
        }
        .map_err(|_| LOST)
    }
    fn matches_continuation(&self, work: &CoreMessagePageWorkV1) -> Result<bool> {
        match self {
            Self::Catalogue { page, .. } => page.matches_continuation(work),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(page) => page.matches_continuation(work),
        }
        .map_err(|_| LOST)
    }
}
impl Contents {
    fn message_parent(&self, work: &CoreMessagePageWorkV1) -> Result<Parent> {
        let mut found = None;
        for (index, page) in self.catalogues.iter().enumerate() {
            if let Some(page) = page
                && page.matches_message(work).map_err(|_| LOST)?
                && found.replace(Parent::Catalogue(index)).is_some()
            {
                return Err(LOST);
            }
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if self.contacts.matches_message(work)? && found.replace(Parent::Selected).is_some() {
            return Err(LOST);
        }
        found.ok_or(LOST)
    }
    fn message_predecessor(&self, work: &CoreMessagePageWorkV1, parent: Parent) -> Result<usize> {
        let mut found = None;
        for (index, message) in self.messages.iter().enumerate() {
            if let Some(message) = message
                && message.matches_continuation(work)?
                && (message.parent() != parent || found.replace(index).is_some())
            {
                return Err(LOST);
            }
        }
        found.ok_or(LOST)
    }
    pub(super) fn take_message(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        fixture_phase!("native-content-message-take-entry");
        if self.message_read.is_some() {
            fixture_phase!("native-content-message-take-existing-read");
            fixture_message_state!("reading", false);
            return Ok(());
        }
        let Some(work) = self.message_handoff.take_request().map_err(|_| {
            fixture_phase!("native-pagination-request-refused");
            LOST
        })?
        else {
            fixture_phase!("native-content-message-request-absent");
            fixture_message_state!("request-absent", false);
            return Ok(());
        };
        fixture_phase!("native-content-message-request-taken");
        fixture_message_state!("request-taken", true);
        let slot = self
            .messages
            .iter()
            .position(Option::is_none)
            .ok_or(LOST)
            .inspect_err(|_| {
                fixture_phase!("native-pagination-slot-refused");
            })?;
        let parent = self.message_parent(&work).inspect_err(|_| {
            fixture_phase!("native-pagination-parent-refused");
        })?;
        let predecessor = if work.is_continuation().map_err(|_| {
            fixture_phase!("native-pagination-shape-refused");
            LOST
        })? {
            fixture_phase!("native-content-message-continuation");
            Some(self.message_predecessor(&work, parent).inspect_err(|_| {
                fixture_phase!("native-pagination-predecessor-refused");
            })?)
        } else {
            fixture_phase!("native-content-message-prepare");
            if self.messages.iter().any(Option::is_some) {
                return Err(LOST);
            }
            None
        };
        let read = match parent {
            Parent::Catalogue(parent) => {
                let catalogue = self
                    .catalogues
                    .get_mut(parent)
                    .and_then(Option::as_mut)
                    .ok_or(LOST)?;
                let read = if let Some(predecessor) = predecessor {
                    let page = match self.messages[predecessor].as_mut().ok_or(LOST)? {
                        Message::Catalogue { page, .. } => page,
                        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                        Message::Selected(_) => return Err(LOST),
                    };
                    page.begin_continuation_checked(catalogue, child, native, intent, work, desktop)
                        .map_err(|_| LOST)?
                } else {
                    catalogue
                        .begin_message_page_checked(child, native, intent, work, desktop)
                        .map_err(|_| LOST)?
                };
                Read::Catalogue { slot, parent, read }
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Parent::Selected => {
                let read = if let Some(predecessor) = predecessor {
                    let Message::Selected(page) =
                        self.messages[predecessor].as_mut().ok_or(LOST)?
                    else {
                        return Err(LOST);
                    };
                    page.begin_continuation_checked(child, native, intent, work, desktop)
                        .map_err(|_| LOST)?
                } else {
                    self.contacts
                        .begin_selected_message(child, native, intent, work, desktop)
                        .inspect_err(|_| {
                            fixture_phase!("native-selected-message-begin-refused");
                            #[cfg(test)]
                            eprintln!("native-selected-message-begin-refused");
                        })?
                };
                Read::Selected { slot, read }
            }
        };
        self.message_read = Some(read);
        fixture_phase!("native-content-message-read-started");
        fixture_message_state!("read-started", true);
        Ok(())
    }
    pub(super) async fn poll_message(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        fixture_phase!("native-content-message-poll-entry");
        let Some(read) = &mut self.message_read else {
            fixture_phase!("native-content-message-poll-idle");
            fixture_message_state!("poll-idle", false);
            return Ok(());
        };
        fixture_phase!("native-content-message-poll");
        let (slot, ready) = match read {
            Read::Catalogue { slot, parent, read } => {
                let catalogue = self
                    .catalogues
                    .get(*parent)
                    .and_then(Option::as_ref)
                    .ok_or(LOST)?;
                let result = poll_fn(|cx| {
                    Poll::Ready(read.poll_checked(cx, catalogue, child, native, intent, desktop))
                })
                .await;
                (
                    *slot,
                    result.map(|result| {
                        result.map(|page| Message::Catalogue {
                            parent: *parent,
                            page,
                        })
                    }),
                )
            }
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Read::Selected { slot, read } => {
                let result = poll_fn(|cx| {
                    Poll::Ready(read.poll_checked(cx, child, native, intent, desktop))
                })
                .await;
                if matches!(&result, Poll::Ready(Err(_))) {
                    fixture_phase!("native-selected-message-poll-refused");
                    #[cfg(test)]
                    eprintln!("native-selected-message-poll-refused");
                }
                (*slot, result.map(|result| result.map(Message::Selected)))
            }
        };
        if let Poll::Ready(result) = ready {
            let target = self
                .messages
                .get_mut(slot)
                .filter(|p| p.is_none())
                .ok_or(LOST)?;
            *target = Some(result.map_err(|_| LOST)?);
            self.message_read = None;
            fixture_phase!("native-content-message-complete");
            fixture_message_state!("read-ready", true);
            match target.as_mut().ok_or(LOST)? {
                Message::Catalogue { parent, page } => {
                    let catalogue = self
                        .catalogues
                        .get(*parent)
                        .and_then(Option::as_ref)
                        .ok_or(LOST)?;
                    page.record_completion(catalogue, child, native, intent, desktop)
                        .map_err(|_| LOST)?;
                }
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                Message::Selected(page) => {
                    page.record_completion(child, native, intent, desktop)
                        .inspect_err(|_| {
                            fixture_phase!("native-selected-message-record-refused");
                            #[cfg(test)]
                            eprintln!("native-selected-message-record-refused");
                        })
                        .map_err(|_| LOST)?;
                }
            }
            fixture_message_state!("recorded", true);
        } else {
            fixture_phase!("native-content-message-poll-pending");
            fixture_message_state!("poll-pending", false);
        }
        Ok(())
    }
}
