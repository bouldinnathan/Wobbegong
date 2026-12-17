//! Bounded literal input and preview under the original checked conversation.
use super::{Action, Contents, Kind, Name, PaintState, Phase, Query};
use contract::{command::ReferenceKindV1, response::UntrustedViewV1};
use session::LinuxGuiPeerV1;
use zeroize::Zeroizing;

pub(crate) const MAX_BYTES: usize = 8192;
// Live editor text, bounded GTK bridge, retained command text and replacement
// copy. Toolkit/OS internals are outside the existing application-copy budget.
pub(super) const BACKING_BYTES: usize = 4 * MAX_BYTES;

pub(crate) fn fits_insert(current: usize, incoming: &str) -> bool {
    current
        .checked_add(incoming.len())
        .is_some_and(|bytes| bytes <= MAX_BYTES)
}

#[derive(Default)]
pub(super) struct Compose {
    pub(super) text: Option<Zeroizing<String>>,
}
impl Compose {
    fn accept(&mut self, text: &str) -> Result<(), ()> {
        if self.text.is_some() || text.is_empty() || text.len() > MAX_BYTES {
            return Err(());
        }
        let mut owned = Zeroizing::new(String::new());
        owned.try_reserve_exact(MAX_BYTES).map_err(|_| ())?;
        if owned.capacity() > MAX_BYTES {
            return Err(());
        }
        owned.push_str(text);
        self.text = Some(owned);
        Ok(())
    }
}
impl Contents {
    pub(super) fn can_prepare_draft(&self) -> bool {
        self.visible()
            && self.kind == Kind::Messages
            && self
                .selected
                .as_ref()
                .is_some_and(|name| name.kind == ReferenceKindV1::Conversation)
            && self.compose.text.is_none()
            && self.contact.input.is_none()
            && self.contact.picking.is_none()
    }
    pub(super) fn can_return_to_messages(&self) -> bool {
        self.visible()
            && self.kind == Kind::Draft
            && self.selected.is_some()
            && self.names[0]
                .as_ref()
                .is_some_and(|name| name.kind == ReferenceKindV1::Draft)
    }
    pub(super) fn compose_identity(&self, painting: PaintState) -> bool {
        self.paint_state() == Some(painting) && self.can(Action::PrepareDraft)
    }
    pub(in crate::profiles) fn compose_current(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: PaintState,
    ) -> Result<bool, ()> {
        Ok(self.backing.is_some()
            && self.compose_identity(painting)
            && self.same_view(peer, painting)?)
    }
    pub(in crate::profiles) fn prepare_draft(
        &mut self,
        peer: &mut LinuxGuiPeerV1,
        painting: PaintState,
        text: &str,
    ) -> Result<(), ()> {
        if !self.compose_current(peer, painting)? {
            return Ok(());
        }
        self.stage_draft(text)?;
        self.controls(peer)
    }
    fn stage_draft(&mut self, text: &str) -> Result<(), ()> {
        if !self.can(Action::PrepareDraft) {
            return Err(());
        }
        self.compose.accept(text)?;
        self.prepare_release(Action::PrepareDraft)?;
        self.after = Some(Query {
            kind: Kind::Draft,
            cursor: None,
        });
        self.notice = "";
        // Retire the old message view and cursor, retaining the original
        // conversation and, when selected, its original contact job.
        self.phase = Phase::Retire;
        Ok(())
    }
    pub(super) fn validate_draft(&self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        let UntrustedViewV1::DraftPreview {
            draft,
            conversation,
            body,
        } = view
        else {
            return Err(());
        };
        let selected = self.selected.as_ref().ok_or(())?;
        if self.kind != Kind::Draft
            || selected.kind != ReferenceKindV1::Conversation
            || conversation.kind() != ReferenceKindV1::Conversation
            || conversation.opaque() != &*selected.bytes
            || draft.kind() != ReferenceKindV1::Draft
            || *draft.opaque() == [0; 16]
            || body.len() > MAX_BYTES
            || self.compose.text.as_deref().map(String::as_str) != Some(*body)
            || [
                Some(selected),
                self.contact.source.as_ref(),
                self.intent.as_ref(),
                self.contact.history.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|name| draft.opaque() == &*name.bytes)
            || self.names[0].as_ref().is_some_and(|name| {
                name.kind != ReferenceKindV1::Draft || draft.opaque() != &*name.bytes
            })
        {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn capture_draft(&mut self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        self.validate_draft(view)?;
        if self.names.iter().any(Option::is_some) || self.cursor.is_some() {
            return Err(());
        }
        let UntrustedViewV1::DraftPreview { draft, .. } = view else {
            return Err(());
        };
        self.names[0] = Some(Name::read(draft, ReferenceKindV1::Draft)?);
        Ok(())
    }
}

#[cfg(test)]
#[path = "profile_compose_tests.rs"]
mod tests;
