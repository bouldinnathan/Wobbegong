//! Contact-derived reading retains its original source through child disposal.
use super::{Action, Contents, Kind, Name, Phase, Query};
use contract::{command::ReferenceKindV1, response::UntrustedViewV1};

impl Contents {
    pub(super) fn can_open_contact(&self) -> bool {
        self.can_clear_outcome()
            && self.kind == Kind::Contact
            && self.contact.number.is_none()
            && self.contact.source.is_none()
            && self.selected.is_none()
            && self.cursor.is_none()
            && self.names[0]
                .as_ref()
                .is_some_and(|name| name.kind == ReferenceKindV1::Contact)
    }
    pub(in crate::profiles) fn can_continue_contact(&self, action: Action) -> bool {
        self.contact_may_have_effect()
            && self.preview_number.is_some()
            && self.can(action)
            && (action == Action::OpenContact
                || (self.contact.number.is_some()
                    && matches!(
                        action,
                        Action::NextMessages
                            | Action::PrepareDraft
                            | Action::Send
                            | Action::BackMessages
                            | Action::Clear
                    )))
    }
    pub(super) fn begin_conversation(&mut self) -> Result<(), ()> {
        if !self.can_open_contact() {
            return Err(());
        }
        self.contact.source = self.names[0].take();
        self.contact.number = Some(self.number);
        self.after = Some(Query {
            kind: Kind::Conversation,
            cursor: None,
        });
        self.phase = Phase::Queue;
        Ok(())
    }
    pub(super) fn validate_conversation(&self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        let UntrustedViewV1::Conversation {
            conversation,
            contact,
        } = view
        else {
            return Err(());
        };
        let source = self.contact.source.as_ref().ok_or(())?;
        if self.kind != Kind::Conversation
            || !self.mutation_queued
            || self.preview_number.is_none()
            || self
                .contact
                .number
                .is_none_or(|number| number == self.number)
            || contact.kind() != ReferenceKindV1::Contact
            || contact.opaque() != &*source.bytes
            || conversation.kind() != ReferenceKindV1::Conversation
            || *conversation.opaque() == [0; 16]
            || [
                Some(source),
                self.intent.as_ref(),
                self.contact.history.as_ref(),
            ]
            .into_iter()
            .flatten()
            .any(|name| conversation.opaque() == &*name.bytes)
            || self
                .selected
                .as_ref()
                .is_some_and(|name| conversation.opaque() != &*name.bytes)
        {
            return Err(());
        }
        Ok(())
    }
    pub(super) fn capture_conversation(&mut self, view: &UntrustedViewV1<'_>) -> Result<(), ()> {
        self.validate_conversation(view)?;
        if self.selected.is_some() {
            return Err(());
        }
        let UntrustedViewV1::Conversation { conversation, .. } = view else {
            return Err(());
        };
        self.selected = Some(Name::read(conversation, ReferenceKindV1::Conversation)?);
        Ok(())
    }
    pub(super) fn open_messages(&mut self) -> Result<(), ()> {
        if !self.visible()
            || self.kind != Kind::Conversation
            || self.selected.is_none()
            || self.contact.number.is_none()
            || self.contact.source.is_none()
        {
            return Err(());
        }
        self.after = Some(Query {
            kind: Kind::Messages,
            cursor: None,
        });
        // ACK only the selection. Keep its reference, the contact terminal and
        // original comparison until every dependent message/cursor is retired.
        self.phase = Phase::Retire;
        Ok(())
    }
    pub(super) fn release_contact_inputs(&mut self) -> Result<(), ()> {
        let intent = self.intent.take();
        self.release_later(intent)?;
        let history = self.contact.history.take();
        self.release_later(history)
    }
    pub(super) fn release_drained(&mut self) -> Result<(), ()> {
        if self.releasing.iter().any(Option::is_some) || self.release_kind.is_some() {
            return Err(());
        }
        if self
            .after
            .as_ref()
            .is_some_and(|query| query.kind == Kind::Send)
        {
            // The preview terminal is acknowledged, but its draft reference and
            // every original parent stay live until fixed SendDm admission.
            self.send_command()?;
            self.phase = Phase::Queue;
            return Ok(());
        }
        self.phase = if self.contact.number.is_some() {
            if let Some(query) = &self.after {
                if !matches!(query.kind, Kind::Messages | Kind::Draft)
                    || self.selected.is_none()
                    || self.contact.source.is_none()
                {
                    return Err(());
                }
                Phase::Queue
            } else {
                if self.selected.is_some() || self.cursor.is_some() {
                    return Err(());
                }
                Phase::ContactRetire
            }
        } else if self.preview_number.is_some() {
            Phase::PreviewRetire
        } else if self.after.is_some() {
            Phase::Queue
        } else {
            Phase::Idle
        };
        if self.phase == Phase::Idle {
            self.send = super::send::Send::default();
        }
        Ok(())
    }
    pub(super) fn contact_retired(&mut self) -> Result<(), ()> {
        if self.contact.number.is_none()
            || self.contact.source.is_none()
            || self.selected.is_some()
            || self.cursor.is_some()
            || self.releasing.iter().any(Option::is_some)
            || self.release_kind.is_some()
        {
            return Err(());
        }
        self.contact.number = None;
        let source = self.contact.source.take();
        self.release_later(source)?;
        self.release_contact_inputs()
    }
}

#[cfg(test)]
#[path = "profile_conversation_tests.rs"]
mod tests;
