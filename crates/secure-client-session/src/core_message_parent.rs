//! Distinct exact message ancestry: published catalogue entry or selected conversation.
use super::{Catalogue, CoreMessagePageWorkV1};
use crate::{
    CoreConversationListReservationV1, CoreConversationResourcesV1, CoreSessionErrorV1,
    core_session::{
        Result, State,
        catalogue_request::contact::confirmation::outcome::selection::message_source::Source,
    },
};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use std::rc::Rc;

pub(in crate::core_session) enum Parent {
    Catalogue { number: u64, bit: u64 },
    Selected(Source),
}
impl Parent {
    pub(in crate::core_session) fn current(
        &self,
        catalogue: &Rc<Catalogue>,
        name: &[u8; 16],
    ) -> Result<bool> {
        match self {
            Self::Catalogue { number, bit } => {
                let parent = catalogue.request(*number)?;
                Ok(!parent.retired.get()
                    && !parent.refused.get()
                    && parent.completed.get()
                    && parent.work_held.get()
                    && parent.published.get().is_some_and(|mask| mask & bit != 0))
            }
            Self::Selected(source) => source.check_for(catalogue, name),
        }
    }
    pub(super) fn same(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Catalogue { number: a, bit: x }, Self::Catalogue { number: b, bit: y }) => {
                a == b && x == y
            }
            (Self::Selected(a), Self::Selected(b)) => a.same(b),
            _ => false,
        }
    }
}
impl CoreMessagePageWorkV1 {
    /// Match this request's exact selected-conversation owner and published name.
    /// This is local request ancestry, never native descriptor or output authority.
    /// # Errors
    /// Catalogue ancestry, foreign/released selection, original loss or expiry.
    pub fn check_selected_conversation(
        &self,
        selected: &CoreConversationResourcesV1,
    ) -> Result<()> {
        self.with_pending(|pending| {
            let Parent::Selected(source) = &pending.parent else {
                return Err(CoreSessionErrorV1);
            };
            if !source.matches(selected)? {
                return Err(CoreSessionErrorV1);
            }
            let reference =
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &pending.conversation)
                    .map_err(|_| CoreSessionErrorV1)?;
            selected
                .is_published_conversation(&reference)?
                .then_some(())
                .ok_or(CoreSessionErrorV1)
        })
    }
    /// Observe exact selected ownership without returning a copied routing token.
    /// A match does not authorize a native read or renew the original lifetime.
    /// # Errors
    /// Lost/expired work or selected owner; a matching released reference also fails.
    pub fn belongs_to_selected_conversation(
        &self,
        selected: &CoreConversationResourcesV1,
    ) -> Result<bool> {
        let matched = self.with_pending(|pending| match &pending.parent {
            Parent::Selected(source) => source.matches(selected),
            Parent::Catalogue { .. } => Ok(false),
        })?;
        if matched {
            self.check_selected_conversation(selected)?;
        }
        selected.check_current()?;
        self.check_current()?;
        Ok(matched)
    }

    /// Check this request against its actual retained catalogue reservation.
    /// This is a local identity/binding check; native provenance is still required.
    /// # Errors
    /// Selected ancestry, wrong core/page, released name or original owner loss.
    pub fn check_catalogue(&self, catalogue: &CoreConversationListReservationV1) -> Result<()> {
        self.with_pending(|pending| {
            let Parent::Catalogue { number, .. } = &pending.parent else {
                return Err(CoreSessionErrorV1);
            };
            if catalogue.check_for(&self.shared.catalogue)? != *number {
                return Err(CoreSessionErrorV1);
            }
            let reference =
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &pending.conversation)
                    .map_err(|_| CoreSessionErrorV1)?;
            catalogue
                .is_published_reference(&reference)?
                .then_some(())
                .ok_or(CoreSessionErrorV1)
        })
    }
    /// Match the exact retained catalogue without extracting its conversation name.
    /// A routing observation neither starts a read nor grants later use.
    /// # Errors
    /// Lost/expired work or catalogue; a matching released conversation also fails.
    pub fn belongs_to_catalogue(
        &self,
        catalogue: &CoreConversationListReservationV1,
    ) -> Result<bool> {
        let matched = self.with_pending(|pending| match &pending.parent {
            Parent::Catalogue { number, .. } => {
                catalogue.matches_request(&self.shared.catalogue, *number)
            }
            Parent::Selected(_) => Ok(false),
        })?;
        if matched {
            self.check_catalogue(catalogue)?;
        }
        catalogue.check_current()?;
        self.check_current()?;
        Ok(matched)
    }
}
impl State {
    pub(in crate::core_session) fn message_parent(
        &self,
        conversation: &[u8; 16],
    ) -> Result<Option<(Parent, u64)>> {
        for completion in self
            .catalogue_completions
            .iter()
            .flatten()
            .filter(|c| c.published && !c.retiring)
        {
            if let Some(bit) = completion.page.conversation_bit(conversation) {
                let parent = self
                    .catalogue_handoff
                    .as_ref()
                    .ok_or(CoreSessionErrorV1)?
                    .request(completion.number)?;
                if parent.published.get().is_none_or(|mask| mask & bit == 0) {
                    return Err(CoreSessionErrorV1);
                }
                return Ok(Some((
                    Parent::Catalogue {
                        number: completion.number,
                        bit,
                    },
                    parent.deadline,
                )));
            }
        }
        let Some(source) = self.selected_message_source(conversation)? else {
            return Ok(None);
        };
        let deadline = source.deadline();
        Ok(Some((Parent::Selected(source), deadline)))
    }
}
