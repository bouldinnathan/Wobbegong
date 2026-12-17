//! Guarded original selection publication and collection, without native authority.
use super::{CoreConversationResourcesV1, Pending, resources::FENCES};
use crate::{
    BufferClassV1, CoreSessionErrorV1,
    core_session::{After, CommandKindV1, LinuxCoreSessionV1, Outgoing, Phase, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{UntrustedResponseV1, UntrustedViewV1},
};
use std::{mem, rc::Rc};
use zeroize::Zeroizing;

pub(in crate::core_session) struct Completion {
    number: u64,
    conversation: Zeroizing<[u8; 16]>,
    contact: Zeroizing<[u8; 16]>,
    pending: Rc<Pending>,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: Option<bool>,
    retiring: bool,
    _memory: MetadataCharge,
}
impl LinuxCoreSessionV1 {
    /// Record only this exact selection's checked conversation/contact names.
    /// Trusted-local bookkeeping: the fixed native owner retains its actual
    /// resolved descriptor and original source/child/desktop restrictions.
    /// Four separately charged guards protect terminal, ready, delivery and use.
    /// No name becomes published before checked encrypted queue acceptance.
    /// # Errors
    /// Foreign/repeated/stale work, wrong names or guards/budget failure closes core.
    pub fn record_owned_conversation_completion(
        &mut self,
        resources: &CoreConversationResourcesV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            resources.check_current()?;
            let shared = state
                .conversation_selection_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            let pending = &resources.work.pending;
            if !Rc::ptr_eq(shared, &resources.work.shared)
                || !shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1)?
                    .as_ref()
                    .is_some_and(|p| Rc::ptr_eq(p, pending))
                || state.conversation_completion.is_some()
                || state.unlock_retiring
                || pending.completed.get()
                || resources.fences_issued.get() != FENCES
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::SelectConversation
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
            {
                return Err(CoreSessionErrorV1);
            }
            let UntrustedViewV1::Conversation {
                conversation,
                contact,
            } = view
            else {
                return Err(CoreSessionErrorV1);
            };
            if conversation.kind() != ReferenceKindV1::Conversation
                || conversation.opaque() != &*pending.name
                || contact.kind() != ReferenceKindV1::Contact
                || contact.opaque() != &*shared.contact.outcome_name
                || conversation.opaque() == contact.opaque()
            {
                return Err(CoreSessionErrorV1);
            }
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let memory = pending
                .original
                .charge_core_work_metadata(mem::size_of::<Completion>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            resources.check_current()?;
            state.capture_snapshot(index)?;
            let snapshot = state.requests[index]
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .snapshot
                .as_mut()
                .ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(pending.deadline);
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            resources.check_current()?;
            let [terminal, ready, delivery, retained] = constraints;
            state.conversation_completion = Some(Completion {
                number: pending.number,
                conversation: Zeroizing::new(*conversation.opaque()),
                contact: Zeroizing::new(*contact.opaque()),
                pending: Rc::clone(pending),
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: None,
                retiring: false,
                _memory: memory,
            });
            pending.completed.set(true);
            Ok(())
        })
    }
}
impl State {
    pub(in crate::core_session) fn selected_message_source(
        &self,
        name: &[u8; 16],
    ) -> Result<Option<super::message_source::Source>> {
        let Some(c) = self
            .conversation_completion
            .as_ref()
            .filter(|c| !c.retiring && c.published == Some(true) && name == &*c.conversation)
        else {
            return Ok(None);
        };
        let shared = self
            .conversation_selection_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        super::message_source::Source::capture(shared, &c.pending).map(Some)
    }

    pub(in crate::core_session) fn check_conversation_completion(&mut self) -> Result<()> {
        let Some(c) = &mut self.conversation_completion else {
            return Ok(());
        };
        c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
        let shared = self
            .conversation_selection_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check_pending(&c.pending)?;
        if c.pending.number != c.number
            || !c.pending.completed.get()
            || c.pending.name != c.conversation
            || shared.contact.outcome_name != c.contact
            || c.pending.published.get() != c.published
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    pub(in crate::core_session) fn conversation_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .conversation_completion
            .as_mut()
            .filter(|c| after.request() == Some(c.number))
        else {
            return Ok(None);
        };
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        c.constraints[index]
            .take()
            .map(Some)
            .ok_or(CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn conversation_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .conversation_completion
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if c.number != request || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: view,
                projection_generation: generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::Conversation {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &c.conversation,
                    )
                    .map_err(|_| CoreSessionErrorV1)?,
                    contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &c.contact)
                        .map_err(|_| CoreSessionErrorV1)?,
                },
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request, control),
        )?;
        output.constraint = self.conversation_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(in crate::core_session) fn publish_conversation(&mut self, number: u64) -> Result<()> {
        self.check_conversation_completion()?;
        let c = self
            .conversation_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if c.number != number || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        c.pending.published.set(Some(true));
        c.published = Some(true);
        Ok(())
    }
    pub(in crate::core_session) fn conversation_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.conversation_completion.as_ref().is_some_and(|c| {
            !c.retiring
                && c.published == Some(true)
                && kind == ReferenceKindV1::Conversation
                && token == &*c.conversation
        })
    }
    pub(in crate::core_session) fn conversation_reference_count(&self) -> u16 {
        u16::from(
            self.conversation_completion
                .as_ref()
                .is_some_and(|c| !c.retiring && c.published == Some(true)),
        )
    }
    pub(in crate::core_session) fn release_conversation_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.conversation_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_conversation_completion()?;
        let c = self
            .conversation_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        c.pending.published.set(Some(false));
        c.published = Some(false);
        Ok(())
    }
    pub(in crate::core_session) fn collect_conversation_completion(&mut self) -> Result<bool> {
        let Some(c) = &mut self.conversation_completion else {
            return Ok(false);
        };
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after,After::Delivery(n,_) if n==c.number));
        if (c.published.is_none() && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published == Some(false) && request.is_none())
        {
            c.retiring = true;
        }
        if !c.retiring
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.after.request() == Some(c.number))
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(false);
        }
        // Retire only after already accepted output drains. No native or data
        // authority remains in this historical disposal fact.
        c.pending.published.set(None);
        c.pending.collected.set(true);
        self.conversation_completion = None;
        Ok(true)
    }
}
