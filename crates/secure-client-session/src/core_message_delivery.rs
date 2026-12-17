//! Charged exact-result bookkeeping; the fixed endpoint supplies native provenance.
use super::{CoreMessagePageReservationV1, Shared};
use crate::core_session::{After, LinuxCoreSessionV1, Outgoing, Phase, State};
use crate::{BufferClassV1, CoreSessionErrorV1, retained::MetadataCharge};
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedReferenceV1},
    encoded_response_len_v1,
    response::{
        AuthorV1, MessageItemV1, MessageItemsV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
        UntrustedViewV1,
    },
};
use std::{mem, rc::Rc, string::String, vec::Vec};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, CoreSessionErrorV1>;
const ITEMS: usize = 64;
const TEXT: usize = 48 * 1024;

struct Text {
    author: AuthorV1,
    body: Zeroizing<String>,
}

// State owns this independently charged copy. Guards retain Shared, never State.
struct Page {
    conversation: Zeroizing<[u8; 16]>,
    messages: [Option<Text>; ITEMS],
    cursor: Option<Zeroizing<[u8; 16]>>,
    _memory: MetadataCharge,
    text_memory: Option<MetadataCharge>,
}
impl Page {
    fn with_view<R>(&self, use_view: impl FnOnce(UntrustedViewV1<'_>) -> Result<R>) -> Result<R> {
        let mut items = Vec::new();
        items
            .try_reserve_exact(ITEMS)
            .map_err(|_| CoreSessionErrorV1)?;
        if items.capacity() > ITEMS {
            return Err(CoreSessionErrorV1);
        }
        for (index, text) in self.messages.iter().flatten().enumerate() {
            items.push(MessageItemV1 {
                ordinal: u8::try_from(index + 1).map_err(|_| CoreSessionErrorV1)?,
                author: text.author,
                body: &text.body,
                owned_event: None,
            });
        }
        use_view(UntrustedViewV1::MessagePage {
            conversation: UntrustedReferenceV1::new(
                ReferenceKindV1::Conversation,
                &self.conversation,
            )
            .map_err(|_| CoreSessionErrorV1)?,
            items: MessageItemsV1::new(&items).map_err(|_| CoreSessionErrorV1)?,
            cursor: self
                .cursor
                .as_ref()
                .map(|c| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, c))
                .transpose()
                .map_err(|_| CoreSessionErrorV1)?,
        })
    }
}

impl CoreMessagePageReservationV1 {
    fn check_for(&self, shared: &Rc<Shared>) -> Result<u64> {
        self.check_current()?;
        if !Rc::ptr_eq(&self.work.shared, shared) {
            return Err(CoreSessionErrorV1);
        }
        Ok(self.work.number)
    }

    fn capture_page(&self, view: &UntrustedViewV1<'_>) -> Result<Page> {
        self.work.with_pending(|pending| {
            let UntrustedViewV1::MessagePage {
                conversation,
                items,
                cursor,
            } = view
            else {
                return Err(CoreSessionErrorV1);
            };
            if conversation.kind() != ReferenceKindV1::Conversation
                || conversation.opaque() != &*pending.conversation
                || items.len() > pending.limit
                || cursor.as_ref().is_some_and(|c| {
                    c.kind() != ReferenceKindV1::Cursor || c.opaque() != &*self.cursor
                })
            {
                return Err(CoreSessionErrorV1);
            }
            let memory = pending
                .original
                .charge_core_work_metadata(
                    mem::size_of::<Completion>()
                        + ITEMS * mem::size_of::<MessageItemV1<'static>>()
                        + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let text_memory = pending
                .original
                .charge_core_work_metadata(TEXT)
                .map_err(|_| CoreSessionErrorV1)?;
            let mut page = Page {
                conversation: Zeroizing::new(*pending.conversation),
                messages: std::array::from_fn(|_| None),
                cursor: cursor.as_ref().map(|_| Zeroizing::new(*self.cursor)),
                _memory: memory,
                text_memory: Some(text_memory),
            };
            let mut bytes = 0_usize;
            for index in 0..items.len() {
                let item = items.get(index).ok_or(CoreSessionErrorV1)?;
                bytes = bytes
                    .checked_add(item.body.len())
                    .ok_or(CoreSessionErrorV1)?;
                if bytes > TEXT
                    || usize::from(item.ordinal) != index + 1
                    || item.owned_event.is_some()
                {
                    return Err(CoreSessionErrorV1);
                }
                let mut body = Zeroizing::new(String::new());
                body.try_reserve_exact(item.body.len())
                    .map_err(|_| CoreSessionErrorV1)?;
                if body.capacity() > item.body.len() {
                    return Err(CoreSessionErrorV1);
                }
                body.push_str(item.body);
                page.messages[index] = Some(Text {
                    author: item.author,
                    body,
                });
            }
            page.with_view(|_| Ok(()))?;
            Ok(page)
        })
    }
}

pub(in crate::core_session) struct Completion {
    number: u64,
    page: Page,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: bool,
    acknowledged: bool,
    retiring: bool,
}

impl LinuxCoreSessionV1 {
    /// Record the fixed endpoint's own retained message page under its exact request.
    ///
    /// This is local bookkeeping, not authentication of native data. The endpoint
    /// must supply its actual result and four independently charged restrictions
    /// under continuous child/source/desktop supervision. The result owner must
    /// outlive delivery and any published cursor. Names publish only after the
    /// encrypted queue accepts delivery. No ordinary launcher installs this path.
    /// # Errors
    /// Foreign/repeated/stale result, incorrect names/shape, original expiry or
    /// failed constraints/budget closes the core. No partial completion survives.
    pub fn record_owned_message_completion(
        &mut self,
        reservation: &CoreMessagePageReservationV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            let shared = state.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let number = reservation.check_for(shared)?;
            let index = state.index(number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if state.message_completions.iter().all(Option::is_some)
                || state
                    .message_completions
                    .iter()
                    .flatten()
                    .any(|c| c.number == number)
                || state.unlock_retiring
                || request.command != CommandKindV1::ReadPage
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
            {
                return Err(CoreSessionErrorV1);
            }
            reservation.work.with_pending(|p| {
                if p.completed.get() || (p.predecessor.is_some() && !p.cursor_claimed.get()) {
                    return Err(CoreSessionErrorV1);
                }
                Ok(())
            })?;
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let page = reservation.capture_page(view)?;
            // Validate a complete envelope at maximum integer widths before a
            // successful terminal exists. Encoded copies get separate charges.
            page.with_view(|payload| {
                let envelope = UntrustedResponseEnvelopeV1::new(
                    &state.attachment,
                    UntrustedResponseV1::ViewDelivery {
                        control_number: u64::MAX,
                        view_token: &request.view,
                        projection_generation: u64::MAX,
                        remaining_age_ms: 5_000,
                        payload,
                    },
                )
                .map_err(|_| CoreSessionErrorV1)?;
                encoded_response_len_v1(&envelope).map_err(|_| CoreSessionErrorV1)?;
                Ok(())
            })?;
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            reservation.check_current()?;
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(request.work_deadline);
            let [terminal, ready, delivery, retained] = constraints;
            reservation.work.with_pending(|pending| {
                if pending.completed.replace(true) {
                    return Err(CoreSessionErrorV1);
                }
                Ok(())
            })?;
            let slot = state
                .message_completions
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(CoreSessionErrorV1)?;
            *slot = Some(Completion {
                number,
                page,
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: false,
                acknowledged: false,
                retiring: false,
            });
            Ok(())
        })
    }
}

impl State {
    pub(in crate::core_session) fn has_content_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<bool> {
        // Preserve all checks, including fallible history observation, before
        // combining matches. A match cannot skip a different boundary check.
        let catalogue = self.catalogue_reference(kind, token);
        let message = self.message_reference(kind, token);
        let history = self.history_reference(kind, token)?;
        let contact = self.contact_reference(kind, token);
        let journal = self.journal_reference(kind, token);
        let abandonment = self.abandonment_reference(kind, token);
        let outcome = self.abandonment_outcome_reference(kind, token);
        let pinned = self.contact_outcome_reference(kind, token);
        let selected = self.conversation_reference(kind, token);
        let draft = self.draft_reference(kind, token);
        let sent = self.message_send_outcome_reference(kind, token);
        Ok(catalogue
            || message
            || history
            || contact
            || journal
            || abandonment
            || outcome
            || pinned
            || selected
            || draft
            || sent)
    }
    pub(in crate::core_session) fn content_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let catalogue = self.catalogue_constraint(after)?;
        if catalogue.is_some() {
            return Ok(catalogue);
        }
        let contact = self.contact_constraint(after)?;
        if contact.is_some() {
            return Ok(contact);
        }
        let journal = self.journal_constraint(after)?;
        if journal.is_some() {
            return Ok(journal);
        }
        let abandonment = self.abandonment_constraint(after)?;
        if abandonment.is_some() {
            return Ok(abandonment);
        }
        let outcome = self.abandonment_outcome_constraint(after)?;
        if outcome.is_some() {
            return Ok(outcome);
        }
        let pinned = self.contact_outcome_constraint(after)?;
        if pinned.is_some() {
            return Ok(pinned);
        }
        let selected = self.conversation_constraint(after)?;
        if selected.is_some() {
            return Ok(selected);
        }
        let sent = self.message_send_outcome_constraint(after)?;
        if sent.is_some() {
            return Ok(sent);
        }
        let draft = self.draft_constraint(after)?;
        if draft.is_some() {
            return Ok(draft);
        }
        self.message_constraint(after)
    }

    pub(in crate::core_session) fn content_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        match self.requests[self.index(request)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .command
        {
            CommandKindV1::ListConversations => {
                self.catalogue_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::ReadPage => {
                self.message_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::SendDm => self.message_send_outcome_delivery(
                request, control, view, generation, remaining, deadline,
            ),
            CommandKindV1::PrepareDraft => {
                self.draft_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::VerifyContact => {
                self.contact_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::ListContactOperations => {
                self.journal_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::PrepareContactAbandonment => {
                self.abandonment_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::AbandonContactOperation => self.abandonment_outcome_delivery(
                request, control, view, generation, remaining, deadline,
            ),
            CommandKindV1::ConfirmContact => self
                .contact_outcome_delivery(request, control, view, generation, remaining, deadline),
            CommandKindV1::SelectConversation => {
                self.conversation_delivery(request, control, view, generation, remaining, deadline)
            }
            CommandKindV1::PrepareRecovery | CommandKindV1::ConfirmRecovery => {
                self.recovery_delivery(request, control, view, generation, remaining, deadline)
            }
            _ => Err(CoreSessionErrorV1),
        }
    }

    pub(in crate::core_session) fn check_content_completions(&mut self) -> Result<()> {
        self.check_catalogue_completion()?;
        self.check_contact_completion()?;
        self.check_journal_completion()?;
        self.check_abandonment_completion()?;
        self.check_abandonment_outcome()?;
        self.check_contact_outcome()?;
        self.check_conversation_completion()?;
        self.check_message_send_outcome()?;
        self.check_draft_completion()?;
        self.check_message_completion()
    }

    pub(in crate::core_session) fn release_content_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if self.catalogue_reference(kind, token) {
            self.release_catalogue_reference(kind, token)?;
        } else if self.message_reference(kind, token) {
            self.release_message_reference(kind, token)?;
        } else if self.contact_reference(kind, token) {
            self.release_contact_reference(kind, token)?;
        } else if self.journal_reference(kind, token) {
            self.release_journal_reference(kind, token)?;
        } else if self.abandonment_reference(kind, token) {
            self.release_abandonment_reference(kind, token)?;
        } else if self.abandonment_outcome_reference(kind, token) {
            self.release_abandonment_outcome_reference(kind, token)?;
        } else if self.contact_outcome_reference(kind, token) {
            self.release_contact_outcome_reference(kind, token)?;
        } else if self.conversation_reference(kind, token) {
            self.release_conversation_reference(kind, token)?;
        } else if self.message_send_outcome_reference(kind, token) {
            self.release_message_send_outcome_reference(kind, token)?;
        } else if self.draft_reference(kind, token) {
            self.release_draft_reference(kind, token)?;
        }
        Ok(())
    }

    pub(in crate::core_session) fn message_reference_count(&self) -> u16 {
        self.message_completions
            .iter()
            .flatten()
            .filter(|c| c.published && !c.retiring && c.page.cursor.is_some())
            .count()
            .try_into()
            .unwrap_or(u16::MAX)
    }

    pub(in crate::core_session) fn check_message_completion(&mut self) -> Result<()> {
        for c in self.message_completions.iter_mut().flatten() {
            c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
            let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let pending = shared.request(c.number)?;
            if pending.number != c.number
                || !pending.completed.get()
                || !shared.pending_current(&pending)?
                || pending.published.get() != c.published.then_some(c.page.cursor.is_some())
            {
                return Err(CoreSessionErrorV1);
            }
        }
        Ok(())
    }

    pub(in crate::core_session) fn message_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .message_completions
            .iter_mut()
            .flatten()
            .find(|c| after.request() == Some(c.number))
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

    pub(in crate::core_session) fn message_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .message_completions
            .iter()
            .flatten()
            .find(|c| c.number == request && !c.published && !c.retiring)
            .ok_or(CoreSessionErrorV1)?;
        let mut output = c.page.with_view(|payload| {
            Self::encode_parts(
                &mut self.storage,
                &self.attachment,
                UntrustedResponseV1::ViewDelivery {
                    control_number: control,
                    view_token: view,
                    projection_generation: generation,
                    remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                    payload,
                },
                BufferClassV1::Data,
                deadline,
                After::Delivery(request, control),
            )
        })?;
        output.constraint = self.message_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }

    pub(in crate::core_session) fn publish_message(&mut self, number: u64) -> Result<()> {
        self.check_message_completion()?;
        let c = self
            .message_completions
            .iter_mut()
            .flatten()
            .find(|c| c.number == number && !c.published && !c.retiring)
            .ok_or(CoreSessionErrorV1)?;
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared.request(c.number)?;
        pending.published.set(Some(c.page.cursor.is_some()));
        c.published = true;
        Ok(())
    }

    pub(in crate::core_session) fn message_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        kind == ReferenceKindV1::Cursor
            && self
                .message_completions
                .iter()
                .flatten()
                .any(|c| c.published && !c.retiring && c.page.cursor.as_deref() == Some(token))
    }

    pub(in crate::core_session) fn release_message_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.message_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_message_completion()?;
        let c = self
            .message_completions
            .iter_mut()
            .flatten()
            .find(|c| c.published && !c.retiring && c.page.cursor.as_deref() == Some(token))
            .ok_or(CoreSessionErrorV1)?;
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared.request(c.number)?;
        c.page.cursor = None;
        pending.published.set(Some(false));
        Ok(())
    }

    pub(in crate::core_session) fn collect_message_completion(&mut self) -> Result<bool> {
        let mut changed = false;
        for slot in 0..super::PAGES {
            changed |= self.collect_message_page(slot)?;
        }
        Ok(changed)
    }

    fn collect_message_page(&mut self, slot: usize) -> Result<bool> {
        let Some(c) = &mut self.message_completions[slot] else {
            return Ok(false);
        };
        let transferring = self
            .message_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .any(|p| {
                p.predecessor == Some(c.number)
                    && !p.cursor_claimed.get()
                    && !p.refused.get()
                    && !p.retired.get()
            });
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        c.acknowledged |= request.is_none();
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after, After::Delivery(n, _) if n == c.number));
        // A published page cannot be delivered again. Once its acknowledged
        // output has drained, only the cursor and original retained fence remain
        // necessary here; the native owner still retains the actual page.
        let released_text = c.published
            && c.acknowledged
            && !delivering
            && c.page.text_memory.is_some()
            && self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?;
        if released_text {
            for message in &mut c.page.messages {
                drop(message.take());
            }
            drop(c.page.text_memory.take());
        }
        if (!c.published && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published && c.acknowledged && c.page.cursor.is_none() && !transferring)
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
            return Ok(released_text);
        }
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared.request(c.number)?;
        pending.published.set(None);
        pending.retired_normally.set(true);
        pending.retired.set(true);
        self.message_completions[slot] = None;
        Ok(true)
    }

    pub(in crate::core_session) fn message_predecessor(
        &self,
        conversation: &[u8; 16],
        cursor: &[u8; 16],
    ) -> Result<Option<(u64, u64)>> {
        let Some(c) = self.message_completions.iter().flatten().find(|c| {
            c.published
                && !c.retiring
                && c.page.cursor.as_deref() == Some(cursor)
                && &*c.page.conversation == conversation
        }) else {
            return Ok(None);
        };
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared.request(c.number)?;
        if !pending.completed.get()
            || pending.published.get() != Some(true)
            || !shared.pending_current(&pending)?
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(Some((c.number, pending.deadline)))
    }
}
