//! Exact journal bookkeeping; native provenance belongs to the fixed endpoint.
use super::super::{PAGES, Pending};
use super::{CoreContactJournalReservationV1, ITEMS, WorkStatus};
use crate::{
    BufferClassV1, CoreSessionErrorV1,
    core_session::{After, LinuxCoreSessionV1, Outgoing, Phase, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedReferenceV1},
    encoded_response_len_v1,
    response::{
        ContactOperationEntriesV1, ContactOperationEntryV1, ContactOperationPhaseV1,
        UntrustedResponseEnvelopeV1, UntrustedResponseV1, UntrustedViewV1,
    },
};
use std::{mem, rc::Rc, vec::Vec};
use zeroize::Zeroizing;

struct Entry {
    name: Zeroizing<[u8; 16]>,
    peer: Zeroizing<[u8; 32]>,
    ordinal: u8,
    phase: ContactOperationPhaseV1,
}
struct Page {
    entries: [Option<Entry>; ITEMS],
    cursor: Option<Zeroizing<[u8; 16]>>,
    _memory: MetadataCharge,
}
impl Page {
    fn mask(&self) -> u64 {
        self.entries.iter().enumerate().fold(
            if self.cursor.is_some() {
                1_u64 << ITEMS
            } else {
                0
            },
            |mask, (index, value)| mask | if value.is_some() { 1_u64 << index } else { 0 },
        )
    }
    fn with_view<R>(&self, use_view: impl FnOnce(UntrustedViewV1<'_>) -> Result<R>) -> Result<R> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(ITEMS)
            .map_err(|_| CoreSessionErrorV1)?;
        if entries.capacity() > ITEMS {
            return Err(CoreSessionErrorV1);
        }
        for entry in self.entries.iter().flatten() {
            entries.push(ContactOperationEntryV1 {
                operation: UntrustedReferenceV1::new(
                    ReferenceKindV1::ContactOperation,
                    &entry.name,
                )
                .map_err(|_| CoreSessionErrorV1)?,
                ordinal: entry.ordinal,
                peer_identity: &entry.peer,
                phase: entry.phase,
            });
        }
        use_view(UntrustedViewV1::ContactOperationList {
            entries: ContactOperationEntriesV1::new(&entries).map_err(|_| CoreSessionErrorV1)?,
            cursor: self
                .cursor
                .as_ref()
                .map(|name| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, name))
                .transpose()
                .map_err(|_| CoreSessionErrorV1)?,
        })
    }
    fn bit(&self, kind: ReferenceKindV1, token: &[u8; 16]) -> Option<usize> {
        match kind {
            ReferenceKindV1::ContactOperation => self
                .entries
                .iter()
                .position(|entry| entry.as_ref().is_some_and(|e| &*e.name == token)),
            ReferenceKindV1::Cursor if self.cursor.as_deref() == Some(token) => Some(ITEMS),
            _ => None,
        }
    }
}
impl CoreContactJournalReservationV1 {
    fn capture_page(&self, view: &UntrustedViewV1<'_>) -> Result<Page> {
        self.check_current()?;
        let UntrustedViewV1::ContactOperationList { entries, cursor } = view else {
            return Err(CoreSessionErrorV1);
        };
        if entries.len() > ITEMS || (cursor.is_some() && entries.len() != ITEMS) {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .work
            .pending
            .original
            .charge_core_work_metadata(
                mem::size_of::<Completion>()
                    + ITEMS * mem::size_of::<ContactOperationEntryV1<'static>>()
                    + 1024,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let mut page = Page {
            entries: std::array::from_fn(|_| None),
            cursor: None,
            _memory: memory,
        };
        for index in 0..entries.len() {
            let entry = entries.get(index).ok_or(CoreSessionErrorV1)?;
            let name = self.names.operations[index]
                .as_deref()
                .ok_or(CoreSessionErrorV1)?;
            if entry.operation.kind() != ReferenceKindV1::ContactOperation
                || entry.operation.opaque() != name
                || usize::from(entry.ordinal) != index + 1
            {
                return Err(CoreSessionErrorV1);
            }
            page.entries[index] = Some(Entry {
                name: Zeroizing::new(*name),
                peer: Zeroizing::new(*entry.peer_identity),
                ordinal: entry.ordinal,
                phase: entry.phase,
            });
        }
        if let Some(cursor) = cursor {
            if cursor.kind() != ReferenceKindV1::Cursor || cursor.opaque() != &*self.names.cursor {
                return Err(CoreSessionErrorV1);
            }
            page.cursor = Some(Zeroizing::new(*self.names.cursor));
        }
        self.check_current()?;
        Ok(page)
    }
}

pub(in crate::core_session) struct Completion {
    number: u64,
    page: Page,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: Option<u64>,
    retiring: bool,
}
impl LinuxCoreSessionV1 {
    /// Record the fixed endpoint's exact retained journal result.
    ///
    /// This is trusted-local bookkeeping, not authentication of candidate data or
    /// output authority. The endpoint supplies its actual retained view and four
    /// independently charged native/request restrictions under continuous actual
    /// child/desktop/source supervision. Retain that result through resource use.
    /// Names publish only when checked delivery is queued, not by this method.
    /// # Errors
    /// Foreign/repeated completion, wrong names/order/shape, expiry, guard failure
    /// or exhausted backing closes the core. No ordinary consumer is installed.
    pub fn record_owned_journal_completion(
        &mut self,
        reservation: &CoreContactJournalReservationV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            reservation.check_current()?;
            let shared = state
                .contact_journal_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            let pending = &reservation.work.pending;
            if !Rc::ptr_eq(shared, &reservation.work.shared)
                || !Rc::ptr_eq(&shared.request(pending.number)?, pending)
                || state.journal_completions.iter().all(Option::is_some)
                || state
                    .journal_completions
                    .iter()
                    .flatten()
                    .any(|c| c.number == pending.number)
                || state.unlock_retiring
                || pending.completed.get()
                || !reservation.data_issued
                || (pending.predecessor.is_some() && !pending.cursor_claimed.get())
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::ListContactOperations
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
            {
                return Err(CoreSessionErrorV1);
            }
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let page = reservation.capture_page(view)?;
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
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(pending.deadline);
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            reservation.check_current()?;
            let [terminal, ready, delivery, retained] = constraints;
            let slot = state
                .journal_completions
                .iter_mut()
                .find(|slot| slot.is_none())
                .ok_or(CoreSessionErrorV1)?;
            *slot = Some(Completion {
                number: pending.number,
                page,
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: None,
                retiring: false,
            });
            pending.completed.set(true);
            Ok(())
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_journal_completion(&mut self) -> Result<()> {
        for c in self.journal_completions.iter_mut().flatten() {
            c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
            let shared = self
                .contact_journal_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            let pending = shared.request(c.number)?;
            if !pending.completed.get()
                || pending.published.get() != c.published
                || c.published.is_some_and(|mask| mask != c.page.mask())
            {
                return Err(CoreSessionErrorV1);
            }
            shared.remaining(&pending)?;
        }
        Ok(())
    }
    pub(in crate::core_session) fn journal_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .journal_completions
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
    pub(in crate::core_session) fn journal_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .journal_completions
            .iter()
            .flatten()
            .find(|c| c.number == request)
            .ok_or(CoreSessionErrorV1)?;
        if c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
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
        output.constraint = self.journal_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(in crate::core_session) fn publish_journal(&mut self, number: u64) -> Result<()> {
        self.check_journal_completion()?;
        let c = self
            .journal_completions
            .iter_mut()
            .flatten()
            .find(|c| c.number == number)
            .ok_or(CoreSessionErrorV1)?;
        if c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.request(number)?.published.set(Some(c.page.mask()));
        c.published = Some(c.page.mask());
        Ok(())
    }
    pub(in crate::core_session) fn journal_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.journal_completions
            .iter()
            .flatten()
            .any(|c| !c.retiring && c.published.is_some() && c.page.bit(kind, token).is_some())
    }
    pub(in crate::core_session) fn journal_reference_count(&self) -> u16 {
        self.journal_completions
            .iter()
            .flatten()
            .filter(|c| !c.retiring)
            .filter_map(|c| c.published)
            .fold(0, |count, mask| {
                count.saturating_add(u16::try_from(mask.count_ones()).unwrap_or(u16::MAX))
            })
    }
    pub(in crate::core_session) fn release_journal_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.journal_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_journal_completion()?;
        let c = self
            .journal_completions
            .iter_mut()
            .flatten()
            .find(|c| c.published.is_some() && !c.retiring && c.page.bit(kind, token).is_some())
            .ok_or(CoreSessionErrorV1)?;
        let index = c.page.bit(kind, token).ok_or(CoreSessionErrorV1)?;
        if index == ITEMS {
            c.page.cursor = None;
        } else {
            c.page.entries[index] = None;
        }
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.request(c.number)?.published.set(Some(c.page.mask()));
        c.published = Some(c.page.mask());
        Ok(())
    }
    pub(in super::super) fn journal_predecessor(
        &self,
        cursor: &[u8; 16],
    ) -> Result<Option<Rc<Pending>>> {
        let Some(c) = self.journal_completions.iter().flatten().find(|c| {
            !c.retiring
                && c.published.is_some()
                && c.page.bit(ReferenceKindV1::Cursor, cursor).is_some()
        }) else {
            return Ok(None);
        };
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let pending = shared.request(c.number)?;
        if !pending.completed.get()
            || pending.published.get() != c.published
            || c.published != Some(c.page.mask())
        {
            return Err(CoreSessionErrorV1);
        }
        shared.remaining(&pending)?;
        Ok(Some(pending))
    }
    // Original core publication only; the fixed endpoint must independently
    // resolve the same native entry/snapshot before it can prepare a preview.
    pub(in super::super) fn journal_prepared_operation(
        &self,
        operation: &[u8; 16],
    ) -> Result<Option<(Rc<Pending>, usize)>> {
        for c in self.journal_completions.iter().flatten() {
            if c.retiring || c.published.is_none() {
                continue;
            }
            let Some(index) = c.page.bit(ReferenceKindV1::ContactOperation, operation) else {
                continue;
            };
            if c.page.entries[index]
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .phase
                != ContactOperationPhaseV1::Prepared
            {
                return Ok(None);
            }
            let shared = self
                .contact_journal_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            let pending = shared.request(c.number)?;
            if !pending.completed.get()
                || pending.published.get() != c.published
                || c.published != Some(c.page.mask())
            {
                return Err(CoreSessionErrorV1);
            }
            shared.remaining(&pending)?;
            return Ok(Some((pending, index)));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn collect_journal_completions(&mut self) -> Result<bool> {
        if self.abandonment_output_retirement.is_some() {
            return Ok(false);
        }
        let mut collected = false;
        for index in 0..PAGES {
            collected |= self.collect_journal_page(index)?;
        }
        Ok(collected)
    }

    pub(in crate::core_session) fn begin_journal_output_retirement(&mut self) -> Result<()> {
        self.check_journal_completion()?;
        for completion in self.journal_completions.iter_mut().flatten() {
            completion.retiring = true;
        }
        Ok(())
    }
    fn collect_journal_page(&mut self, index: usize) -> Result<bool> {
        let Some(c) = &mut self.journal_completions[index] else {
            return Ok(false);
        };
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let transferring = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .any(|p| {
                p.predecessor
                    .as_ref()
                    .and_then(std::rc::Weak::upgrade)
                    .is_some_and(|parent| parent.number == c.number)
                    && !p.cursor_claimed.get()
                    && matches!(p.status.get(), WorkStatus::Queued | WorkStatus::Held)
            });
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after, After::Delivery(n, _) if n == c.number));
        if (c.published.is_none() && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published == Some(0) && request.is_none() && !transferring)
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
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let slot = slots
            .iter_mut()
            .find(|p| p.as_ref().is_some_and(|p| p.number == c.number))
            .ok_or(CoreSessionErrorV1)?;
        let pending = slot.as_ref().ok_or(CoreSessionErrorV1)?;
        if !pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        pending.published.set(None);
        pending.status.set(WorkStatus::Collected);
        *slot = None;
        self.journal_completions[index] = None;
        Ok(true)
    }
}
