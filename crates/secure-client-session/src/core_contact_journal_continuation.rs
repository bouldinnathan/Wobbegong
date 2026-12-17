//! Once-consumed published cursor handoff; no replacement scan or native cursor.
use super::{
    CoreContactJournalReservationV1, CoreContactJournalWorkV1, CoreSessionErrorV1, ITEMS, Names,
    Pending, Result, WorkStatus,
};
use crate::{
    RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, Phase, RefusalV1, State},
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    mem,
    rc::{Rc, Weak},
};
use zeroize::Zeroizing;

const CURSOR: u64 = 1_u64 << ITEMS;
impl CoreContactJournalWorkV1 {
    /// Observe the exact original predecessor without claiming or moving its cursor.
    /// Routing only: the fixed native adapter must still claim and recheck all owners.
    /// # Errors
    /// Lost source/request, original expiry or storage/scope loss.
    pub fn is_continuation_of(&self, source: &CoreContactJournalReservationV1) -> Result<bool> {
        self.check_current()?;
        source.check_current()?;
        let matches =
            Rc::ptr_eq(&self.shared, &source.work.shared)
                && self.pending.predecessor.as_ref().is_some_and(|parent| {
                    Weak::ptr_eq(parent, &Rc::downgrade(&source.work.pending))
                });
        source.check_current()?;
        self.check_current()?;
        Ok(matches)
    }
}
impl CoreContactJournalReservationV1 {
    /// Claim the exact predecessor whose published cursor this request consumed.
    /// The fixed endpoint must move its original native cursor once. This grants
    /// neither a fresh enumeration nor a replacement snapshot or deadline.
    /// # Errors
    /// Foreign/missing/retired source, remaining old operation references, repeated
    /// claim, first-page work or original ownership/clock loss.
    pub fn claim_continuation_from(&self, source: &Self) -> Result<()> {
        self.check_current()?;
        source.check_current()?;
        let child = &self.work.pending;
        let parent = &source.work.pending;
        if !Rc::ptr_eq(&self.work.shared, &source.work.shared)
            || !child
                .predecessor
                .as_ref()
                .is_some_and(|p| Weak::ptr_eq(p, &Rc::downgrade(parent)))
            || child.deadline > parent.deadline
            || !parent.completed.get()
            || parent.published.get() != Some(0)
            || child.cursor_claimed.replace(true)
        {
            return Err(CoreSessionErrorV1);
        }
        source.check_current()?;
        self.check_current()
    }
}

impl State {
    fn decode_journal_cursor(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Option<Zeroizing<[u8; 16]>>> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|number| value.request_id() != number) {
                    return Err(StorageErrorV1::Unavailable);
                }
                match value.command() {
                    UntrustedCommandV1::ListContactOperations { cursor } => Ok(cursor
                        .as_ref()
                        .map(|cursor| Zeroizing::new(*cursor.opaque()))),
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn contact_journal_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let cursor = self.decode_journal_cursor(original, None)?;
        let predecessor = cursor
            .as_ref()
            .map(|c| self.journal_predecessor(c))
            .transpose()?
            .flatten();
        if cursor.is_some() && predecessor.is_none() {
            return Ok(Some(RefusalV1::Stale));
        }
        // The next native page can contain 32 entries. Do not overcommit the
        // contract's live-operation quota while any predecessor operation remains.
        if predecessor
            .as_ref()
            .is_some_and(|p| p.published.get() != Some(CURSOR))
        {
            return Ok(Some(RefusalV1::Busy));
        }
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let slots = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        if slots.iter().all(Option::is_some)
            || slots.iter().flatten().any(|p| {
                cursor.is_none()
                    || (!p.completed.get()
                        && matches!(p.status.get(), WorkStatus::Queued | WorkStatus::Held))
            })
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::ListContactOperations && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_contact_journal_request(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ListContactOperations
            || request.phase != Phase::Capture
        {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        let cursor = self.decode_journal_cursor(&original, Some(number))?;
        let predecessor = cursor
            .as_ref()
            .map(|c| self.journal_predecessor(c))
            .transpose()?
            .flatten();
        if cursor.is_some() && predecessor.is_none() {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        if predecessor
            .as_ref()
            .is_some_and(|p| p.published.get() != Some(CURSOR))
        {
            return Err(CoreSessionErrorV1);
        }
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<Pending>() + mem::size_of::<CoreContactJournalWorkV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let names = Names::issue(&mut self.issuer)?;
        if let Some(cursor) = cursor {
            self.release_journal_reference(ReferenceKindV1::Cursor, &cursor)?;
        }
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if let Some(parent) = &predecessor {
            request.work_deadline = request.work_deadline.min(parent.deadline);
        }
        let pending = Pending {
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?),
            status: Cell::new(WorkStatus::Queued),
            names: RefCell::new(Some(names)),
            completed: Cell::new(false),
            published: Cell::new(None),
            predecessor: predecessor.as_ref().map(Rc::downgrade),
            cursor_claimed: Cell::new(false),
            _memory: memory,
        };
        pending
            .clock
            .borrow_mut()
            .completed()
            .map_err(|_| CoreSessionErrorV1)?;
        pending.remaining()?;
        let shared = self
            .contact_journal_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let slot = slots
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(CoreSessionErrorV1)?;
        *slot = Some(Rc::new(pending));
        request.phase = Phase::NativePending;
        Ok(())
    }
}
