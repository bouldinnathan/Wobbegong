//! Exact published-conversation request ownership; no native or output authority.
use super::{CoreConversationListHandoffV1, Shared as Catalogue};
use crate::core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1, clock::ProtocolClock,
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, Ref, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

// One actual native message operation at a time. This precharge covers retained
// native page/cursor, literal projection and simultaneous preparation scratch.
// Encoded response and transport copies must be charged separately by delivery.
// The accepted count bounds retained bodies. Reserve two canonical buffers
// (including preparation scratch) and retain the full fixed metadata allowance.
// The endpoint verifies its concrete types and canonical limits against this
// charge before allocating a native future. Counts cannot enlarge the old cap.
fn backing_for_count(count: usize) -> usize {
    32 * 1024 + 2 * count.saturating_mul(9 * 1024).min(48 * 1024)
}
// One retained predecessor and one successor, never two in-flight native reads.
pub(in crate::core_session) const PAGES: usize = 2;

#[path = "core_message_parent.rs"]
mod parent;
pub(super) use parent::Parent;

struct DecodedMessage {
    conversation: Zeroizing<[u8; 16]>,
    limit: usize,
    cursor: Option<Zeroizing<[u8; 16]>>,
}

#[path = "core_message_reservation.rs"]
mod reservation;
pub use reservation::{CoreMessagePageOutputFenceV1, CoreMessagePageReservationV1};

#[path = "core_message_delivery.rs"]
mod delivery;
pub(in crate::core_session) use delivery::Completion;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}

struct Pending {
    number: u64,
    parent: Parent,
    predecessor: Option<u64>,
    cursor_claimed: Cell<bool>,
    conversation: Zeroizing<[u8; 16]>,
    limit: usize,
    deadline: u64,
    original: RetainedBytesV1,
    clock: RefCell<ProtocolClock>,
    taken: Cell<bool>,
    held: Cell<bool>,
    retired: Cell<bool>,
    retired_normally: Cell<bool>,
    refused: Cell<bool>,
    collected: Cell<bool>,
    completed: Cell<bool>,
    published: Cell<Option<bool>>,
    cursor: RefCell<Option<Zeroizing<[u8; 16]>>>,
    reserved: Cell<bool>,
}
impl Pending {
    fn remaining(&self) -> Result<Duration> {
        self.original
            .check_current()
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        let remaining = self
            .deadline
            .checked_sub(now)
            .filter(|n| *n > 0)
            .ok_or(CoreSessionErrorV1)?;
        Ok(Duration::from_nanos(remaining))
    }
}

pub(in crate::core_session) struct Shared {
    catalogue: Rc<Catalogue>,
    status: Cell<Status>,
    pending: RefCell<[Option<Pending>; PAGES]>,
    _memory: MetadataCharge,
}
impl Shared {
    fn request(&self, number: u64) -> Result<Ref<'_, Pending>> {
        Ref::filter_map(
            self.pending.try_borrow().map_err(|_| CoreSessionErrorV1)?,
            |slots| slots.iter().flatten().find(|p| p.number == number),
        )
        .map_err(|_| CoreSessionErrorV1)
    }

    fn is_current(&self) -> Result<bool> {
        match self.status.get() {
            Status::Retired => return Ok(false),
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Active => (),
        }
        let current = self.catalogue.is_current();
        match current {
            Ok(false) => self.status.set(Status::Retired),
            Err(_) => self.status.set(Status::Abandoned),
            Ok(true) => (),
        }
        current
    }

    fn check(&self) -> Result<()> {
        self.is_current()?.then_some(()).ok_or(CoreSessionErrorV1)
    }

    fn pending_current(&self, pending: &Pending) -> Result<bool> {
        if !self.is_current()? {
            return Ok(false);
        }
        self.pending_current_after_shared_check(pending)
    }

    // Only after checking this exact Shared, without an intervening callback,
    // suspension or mutation. The pending deadline and parent remain fresh.
    fn pending_current_after_shared_check(&self, pending: &Pending) -> Result<bool> {
        if pending.retired.get() || pending.refused.get() {
            return Ok(false);
        }
        let current = (|| {
            pending.remaining()?;
            pending
                .parent
                .current(&self.catalogue, &pending.conversation)
        })();
        if !matches!(current, Ok(true)) {
            pending.retired.set(true);
        }
        current
    }
}

/// Exclusive message intake for this exact core's completed-unlock catalogue scope.
///
/// Explicit installation requires the current completed-unlock catalogue handoff.
/// Each accepted target separately retains either a published catalogue entry or
/// the exact selected-conversation owner derived from that same original scope.
/// Intake installation authenticates neither a human nor
/// native custody and cannot publish a result. A fixed native adapter must bind
/// the actual retained descriptor and continue child/desktop/source supervision.
/// Dropping active intake abandons the core; normal lock/selection retirement
/// cancels it first. Retained work cannot keep the selected native lease alive.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessagePageHandoffV1;
/// let forged = CoreMessagePageHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreMessagePageHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreMessagePageHandoffV1 {
    /// Observe original completed-unlock retirement, without polling core/native I/O.
    /// # Errors
    /// Abandonment or original storage, selection or catalogue clock failure.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.is_current()
    }

    /// Take the exact accepted request once, with backing charged before native work.
    /// `None` means no current unclaimed request, not an empty native page.
    /// # Errors
    /// Lost scope, original expiry, reentrant use or insufficient data budget.
    pub fn take_request(&mut self) -> Result<Option<CoreMessagePageWorkV1>> {
        fixture_guard!(self.shared.check(), "native-message-intake-scope-refused")?;
        let (number, memory, preparation, backing) = {
            let slots = fixture_guard!(
                self.shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1),
                "native-message-intake-borrow-refused"
            )?;
            let Some(pending) = slots
                .iter()
                .flatten()
                .find(|p| !p.taken.get() && !p.retired.get())
            else {
                return Ok(None);
            };
            if pending.taken.get()
                || !fixture_guard!(
                    self.shared.pending_current(pending),
                    "native-message-intake-current-refused"
                )?
            {
                return Ok(None);
            }
            let backing = backing_for_count(pending.limit);
            let preparation_bytes = (backing - 32 * 1024) / 2;
            let Ok((memory, preparation)) = fixture_guard!(
                (|| {
                    let memory = pending.original.charge_core_work_metadata(
                        backing - preparation_bytes + mem::size_of::<CoreMessagePageWorkV1>() + 512,
                    )?;
                    let preparation = pending
                        .original
                        .charge_core_work_metadata(preparation_bytes)?;
                    Ok::<_, StorageErrorV1>((memory, preparation))
                })()
                .inspect_err(|error| {
                    #[cfg(not(feature = "linux-process-tests"))]
                    let _ = error;
                    #[cfg(feature = "linux-process-tests")]
                    match (pending.predecessor.is_some(), error) {
                        (false, StorageErrorV1::Capacity) => {
                            std::eprintln!("native-message-charge-first-capacity");
                        }
                        (true, StorageErrorV1::Capacity) => {
                            std::eprintln!("native-message-charge-next-capacity");
                        }
                        (false, _) => {
                            std::eprintln!("native-message-charge-first-validity");
                        }
                        (true, _) => {
                            std::eprintln!("native-message-charge-next-validity");
                        }
                    }
                }),
                "native-message-intake-charge-refused"
            ) else {
                pending.refused.set(true);
                return Err(CoreSessionErrorV1);
            };
            pending.taken.set(true);
            pending.held.set(true);
            (pending.number, memory, preparation, backing)
        };
        let work = CoreMessagePageWorkV1 {
            shared: Rc::clone(&self.shared),
            number,
            memory: Rc::new(memory),
            preparation: Some(Rc::new(preparation)),
            backing,
            data_issued: false,
        };
        fixture_guard!(work.check_current(), "native-message-intake-work-refused")?;
        Ok(Some(work))
    }
}
impl Drop for CoreMessagePageHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One non-cloneable `ReadPage` request, retaining its exact published parent.
///
/// The request count, target and original BOOTTIME deadline come from accepted
/// wire bytes. The deadline is shortened to its exact parent's deadline.
/// Release, lock, scope loss or failed checks permanently retire the work, even
/// without native progress. Backing remains charged until this actual owner drops.
/// This is request bookkeeping, never a native read or private-output permit.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessagePageWorkV1;
/// fn duplicate(value: &CoreMessagePageWorkV1) -> CoreMessagePageWorkV1 { value.clone() }
/// ```
pub struct CoreMessagePageWorkV1 {
    shared: Rc<Shared>,
    number: u64,
    memory: Rc<MetadataCharge>,
    preparation: Option<Rc<MetadataCharge>>,
    backing: usize,
    data_issued: bool,
}
impl CoreMessagePageWorkV1 {
    /// Retain the original native backing once across actual queue/result cleanup.
    /// This accounting token cannot validate or resume work.
    /// # Errors
    /// Lost original work, retirement or repeated extraction.
    pub fn reserve_native_data(&mut self) -> Result<CoreMessagePageDataChargeV1> {
        self.check_current()?;
        if self.data_issued {
            return Err(CoreSessionErrorV1);
        }
        let preparation = Rc::clone(self.preparation.as_ref().ok_or(CoreSessionErrorV1)?);
        self.data_issued = true;
        Ok(CoreMessagePageDataChargeV1 {
            memory: Rc::clone(&self.memory),
            _preparation: preparation,
            backing: self.backing,
        })
    }

    /// Match accounting identity without granting native/output authority.
    /// # Errors
    /// Foreign/unissued charge or noncurrent original work.
    pub fn check_native_data(&self, data: &CoreMessagePageDataChargeV1) -> Result<()> {
        self.check_current()?;
        if !self.data_issued || !Rc::ptr_eq(&self.memory, &data.memory) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }

    fn finish_native_preparation(&mut self, retained_bytes: usize) -> Result<()> {
        self.check_current()?;
        let preparation = self.preparation.as_ref().ok_or(CoreSessionErrorV1)?;
        let retained_limit = 32 * 1024 + (self.backing - 32 * 1024) / 2;
        if !self.data_issued
            || Rc::strong_count(preparation) != 1
            || retained_bytes > retained_limit
        {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()?;
        self.preparation.take();
        Ok(())
    }

    fn is_core_current(&self) -> Result<bool> {
        self.shared.check()?;
        let pending = self.shared.request(self.number)?;
        if !pending.taken.get() || !pending.held.get() || !pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        if pending.retired_normally.get() {
            return if pending.retired.get() && pending.published.get().is_none() {
                Ok(false)
            } else {
                Err(CoreSessionErrorV1)
            };
        }
        // The exact shared owner was checked above; only local request and
        // flag reads intervene. Keep fresh pending deadline/parent checks
        // without walking the same catalogue ancestry twice.
        self.shared
            .pending_current_after_shared_check(&pending)?
            .then_some(true)
            .ok_or(CoreSessionErrorV1)
    }

    fn with_pending<R>(&self, use_pending: impl FnOnce(&Pending) -> Result<R>) -> Result<R> {
        self.shared.check()?;
        let pending = self.shared.request(self.number)?;
        if !pending.taken.get()
            || !pending.held.get()
            || !self.shared.pending_current_after_shared_check(&pending)?
        {
            return Err(CoreSessionErrorV1);
        }
        let value = use_pending(&pending)?;
        if !self.shared.pending_current(&pending)? {
            return Err(CoreSessionErrorV1);
        }
        Ok(value)
    }

    /// Check the original request, exact parent publication, scope, storage and clock.
    /// # Errors
    /// Lost, released, cancelled, expired or previously retired request ownership.
    pub fn check_current(&self) -> Result<()> {
        self.with_pending(|_| Ok(()))
    }

    /// Whether this exact accepted request consumed a published message cursor.
    /// This is request shape, not native cursor ownership or a fresh read grant.
    /// # Errors
    /// Lost/retired request, parent publication or original clock.
    pub fn is_continuation(&self) -> Result<bool> {
        self.with_pending(|p| Ok(p.predecessor.is_some()))
    }

    /// Require the exact original completed unlock, not an equal profile description.
    /// # Errors
    /// Foreign/incomplete/retired unlock, request or parent resource.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.with_pending(|_| self.shared.catalogue.scope.check_intent(intent))
    }

    /// Borrow the exact accepted target and bounded count for fixed native lookup.
    /// No supplied/replacement target or callback result gains output authority.
    /// # Errors
    /// Original ownership, publication or time checks fail before/after preparation.
    pub fn with_conversation_reference<R>(
        &self,
        prepare: impl FnOnce(UntrustedReferenceV1<'_>, usize) -> R,
    ) -> Result<R> {
        self.with_pending(|pending| {
            let reference =
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &pending.conversation)
                    .map_err(|_| CoreSessionErrorV1)?;
            Ok(prepare(reference, pending.limit))
        })
    }

    /// Remaining inherited allowance; no check resets either original clock.
    /// # Errors
    /// Retired/expired work or original ownership loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.with_pending(Pending::remaining)
    }

    /// Original count-bound native data/preparation ceiling, excluding encoded output.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.backing
    }

    /// Complete a fixed Unavailable refusal, with no successful result or output.
    /// # Errors
    /// Noncurrent work; abandoned unfinished work closes the core intake.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        self.with_pending(|pending| {
            (!pending.completed.get())
                .then_some(())
                .ok_or(CoreSessionErrorV1)
        })?;
        self.shared.request(self.number)?.refused.set(true);
        self.shared.check()
    }
}
/// Noncloneable accounting for an actual native query/result; no work authority.
pub struct CoreMessagePageDataChargeV1 {
    memory: Rc<MetadataCharge>,
    _preparation: Rc<MetadataCharge>,
    backing: usize,
}
impl CoreMessagePageDataChargeV1 {
    /// Original fixed backing allowance; no additional memory is granted.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.backing
    }
}
impl fmt::Debug for CoreMessagePageDataChargeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessagePageDataChargeV1([redacted])")
    }
}

impl Drop for CoreMessagePageWorkV1 {
    fn drop(&mut self) {
        let Ok(slot) = self.shared.pending.try_borrow() else {
            self.shared.status.set(Status::Abandoned);
            return;
        };
        if let Some(pending) = slot.iter().flatten().find(|p| p.number == self.number) {
            if self.shared.status.get() == Status::Active
                && !pending.retired.get()
                && !pending.refused.get()
            {
                self.shared.status.set(Status::Abandoned);
            }
            pending.held.set(false);
        }
    }
}
impl fmt::Debug for CoreMessagePageHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessagePageHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreMessagePageWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessagePageWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Install message intake only for this core's actual completed catalogue scope.
    /// Installation alone adds no native consumer or successful output grant.
    /// # Errors
    /// Foreign/duplicate/retired catalogue or budget failure closes the core.
    pub fn install_message_page_handoff(
        &mut self,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<CoreMessagePageHandoffV1> {
        self.run(|state| {
            catalogue.shared.check_current()?;
            if state.unlock_retiring
                || state.message_handoff.is_some()
                || !Rc::ptr_eq(
                    state.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &catalogue.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>() + mem::size_of::<CoreMessagePageHandoffV1>() + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                catalogue: Rc::clone(&catalogue.shared),
                status: Cell::new(Status::Active),
                pending: RefCell::new(std::array::from_fn(|_| None)),
                _memory: memory,
            });
            shared.check()?;
            state.message_handoff = Some(Rc::clone(&shared));
            Ok(CoreMessagePageHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_message_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.message_handoff {
            shared.check()?;
        }
        Ok(())
    }

    fn decode_message(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<DecodedMessage> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| n != value.request_id()) {
                    return Err(StorageErrorV1::Unavailable);
                }
                match value.command() {
                    UntrustedCommandV1::ReadPage {
                        conversation,
                        count,
                        cursor,
                    } => Ok(DecodedMessage {
                        conversation: Zeroizing::new(*conversation.opaque()),
                        limit: usize::from(*count),
                        cursor: cursor.as_ref().map(|c| Zeroizing::new(*c.opaque())),
                    }),
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn message_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let DecodedMessage {
            conversation,
            cursor,
            ..
        } = self.decode_message(original, None)?;
        let predecessor = cursor
            .as_ref()
            .map(|c| self.message_predecessor(&conversation, c))
            .transpose()?
            .flatten();
        if self.message_parent(&conversation)?.is_none()
            || (cursor.is_some() && predecessor.is_none())
        {
            return Ok(Some(RefusalV1::Stale));
        }
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let slots = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        if slots.iter().all(Option::is_some)
            || slots
                .iter()
                .flatten()
                .any(|p| cursor.is_none() || (!p.completed.get() && !p.retired.get()))
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::ReadPage && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }

    pub(in crate::core_session) fn begin_message_request(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ReadPage || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() {
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        let DecodedMessage {
            conversation,
            limit,
            cursor,
        } = self.decode_message(&original, Some(number))?;
        let parent = self.message_parent(&conversation)?;
        let predecessor = cursor
            .as_ref()
            .map(|c| self.message_predecessor(&conversation, c))
            .transpose()?
            .flatten();
        if parent.is_none() || (cursor.is_some() && predecessor.is_none()) {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        if self
            .message_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .all(Option::is_some)
        {
            return Err(CoreSessionErrorV1);
        }
        let (parent, deadline) = parent.ok_or(CoreSessionErrorV1)?;
        let predecessor = if let Some(cursor) = cursor {
            let (number, original) = predecessor.ok_or(CoreSessionErrorV1)?;
            self.release_message_reference(ReferenceKindV1::Cursor, &cursor)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.work_deadline = request.work_deadline.min(original);
            Some(number)
        } else {
            None
        };
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(deadline);
        let shared = self.message_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let slot = slots
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(CoreSessionErrorV1)?;
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let pending = Pending {
            number,
            parent,
            predecessor,
            cursor_claimed: Cell::new(false),
            conversation,
            limit,
            deadline: request.work_deadline,
            original,
            clock: RefCell::new(clock),
            taken: Cell::new(false),
            held: Cell::new(false),
            retired: Cell::new(false),
            retired_normally: Cell::new(false),
            refused: Cell::new(false),
            collected: Cell::new(false),
            completed: Cell::new(false),
            published: Cell::new(None),
            cursor: RefCell::new(Some(self.issuer.issue()?)),
            reserved: Cell::new(false),
        };
        if !shared.pending_current(&pending)? {
            return Err(CoreSessionErrorV1);
        }
        *slot = Some(pending);
        request.phase = Phase::NativePending;
        Ok(())
    }

    pub(in crate::core_session) fn collect_message_request(&mut self) -> Result<bool> {
        let collected = self.collect_message_completion()?;
        let Some(shared) = &self.message_handoff else {
            return Ok(collected);
        };
        shared.check()?;
        let mut slots = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let mut changed = collected;
        for slot in slots.iter_mut() {
            let Some(pending) = slot.as_ref() else {
                continue;
            };
            if pending.completed.get() {
                if pending.retired.get() && !pending.held.get() {
                    *slot = None;
                    changed = true;
                }
                continue;
            }
            if shared.pending_current(pending)? {
                continue;
            }
            if !pending.collected.get() {
                let index = self.index(pending.number)?;
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                if request.command != CommandKindV1::ReadPage
                    || request.phase != Phase::NativePending
                {
                    return Err(CoreSessionErrorV1);
                }
                request.refusal = Some(RefusalV1::Unavailable);
                request.phase = Phase::Terminal;
                pending.collected.set(true);
                changed = true;
            }
            if !pending.held.get() {
                *slot = None;
                changed = true;
            }
        }
        Ok(changed)
    }

    pub(in crate::core_session) fn cancel_message_handoff(&mut self) {
        self.message_completions = std::array::from_fn(|_| None);
        if let Some(shared) = self.message_handoff.take()
            && shared.status.get() != Status::Abandoned
        {
            shared.status.set(Status::Retired);
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::ReadPage && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
