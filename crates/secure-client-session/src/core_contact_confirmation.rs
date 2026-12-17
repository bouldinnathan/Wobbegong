//! One-use ceremony intake; no human approval, trusted time or mutation authority.
use super::{
    CoreContactComparisonHandoffV1, CoreContactComparisonReservationV1, Pending as Comparison,
    Shared as Comparisons, Status, WorkStatus,
};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, ReferenceKindV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::{Rc, Weak},
    time::Duration,
};
use zeroize::Zeroizing;

const CEREMONY_BACKING: usize = 8 * 1024;
const PROMPT_BACKING: usize = 128 * 1024;
const RETAINED_PROMPT_BACKING: usize = 32 * 1024;

#[path = "core_contact_outcome.rs"]
pub(in crate::core_session) mod outcome;
#[path = "core_contact_retirement.rs"]
pub(in crate::core_session) mod retirement;
pub use outcome::{
    CoreContactOutcomeOutputFenceV1, CoreContactOutcomeResourcesV1, CoreConversationOutputFenceV1,
    CoreConversationResourcesV1, CoreConversationSelectionHandoffV1,
    CoreConversationSelectionWorkV1,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputPhase {
    Active,
    Draining,
    Drained,
}

// Shared with the accepted request, not merely its retiring native handoff.
// Own its charge until BOTH holders disappear. There is deliberately no reset or
// public committed setter: an attempted dispatch alone cannot prove a durable
// outcome. Only exact-core guarded outcome recording marks completion.
pub(in crate::core_session) struct DispatchEffect {
    attempted: Cell<bool>,
    committed: Cell<bool>,
    _memory: MetadataCharge,
}
impl DispatchEffect {
    pub(in crate::core_session) fn attempted(&self) -> bool {
        self.attempted.get()
    }
    pub(in crate::core_session) fn committed(&self) -> bool {
        self.committed.get()
    }
}

struct Pending {
    source: Rc<Comparison>,
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    prompt_claimed: Cell<bool>,
    output: Cell<OutputPhase>,
    effect: Rc<DispatchEffect>,
    outcome_name: Zeroizing<[u8; 16]>,
    outcome_reserved: Cell<bool>,
    outcome_completed: Cell<bool>,
    outcome_published: Cell<Option<bool>>,
    _memory: MetadataCharge,
}

pub(in crate::core_session) struct Shared {
    comparison: Rc<Comparisons>,
    status: Cell<Status>,
    pending: RefCell<Option<Rc<Pending>>>,
    _memory: MetadataCharge,
}
impl Shared {
    fn current(&self) -> Result<bool> {
        match self.status.get() {
            Status::Retired => return Ok(false),
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Active => (),
        }
        let result = (|| {
            let transferred = self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| p.output.get() == OutputPhase::Drained);
            let current = if transferred {
                self.comparison.catalogue.is_current()?
            } else {
                self.comparison.current()?
            };
            if !current {
                return Ok(false);
            }
            if self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| p.status.get() == WorkStatus::Abandoned)
            {
                return Err(CoreSessionErrorV1);
            }
            Ok(true)
        })();
        match result {
            Ok(false) => self.status.set(Status::Retired),
            Err(_) => self.status.set(Status::Abandoned),
            Ok(true) => (),
        }
        result
    }

    fn check(&self) -> Result<()> {
        self.current()?.then_some(()).ok_or(CoreSessionErrorV1)
    }

    fn remaining(&self, pending: &Pending) -> Result<Duration> {
        if let Err(error) = fixture_guard!(self.check(), "native-cf-shared-loss") {
            if matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held) {
                pending.status.set(WorkStatus::Retired);
            }
            return Err(error);
        }
        self.remaining_after_shared_check(pending)
    }

    // The caller has just checked this exact Shared. Only private Cell reads
    // may separate that check from this helper; never cross a callback or await.
    // Request/source/history clocks and retirement on error remain local here.
    fn remaining_after_shared_check(&self, pending: &Pending) -> Result<Duration> {
        let result = (|| {
            if !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
                || !pending.source.completed.get()
                || pending.deadline > pending.source.deadline
            {
                return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-request-binding");
            }
            let source_remaining = if pending.output.get() == OutputPhase::Drained {
                fixture_guard!(
                    self.retired_source_remaining_after_shared_check(pending),
                    "native-cf-retained-source"
                )?
            } else {
                if pending.source.published.get() != Some(false) {
                    return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-source-publication");
                }
                fixture_guard!(
                    self.comparison.remaining(&pending.source),
                    "native-cf-visible-source"
                )?
            };
            fixture_guard!(
                pending
                    .original
                    .check_current()
                    .map_err(|_| CoreSessionErrorV1),
                "native-cf-input-loss"
            )?;
            let now = fixture_guard!(
                fixture_guard!(
                    pending
                        .clock
                        .try_borrow_mut()
                        .map_err(|_| CoreSessionErrorV1),
                    "native-cf-clock-borrow"
                )?
                .current_time()
                .map_err(|_| CoreSessionErrorV1),
                "native-cf-clock-loss"
            )?;
            let remaining = fixture_guard!(
                pending
                    .deadline
                    .checked_sub(now)
                    .filter(|n| *n > 0)
                    .map(Duration::from_nanos)
                    .ok_or(CoreSessionErrorV1),
                "native-cf-request-expired"
            )?;
            Ok(remaining.min(source_remaining))
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Explicit intake for the exact published preview's one-use ceremony request.
/// It installs no consumer, trusted prompt, verification result or contact pin.
/// Dropping active intake abandons its core; normal completed-unlock retirement
/// revokes it. Ordinary launchers do not install this handoff.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactConfirmationHandoffV1;
/// let forged = CoreContactConfirmationHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreContactConfirmationHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactConfirmationHandoffV1 {
    /// Observe original completed-unlock retirement. Exact output retirement
    /// preserves the held confirmation while permanently retiring its preview.
    /// # Errors
    /// Abandonment or original scope/storage loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }

    /// Take one captured request once, after its exact preview name was consumed.
    /// # Errors
    /// Expired/lost input, request, original scope or reentrant access.
    pub fn take_request(&mut self) -> Result<Option<CoreContactConfirmationWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending.filter(|p| p.status.get() == WorkStatus::Queued) else {
            return Ok(None);
        };
        self.shared.remaining(&pending)?;
        pending.status.set(WorkStatus::Held);
        Ok(Some(CoreContactConfirmationWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        }))
    }
}
impl Drop for CoreContactConfirmationHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// Charged pending ceremony bound to the original comparison and accepted request.
/// It can only refuse, never approve. The fixed native adapter must move the same
/// retained comparison into its owner and independently supervise actual custody,
/// child and desktop. Neither metadata nor the original snapshot may be replaced.
/// Refusal retains backing until this owner is actually destroyed.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactConfirmationWorkV1;
/// fn duplicate(value: &CoreContactConfirmationWorkV1) -> CoreContactConfirmationWorkV1 { value.clone() }
/// ```
pub struct CoreContactConfirmationWorkV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}

/// One-use fixed application-backing reservation for this exact pending prompt.
/// The fixed native adapter may reuse it for bounded transaction preparation only
/// after actual prompt reaping and destruction of its transport allocations.
///
/// Retains memory accounting, never original request/native authority. Cancellation,
/// core closure and source destruction cannot release its charge before actual drop.
/// No data, arbitrary allocation size, replacement request or fresh clock is exposed.
/// This is not a process-RSS, TLS-allocator or separate GUI-process memory bound.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactPromptBackingV1;
/// fn duplicate(value: CoreContactPromptBackingV1) { let _ = value.clone(); }
/// ```
pub struct CoreContactPromptBackingV1 {
    pending: Weak<Pending>,
    shared: Weak<Shared>,
    failed: Cell<bool>,
    operation_retired: Cell<bool>,
    scratch: RefCell<Option<MetadataCharge>>,
    _memory: MetadataCharge,
}
impl CoreContactPromptBackingV1 {
    /// Reduce unused comparison backing once after actual operation destruction.
    /// The fixed adapter must first bound every surviving comparison, adapter and
    /// output allocation. This only changes accounting: all original owners and
    /// clocks remain required, and the data lease retains the remaining charge
    /// until actual destruction, including after cancellation.
    /// # Errors
    /// Foreign data/request, unretired operation/parser, repeated reduction,
    /// invalid bound, borrow conflict or original ownership/clock loss.
    pub fn reduce_retained_comparison_backing(
        &self,
        work: &CoreContactConfirmationWorkV1,
        comparison: &CoreContactComparisonReservationV1,
        data: &super::CoreContactComparisonDataChargeV1,
        bytes: usize,
    ) -> Result<()> {
        self.check_request(work)?;
        work.matches_comparison(comparison)?;
        let memory = &comparison.memory;
        let limit = bytes
            .checked_add(512) // Shared accounting allocation and its bookkeeping.
            .filter(|&n| bytes >= comparison.output_backing_limit() && n <= memory.limit.get())
            .ok_or(CoreSessionErrorV1)?;
        if !self.operation_retired.get()
            || !work.pending.effect.attempted.get()
            || comparison.scratch.is_some()
            || data.scratch.is_some()
            || !comparison.data_issued
            || !Rc::ptr_eq(memory, &data.memory)
            || memory.reduced.get()
        {
            return Err(CoreSessionErrorV1);
        }
        memory
            .charge
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .decrease(memory.limit.get() - limit)
            .map_err(|_| CoreSessionErrorV1)?;
        memory.limit.set(limit);
        memory.reduced.set(true);
        work.matches_comparison(comparison)?;
        self.check_request(work)
    }

    /// Fixed retained application allowance; no authority or runtime ceiling increase.
    #[must_use]
    pub fn backing_limit(&self) -> usize {
        if self.operation_retired.get() {
            RETAINED_PROMPT_BACKING
        } else {
            PROMPT_BACKING
        }
    }

    /// Fixed surviving allowance after operation destruction; accounting only.
    #[must_use]
    pub const fn retained_backing_limit(&self) -> usize {
        RETAINED_PROMPT_BACKING
    }

    /// Release operation scratch once, preserving the original request checks.
    /// The fixed adapter must first destroy the prompt transport and mutation
    /// future and prove all surviving allocations fit the retained allowance.
    /// Cancellation alone must never perform this transition.
    /// # Errors
    /// Foreign/lost request, no dispatch attempt, repeated retirement or borrow loss.
    pub fn retire_operation_backing(&self, work: &CoreContactConfirmationWorkV1) -> Result<()> {
        self.check_request(work)?;
        if !work.pending.effect.attempted.get() || self.operation_retired.get() {
            return Err(CoreSessionErrorV1);
        }
        let scratch = self
            .scratch
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .take()
            .ok_or(CoreSessionErrorV1)?;
        drop(scratch);
        self.operation_retired.set(true);
        self.check_request(work)
    }

    /// Require the same original live request; every observed failure is sticky.
    /// # Errors
    /// Wrong, refused, expired, retired or lost original request/core/storage.
    pub fn check_request(&self, work: &CoreContactConfirmationWorkV1) -> Result<()> {
        let result = (|| {
            if self.failed.get() {
                return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-backing-sticky");
            }
            if !Weak::ptr_eq(&self.pending, &Rc::downgrade(&work.pending))
                || !Weak::ptr_eq(&self.shared, &Rc::downgrade(&work.shared))
                || !work.pending.prompt_claimed.get()
            {
                return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-backing-binding");
            }
            fixture_guard!(work.check_current(), "native-cf-backing-current")
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}
impl fmt::Debug for CoreContactPromptBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactPromptBackingV1([redacted])")
    }
}

impl CoreContactConfirmationWorkV1 {
    /// Burn this exact request's dispatch opportunity before any possible write.
    ///
    /// Requires its original live prompt backing, but proves no human approval,
    /// invite freshness, native custody or permission to mutate. The fixed native
    /// adapter must independently establish those facts before dispatch. There is
    /// no retry or rollback of this marker, even if enqueue or completion fails.
    /// Every subsequent refusal is Indeterminate; dropping active work still
    /// abandons its core. Only the separate fixed outcome join may record success.
    /// # Errors
    /// Foreign/lost backing, original request/scope/clock loss or repeated attempt.
    /// A repeated attempt retires active work and leaves uncertainty intact.
    pub fn begin_dispatch_attempt(&mut self, backing: &CoreContactPromptBackingV1) -> Result<()> {
        backing.check_request(self)?;
        if self.pending.effect.attempted.replace(true) {
            self.pending.status.set(WorkStatus::Refused);
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    /// Precharge one concrete prompt before its construction; a failed attempt
    /// also consumes this request's reservation opportunity. No retry or renewal.
    /// # Errors
    /// Repeated/retired request or exhausted existing data budget.
    pub fn reserve_prompt_backing(&mut self) -> Result<CoreContactPromptBackingV1> {
        self.check_current()?;
        if self.pending.prompt_claimed.replace(true) {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                RETAINED_PROMPT_BACKING + mem::size_of::<CoreContactPromptBackingV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let scratch = self
            .pending
            .original
            .charge_core_work_metadata(PROMPT_BACKING - RETAINED_PROMPT_BACKING)
            .map_err(|_| CoreSessionErrorV1)?;
        let value = CoreContactPromptBackingV1 {
            pending: Rc::downgrade(&self.pending),
            shared: Rc::downgrade(&self.shared),
            failed: Cell::new(false),
            operation_retired: Cell::new(false),
            scratch: RefCell::new(Some(scratch)),
            _memory: memory,
        };
        value.check_request(self)?;
        Ok(value)
    }
    /// Check the accepted request, consumed source, original input and all clocks.
    /// # Errors
    /// Expired, refused, retired, cancelled or lost original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.remaining().map(|_| ())
    }

    /// Require the same actual completed unlock, never an equal description.
    /// # Errors
    /// Foreign/retired unlock or original lifetime loss.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared
            .comparison
            .catalogue
            .scope
            .check_intent(intent)?;
        self.check_current()
    }

    /// Require the exact original comparison owner, not its copied intent syntax.
    /// After exact output drain, matching retains only original input ownership;
    /// it does not restore the comparison's retired publication or data-borrow APIs.
    /// # Errors
    /// Foreign reservation, request, original scope or input/clock loss.
    pub fn matches_comparison(
        &self,
        comparison: &CoreContactComparisonReservationV1,
    ) -> Result<()> {
        // These immutable allocation comparisons cannot observe or mutate work.
        // Check the original lifetime even when the comparison is foreign.
        let same = Rc::ptr_eq(&self.shared.comparison, &comparison.work.shared)
            && Rc::ptr_eq(&self.pending.source, &comparison.work.pending);
        self.check_current()?;
        if !same {
            return Err(CoreSessionErrorV1);
        }
        // The full check above already validates the original retired source.
        // Only a private Cell read separates it from this drained return.
        if self.pending.output.get() == OutputPhase::Drained {
            return Ok(());
        }
        comparison.check_current()?;
        self.check_current()
    }

    /// Remaining earlier request/comparison/input allowance, never a fresh clock.
    /// # Errors
    /// Original ownership, input or deadline loss.
    pub fn remaining(&self) -> Result<Duration> {
        // The duration is already the result of the complete current-work
        // validation. Do not discard it and repeat the same ancestry traversal.
        if self.pending.status.get() != WorkStatus::Held {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-work-not-held");
        }
        self.shared.remaining(&self.pending)
    }

    /// Additional fixed bound for the native ceremony wrapper, not data or authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        CEREMONY_BACKING
    }

    /// Request a refusal while retaining the same charged owner until drop.
    /// Before dispatch this is Unavailable/NotApplied; after dispatch it must
    /// remain Indeterminate even if no reply was received or enqueue failed.
    /// The native owner keeps its original data/output restrictions until the core
    /// drains the original preview and retires its source; this does not renew use.
    /// # Errors
    /// Noncurrent or previously refused request, original input/scope or expiry.
    pub fn refuse_unavailable(&mut self) -> Result<()> {
        self.check_current()?;
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}
impl Drop for CoreContactConfirmationWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl fmt::Debug for CoreContactConfirmationHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactConfirmationHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactConfirmationWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactConfirmationWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Install explicit one-use ceremony intake on this exact comparison scope.
    /// No human approval, successful completion, native mutation or ordinary
    /// launcher consumer is installed. Installation failure closes this core.
    /// # Errors
    /// Foreign/missing/duplicate/retired comparison scope or exhausted storage.
    pub fn install_contact_confirmation_handoff(
        &mut self,
        comparison: &CoreContactComparisonHandoffV1,
    ) -> Result<CoreContactConfirmationHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring
                || state.contact_confirmation_handoff.is_some()
                || !Rc::ptr_eq(
                    state.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &comparison.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            comparison.shared.check()?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreContactConfirmationHandoffV1>()
                        + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                comparison: Rc::clone(&comparison.shared),
                status: Cell::new(Status::Active),
                pending: RefCell::new(None),
                _memory: memory,
            });
            shared.check()?;
            state.contact_confirmation_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactConfirmationHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_contact_confirmation_handoff(&mut self) -> Result<()> {
        if let Some(shared) = &self.contact_confirmation_handoff
            && !shared.current()?
        {
            self.cancel_contact_confirmation_handoff();
        }
        Ok(())
    }

    fn decode_confirmation(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Zeroizing<[u8; 16]>> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| value.request_id() != n) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::ConfirmContact { intent } = value.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*intent.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn contact_confirmation_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let name = self.decode_confirmation(original, None)?;
        let shared = self
            .contact_confirmation_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if !self.contact_reference(ReferenceKindV1::Intent, &name) {
            return Ok(Some(RefusalV1::Stale));
        }
        if shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .is_some()
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::ConfirmContact && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }

    pub(in crate::core_session) fn begin_contact_confirmation(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ConfirmContact || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        let name = self.decode_confirmation(&original, Some(number))?;
        if !self.contact_reference(ReferenceKindV1::Intent, &name) {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let memory = original
            .charge_core_work_metadata(
                mem::size_of::<Pending>()
                    + mem::size_of::<CoreContactConfirmationWorkV1>()
                    + 1024
                    + CEREMONY_BACKING,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let effect = Rc::new(DispatchEffect {
            attempted: Cell::new(false),
            committed: Cell::new(false),
            _memory: original
                .charge_core_work_metadata(mem::size_of::<DispatchEffect>() + 512)
                .map_err(|_| CoreSessionErrorV1)?,
        });
        let shared = Rc::clone(
            self.contact_confirmation_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?,
        );
        shared.check()?;
        let source = shared
            .comparison
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone()
            .ok_or(CoreSessionErrorV1)?;
        shared.comparison.remaining(&source)?;
        if !source.completed.get() || source.published.get() != Some(true) || source.intent != name
        {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        self.release_contact_reference(ReferenceKindV1::Intent, &name)?;
        // Fresh syntax from the same issuer; never the consumed preview name.
        let outcome_name = self.issuer.issue()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(source.deadline);
        let pending = Rc::new(Pending {
            source,
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            status: Cell::new(WorkStatus::Queued),
            prompt_claimed: Cell::new(false),
            output: Cell::new(OutputPhase::Active),
            effect: Rc::clone(&effect),
            outcome_name,
            outcome_reserved: Cell::new(false),
            outcome_completed: Cell::new(false),
            outcome_published: Cell::new(None),
            _memory: memory,
        });
        *slot = Some(pending);
        request.contact_dispatch_effect = Some(effect);
        request.phase = Phase::NativePending;
        Ok(())
    }

    pub(in crate::core_session) fn contact_confirmation_retains_source(&self) -> Result<bool> {
        let Some(shared) = &self.contact_confirmation_handoff else {
            return Ok(false);
        };
        let slot = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let Some(pending) = slot.as_ref() else {
            return Ok(false);
        };
        if !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held) {
            return Ok(false);
        }
        if pending.output.get() == OutputPhase::Drained {
            shared.remaining(pending)?;
            return Ok(false);
        }
        let source = shared
            .comparison
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        if !source
            .as_ref()
            .is_some_and(|p| Rc::ptr_eq(p, &pending.source))
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(true)
    }

    pub(in crate::core_session) fn collect_contact_confirmation(&mut self) -> Result<bool> {
        let collected = self.collect_contact_outcome()?;
        let Some(shared) = &self.contact_confirmation_handoff else {
            return Ok(collected);
        };
        shared.check()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(collected);
        };
        if pending.outcome_completed.get() {
            return Ok(collected);
        }
        if matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
            && shared.remaining(&pending).is_ok()
        {
            return Ok(false);
        }
        if !matches!(
            pending.status.get(),
            WorkStatus::Refused | WorkStatus::Retired
        ) {
            return Err(CoreSessionErrorV1);
        }
        let index = self.index(pending.number)?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ConfirmContact || request.phase != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        request.refusal = Some(RefusalV1::Unavailable);
        request.phase = Phase::Terminal;
        *shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)? = None;
        if pending.output.get() == OutputPhase::Drained {
            shared.status.set(Status::Retired);
            self.contact_confirmation_handoff = None;
        }
        self.contact_output_retirement = None;
        Ok(true)
    }

    pub(in crate::core_session) fn cancel_contact_confirmation_handoff(&mut self) {
        self.cancel_conversation_selection();
        self.contact_outcome_completion = None;
        self.contact_output_retirement = None;
        if let Some(shared) = self.contact_confirmation_handoff.take() {
            if let Ok(slot) = shared.pending.try_borrow() {
                if let Some(pending) = &*slot {
                    pending.status.set(WorkStatus::Retired);
                }
            } else {
                shared.status.set(Status::Abandoned);
            }
            if shared.status.get() != Status::Abandoned {
                shared.status.set(Status::Retired);
            }
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::ConfirmContact && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}
