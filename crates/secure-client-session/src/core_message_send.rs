//! Exact one-use send intake. No native mutation, transmission or output authority.
use super::{
    CoreMessageDraftHandoffV1, CoreMessageDraftResourcesV1, Pending as Draft, Shared as Drafts,
    Status,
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
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

// Accounting for a future fixed native adapter, not permission to construct one.
// Its actual request/future/result must independently fit this ceiling. The
// immutable text remains charged to the original draft; it is never recopied here.
const BACKING: usize = 32 * 1024;

#[path = "core_message_send_backing.rs"]
mod backing;
#[path = "core_message_send_context.rs"]
mod context;
#[path = "core_message_send_retirement.rs"]
pub(in crate::core_session) mod retirement;
#[path = "core_message_send_source.rs"]
mod source;
pub use backing::CoreMessageSendPreparationBackingV1;
#[path = "core_message_send_outcome.rs"]
pub(in crate::core_session) mod outcome;
pub use outcome::{CoreMessageSendOutcomeOutputFenceV1, CoreMessageSendOutcomeResourcesV1};

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputPhase {
    Active,
    Draining,
    Drained,
}

pub(in crate::core_session) struct DispatchEffect {
    attempted: Cell<bool>,
    committed: Cell<bool>,
    _memory: MetadataCharge,
}
impl DispatchEffect {
    pub(in crate::core_session) fn committed(&self) -> bool {
        self.committed.get()
    }
    pub(in crate::core_session) fn attempted(&self) -> bool {
        self.attempted.get()
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum WorkStatus {
    Queued,
    Held,
    Refused,
    Retired,
    Abandoned,
    Collected,
}
struct Pending {
    source: Rc<Draft>,
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    context: RefCell<context::SendContext>,
    output: Cell<OutputPhase>,
    status: Cell<WorkStatus>,
    held: Cell<bool>,
    collected: Cell<bool>,
    outcome_name: Zeroizing<[u8; 16]>,
    outcome_reserved: Cell<bool>,
    outcome_completed: Cell<bool>,
    outcome_published: Cell<Option<bool>>,
    effect: Rc<DispatchEffect>,
    _memory: MetadataCharge,
}
pub(in crate::core_session) struct Shared {
    drafts: Rc<Drafts>,
    pending: RefCell<Option<Rc<Pending>>>,
    status: Cell<Status>,
    _memory: MetadataCharge,
}
impl Shared {
    fn current(&self) -> Result<bool> {
        match self.status.get() {
            Status::Retired => return Ok(false),
            Status::Abandoned => return Err(CoreSessionErrorV1),
            Status::Active => (),
        }
        let result = self.drafts.is_current();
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
    fn remaining(&self, pending: &Rc<Pending>) -> Result<Duration> {
        let result = (|| {
            self.check()?;
            if !self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, pending))
                || !matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
                || pending.collected.get()
                || !pending.source.send_claimed.get()
                || !pending.source.completed.get()
                || !pending.source.resources_held.get()
                || pending.deadline > pending.source.deadline
            {
                return Err(CoreSessionErrorV1);
            }
            let source_remaining = if pending.output.get() == OutputPhase::Drained {
                self.retired_source_remaining(pending)?
            } else {
                let published = pending.output.get() == OutputPhase::Active;
                if pending.source.published.get() != Some(published) {
                    return Err(CoreSessionErrorV1);
                }
                self.drafts.check_pending(&pending.source)?;
                pending.source.remaining()?
            };
            pending
                .original
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            let now = pending
                .clock
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .current_time()
                .map_err(|_| CoreSessionErrorV1)?;
            let remaining = pending
                .deadline
                .checked_sub(now)
                .filter(|n| *n > 0)
                .map(Duration::from_nanos)
                .ok_or(CoreSessionErrorV1)?;
            Ok(remaining.min(source_remaining))
        })();
        if result.is_err() && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
        {
            pending.status.set(WorkStatus::Retired);
        }
        result
    }
}

/// Explicit send-request intake under this core's original draft owner. A draft
/// must actually be published, and each draft admits at most one send request.
/// Installation alone cannot send, persist, authorize output or report success.
/// Active drop abandons the core; normal scope retirement revokes this intake.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendHandoffV1;
/// let forged = CoreMessageSendHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreMessageSendHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreMessageSendHandoffV1 {
    /// Observe original scope retirement without advancing native work.
    /// # Errors
    /// Abandoned intake or original scope/storage failure.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }
    /// Take the original request once, precharging bounded native backing.
    /// # Errors
    /// Original loss, reentrant access or exhausted ordinary data budget.
    pub fn take_request(&mut self) -> Result<Option<CoreMessageSendWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(None);
        };
        if pending.status.get() != WorkStatus::Queued {
            return Ok(None);
        }
        self.shared.remaining(&pending)?;
        let memory = if let Ok(memory) = pending.original.charge_core_work_metadata(
            BACKING
                + mem::size_of::<CoreMessageSendWorkV1>()
                + mem::size_of::<CoreMessageSendDataChargeV1>()
                + 512,
        ) {
            Rc::new(memory)
        } else {
            pending.status.set(WorkStatus::Refused);
            return Err(CoreSessionErrorV1);
        };
        pending.status.set(WorkStatus::Held);
        pending.held.set(true);
        let work = CoreMessageSendWorkV1 {
            shared: Rc::clone(&self.shared),
            pending,
            memory,
            data_issued: false,
            preparation_issued: false,
        };
        work.check_current()?;
        Ok(Some(work))
    }
}
impl Drop for CoreMessageSendHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One original `SendDm` request. The original draft work AND resources must
/// remain held. Names cannot replace those owners or retarget immutable input.
/// Native provenance is separate; outcome bookkeeping cannot authenticate a commit.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendWorkV1;
/// fn copy(w: &CoreMessageSendWorkV1) -> CoreMessageSendWorkV1 { w.clone() }
/// ```
pub struct CoreMessageSendWorkV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
    memory: Rc<MetadataCharge>,
    data_issued: bool,
    preparation_issued: bool,
}
impl CoreMessageSendWorkV1 {
    /// Check original request, publication, conversation, scope and clocks.
    /// # Errors
    /// Lost, released, expired, retired, refused or abandoned original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.remaining().map(|_| ())
    }
    /// Match the actual original draft, never an equal name or copied preview.
    /// After exact output retirement this retains private input/owner checks
    /// only; it cannot restore the draft's revoked publication or borrow APIs.
    /// # Errors
    /// Foreign resources, missing original owner or lifetime/publication loss.
    pub fn check_draft_resources(&self, draft: &CoreMessageDraftResourcesV1) -> Result<()> {
        self.check_current()?;
        if !Rc::ptr_eq(&self.shared.drafts, &draft.shared)
            || !Rc::ptr_eq(&self.pending.source, &draft.pending)
        {
            return Err(CoreSessionErrorV1);
        }
        if self.pending.output.get() == OutputPhase::Drained {
            self.shared.retired_source_remaining(&self.pending)?;
        } else {
            draft.check_current()?;
        }
        self.check_current()
    }
    /// Require this exact completed unlock, without renewing it.
    /// # Errors
    /// Foreign, incomplete, retired or lost original unlock/request.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.drafts.catalogue.scope.check_intent(intent)?;
        self.check_current()
    }
    /// Original minimum request/draft/conversation allowance, never a fresh clock.
    /// # Errors
    /// Original lifetime, scope or storage loss.
    pub fn remaining(&self) -> Result<Duration> {
        // The complete lifetime traversal already returns the original minimum
        // allowance. Preserve its result instead of traversing the ancestry twice.
        if self.pending.status.get() != WorkStatus::Held || !self.pending.held.get() {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending)
    }
    /// Once-only charge for a future fixed native request/future/result owner.
    /// Accounting carries no native provenance, output or mutation authority.
    /// # Errors
    /// Repeated extraction or original ownership/lifetime loss.
    pub fn reserve_native_data(&mut self) -> Result<CoreMessageSendDataChargeV1> {
        self.check_current()?;
        if self.data_issued {
            return Err(CoreSessionErrorV1);
        }
        self.data_issued = true;
        Ok(CoreMessageSendDataChargeV1 {
            memory: Rc::clone(&self.memory),
        })
    }
    /// Require this request's exact existing charge. No work permission is granted.
    /// # Errors
    /// Foreign/unissued charge or original loss.
    pub fn check_native_data(&self, data: &CoreMessageSendDataChargeV1) -> Result<()> {
        self.check_current()?;
        if !self.data_issued || !Rc::ptr_eq(&self.memory, &data.memory) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Burn the dispatch opportunity before any possible effect. This bookkeeping
    /// does not establish native custody, output drain, encryption, durable queueing
    /// or permission to mutate/transmit. A fixed native adapter must establish all
    /// its separate prerequisites. No retry or rollback exists; every later refusal
    /// remains Indeterminate, including after handoff retirement or work disposal.
    /// # Errors
    /// Foreign draft/charge, original loss or repeated attempt. Repetition refuses
    /// the work while preserving the first attempt's uncertainty.
    pub fn begin_dispatch_attempt(
        &mut self,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
    ) -> Result<()> {
        self.check_draft_resources(draft)?;
        self.check_native_data(data)?;
        if self.pending.effect.attempted.replace(true) {
            self.pending.status.set(WorkStatus::Refused);
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// The already charged native wrapper ceiling; no extra capacity or authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Consume this request as unavailable. Before dispatch its effect is
    /// `NotApplied`; after any dispatch attempt it remains Indeterminate.
    /// # Errors
    /// Original request, publication, scope or lifetime loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        self.pending.status.set(WorkStatus::Refused);
        Ok(())
    }
}
impl Drop for CoreMessageSendWorkV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active
            && self.pending.status.get() == WorkStatus::Held
        {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
        self.pending.held.set(false);
    }
}
/// Noncloneable accounting held through actual native cleanup. Contains no
/// draft, core or native owner and cannot resume cancelled work.
pub struct CoreMessageSendDataChargeV1 {
    memory: Rc<MetadataCharge>,
}
impl CoreMessageSendDataChargeV1 {
    /// Same fixed ceiling as the original work; not a second grant of capacity.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
}
macro_rules! redacted {
    ($($t:ty),+ $(,)?) => {$(impl fmt::Debug for $t {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($t), "([redacted])")) }
    })+};
}
redacted!(
    CoreMessageSendHandoffV1,
    CoreMessageSendWorkV1,
    CoreMessageSendDataChargeV1
);

impl LinuxCoreSessionV1 {
    /// Install one-use send intake on this exact core's live draft handoff.
    /// No ordinary/native consumer or successful send/output is installed.
    /// # Errors
    /// Foreign, duplicate or retired parent, or exhausted ordinary budget.
    pub fn install_message_send_handoff(
        &mut self,
        drafts: &CoreMessageDraftHandoffV1,
    ) -> Result<CoreMessageSendHandoffV1> {
        self.run(|state| {
            drafts.shared.check()?;
            if state.unlock_retiring
                || state.send_handoff.is_some()
                || !Rc::ptr_eq(
                    state.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &drafts.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>() + mem::size_of::<CoreMessageSendHandoffV1>() + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                drafts: Rc::clone(&drafts.shared),
                pending: RefCell::new(None),
                status: Cell::new(Status::Active),
                _memory: memory,
            });
            shared.check()?;
            state.send_handoff = Some(Rc::clone(&shared));
            Ok(CoreMessageSendHandoffV1 { shared })
        })
    }
}
impl State {
    // The sole caller in check_retained_handoffs has just checked draft_handoff,
    // with no callback or suspension before this call. Require that exact parent
    // and this intake's own state; public send checks still validate ancestry.
    pub(in crate::core_session) fn check_send_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.send_handoff {
            let drafts = self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            if !Rc::ptr_eq(&shared.drafts, drafts) || shared.status.get() != Status::Active {
                return Err(CoreSessionErrorV1);
            }
        }
        Ok(())
    }
    fn send_draft(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Zeroizing<[u8; 16]>> {
        self.storage
            .with_bytes(original, |bytes| {
                let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| n != value.request_id()) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::SendDm { draft } = value.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*draft.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    fn send_source(&self, name: &[u8; 16]) -> Result<Option<Rc<Draft>>> {
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if !self.draft_reference(ReferenceKindV1::Draft, name) {
            return Ok(None);
        }
        let source = shared
            .drafts
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone()
            .ok_or(CoreSessionErrorV1)?;
        shared.drafts.check_pending(&source)?;
        if source.send_claimed.get() {
            return Ok(None);
        }
        if !source.completed.get()
            || !source.resources_held.get()
            || source.published.get() != Some(true)
            || &*source.draft != name
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(Some(source))
    }
    pub(in crate::core_session) fn send_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let name = self.send_draft(original, None)?;
        if self.send_source(&name)?.is_none() {
            return Ok(Some(RefusalV1::Stale));
        }
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        if shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .is_some()
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::SendDm && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_send_request(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::SendDm || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() || request.generation != self.generation {
            request.refusal.get_or_insert(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let number = request.number;
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let name = self.send_draft(&original, Some(number))?;
        let Some(source) = self.send_source(&name)? else {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        };
        let memory = original
            .charge_core_work_metadata(mem::size_of::<Pending>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        let effect = Rc::new(DispatchEffect {
            attempted: Cell::new(false),
            committed: Cell::new(false),
            _memory: original
                .charge_core_work_metadata(mem::size_of::<DispatchEffect>() + 512)
                .map_err(|_| CoreSessionErrorV1)?,
        });
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let context = context::SendContext::new(&mut clock)?;
        let outcome_name = self.issuer.issue()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(source.deadline);
        // Consume send eligibility, not the preview's separately released output.
        // No refusal, ACK, retirement or replacement request can reset this bit.
        source.send_claimed.set(true);
        *slot = Some(Rc::new(Pending {
            source,
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            context: RefCell::new(context),
            output: Cell::new(OutputPhase::Active),
            status: Cell::new(WorkStatus::Queued),
            held: Cell::new(false),
            collected: Cell::new(false),
            outcome_name,
            outcome_reserved: Cell::new(false),
            outcome_completed: Cell::new(false),
            outcome_published: Cell::new(None),
            effect: Rc::clone(&effect),
            _memory: memory,
        }));
        request.send_dispatch_effect = Some(effect);
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn collect_send_request(&mut self) -> Result<bool> {
        let collected = self.collect_message_send_outcome()?;
        let Some(shared) = &self.send_handoff else {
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
            return Ok(collected);
        }
        if !matches!(
            pending.status.get(),
            WorkStatus::Refused | WorkStatus::Retired
        ) {
            return Err(CoreSessionErrorV1);
        }
        // A failed in-flight drain closes the core. It cannot dispose the old
        // restrictions early or manufacture the private drained-source state.
        if self.send_output_retirement.is_some() && pending.output.get() != OutputPhase::Drained {
            return Err(CoreSessionErrorV1);
        }
        let mut changed = false;
        if !pending.collected.get() {
            let index = self.index(pending.number)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::SendDm || request.phase != Phase::NativePending {
                return Err(CoreSessionErrorV1);
            }
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            pending.collected.set(true);
            changed = true;
        }
        if !pending.held.get() {
            self.send_output_retirement = None;
            *shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)? = None;
            changed = true;
        }
        Ok(changed)
    }
    pub(in crate::core_session) fn cancel_send_handoff(&mut self) {
        self.cancel_delivery_handoff();
        self.message_send_outcome_completion = None;
        self.send_output_retirement = None;
        if let Some(shared) = self.send_handoff.take() {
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
            .filter(|r| r.command == CommandKindV1::SendDm && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}

#[cfg(test)]
#[path = "core_message_send_portable_tests.rs"]
mod portable_tests;
