//! Exact retained contact-result intake and original selection ownership.
use super::{
    CoreContactOutcomeResourcesV1, OutputPhase, Pending as ContactPending, Shared as ContactShared,
    WorkStatus,
};
use crate::{
    CoreSessionErrorV1, CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1},
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
};
use zeroize::Zeroizing;

const BACKING: usize = 8 * 1024;
#[path = "core_conversation_resources.rs"]
mod resources;
pub use resources::{CoreConversationOutputFenceV1, CoreConversationResourcesV1};
#[path = "core_conversation_delivery.rs"]
pub(in crate::core_session) mod delivery;
#[path = "core_conversation_message_source.rs"]
pub(in crate::core_session) mod message_source;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}
struct Pending {
    original: RetainedBytesV1,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    taken: Cell<bool>,
    held: Cell<bool>,
    refused: Cell<bool>,
    collected: Cell<bool>,
    name: Zeroizing<[u8; 16]>,
    reserved: Cell<bool>,
    completed: Cell<bool>,
    published: Cell<Option<bool>>,
    _memory: MetadataCharge,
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
    source: Rc<ContactShared>,
    contact: Rc<ContactPending>,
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
        let result = (|| {
            if !self.source.current()? || self.contact.status.get() != WorkStatus::Held {
                return Ok(false);
            }
            if self.contact.output.get() != OutputPhase::Drained
                || !self.contact.outcome_reserved.get()
                || !self.contact.outcome_completed.get()
                || !self.contact.effect.committed()
            {
                return Err(CoreSessionErrorV1);
            }
            self.source.remaining_after_shared_check(&self.contact)?;
            if let Some(pending) = &*self.pending.try_borrow().map_err(|_| CoreSessionErrorV1)?
                && !pending.collected.get()
            {
                pending.remaining()?;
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
    fn published(&self) -> Result<bool> {
        Ok(self.current()? && self.contact.outcome_published.get() == Some(true))
    }
    fn check_pending(&self, pending: &Rc<Pending>) -> Result<()> {
        self.check()?;
        self.check_pending_after_current(pending)
    }
    // Only callers that just validated this exact Shared may use this helper.
    // No callback, suspension or state mutation may separate the two checks.
    fn check_pending_after_current(&self, pending: &Rc<Pending>) -> Result<()> {
        if self.contact.outcome_published.get() != Some(true)
            || !pending.taken.get()
            || !pending.held.get()
            || pending.refused.get()
            || pending.collected.get()
        {
            return Err(CoreSessionErrorV1);
        }
        let slot = self.pending.try_borrow().map_err(|_| CoreSessionErrorV1)?;
        if !slot.as_ref().is_some_and(|p| Rc::ptr_eq(p, pending)) {
            return Err(CoreSessionErrorV1);
        }
        pending.remaining().map(|_| ())
    }
}

/// One exclusive intake bound to an actual recorded contact outcome.
/// Installation is trusted-local bookkeeping, not native contact provenance.
/// The exact native owner must match each work item to its retained outcome and
/// independently check custody/source/child/desktop around native resolution.
/// No caller root, replacement contact, result, clock or output grant is accepted.
/// Active drop abandons the core; normal source retirement cancels it first.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationSelectionHandoffV1;
/// fn duplicate(v: &CoreConversationSelectionHandoffV1) -> CoreConversationSelectionHandoffV1 { v.clone() }
/// ```
pub struct CoreConversationSelectionHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreConversationSelectionHandoffV1 {
    /// Observe original ownership, without granting a native operation.
    /// # Errors
    /// Abandonment, original expiry, storage or selected-unlock loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }
    /// Take at most one accepted exact-contact request, once.
    /// # Errors
    /// Lost source, original expiry or inconsistent request ownership.
    pub fn take_request(&mut self) -> Result<Option<CoreConversationSelectionWorkV1>> {
        self.shared.check()?;
        let slot = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let Some(pending) = &*slot else {
            return Ok(None);
        };
        if pending.taken.get() || pending.refused.get() || pending.collected.get() {
            return Ok(None);
        }
        if !self.shared.published()? {
            return Err(CoreSessionErrorV1);
        }
        pending.remaining()?;
        pending.taken.set(true);
        pending.held.set(true);
        Ok(Some(CoreConversationSelectionWorkV1 {
            shared: Rc::clone(&self.shared),
            pending: Rc::clone(pending),
        }))
    }
}
impl Drop for CoreConversationSelectionHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// Non-cloneable accepted selection, retaining the original contact and clocks.
/// This is not a native descriptor, authenticated peer, permission or result.
/// Dropping unfinished work fails its intake closed. Refusal cannot create a view.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationSelectionWorkV1;
/// fn duplicate(v: &CoreConversationSelectionWorkV1) -> CoreConversationSelectionWorkV1 { v.clone() }
/// ```
pub struct CoreConversationSelectionWorkV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
}
impl CoreConversationSelectionWorkV1 {
    /// Require exact live ownership and the original published contact.
    /// # Errors
    /// Source release/retirement, abandonment, expiry or original request loss.
    pub fn check_current(&self) -> Result<()> {
        self.shared.check_pending(&self.pending)
    }
    /// Match original source ownership, never matching tokens or request numbers.
    /// False is a different owner; true is not permission to use native data.
    /// # Errors
    /// Either original owner is stale, released, refused or expired.
    pub fn matches_outcome(&self, resources: &CoreContactOutcomeResourcesV1) -> Result<bool> {
        // Identity comparison cannot mutate either owner or drive work. The
        // selection check includes its exact source Shared/Pending lifetime.
        // For that same owner, only the outcome's local binding predicates
        // remain; a foreign outcome still requires its own complete check.
        let same = Rc::ptr_eq(&self.shared.source, &resources.shared)
            && Rc::ptr_eq(&self.shared.contact, &resources.pending);
        self.check_current()?;
        if same {
            resources.check_binding()?;
        } else {
            resources.check_current()?;
        }
        Ok(same)
    }
    /// Match the exact completed unlock, without extending its lifetime.
    /// # Errors
    /// A foreign unlock or original source/request loss.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared
            .source
            .comparison
            .catalogue
            .scope
            .check_intent(intent)?;
        self.check_current()
    }
    /// Minimum of the original selection and contact-operation allowances.
    /// # Errors
    /// Original loss, release or expiry; no call renews either clock.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        Ok(self
            .pending
            .remaining()?
            .min(self.shared.source.remaining(&self.shared.contact)?))
    }
    /// Fixed charged native adapter allowance, not native or allocation authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Finish only a fixed unavailable refusal. This cannot publish a result.
    /// # Errors
    /// Original source/request loss or repeated completion.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        if self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.pending.refused.set(true);
        self.shared.check()
    }
}
impl Drop for CoreConversationSelectionWorkV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active
            && !self.pending.refused.get()
            && !self.pending.collected.get()
        {
            self.shared.status.set(Status::Abandoned);
        }
        self.pending.held.set(false);
    }
}
impl fmt::Debug for CoreConversationSelectionHandoffV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationSelectionHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreConversationSelectionWorkV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationSelectionWorkV1([redacted])")
    }
}

impl LinuxCoreSessionV1 {
    /// Install intake only for this exact core's recorded committed outcome.
    /// Requests still require actual publication; no ordinary/native consumer is
    /// installed implicitly. The fixed endpoint owns provenance and supervision.
    /// # Errors
    /// Foreign, duplicate, unrecorded or retired outcome, or backing exhaustion.
    pub fn install_conversation_selection_handoff(
        &mut self,
        resources: &CoreContactOutcomeResourcesV1,
    ) -> Result<CoreConversationSelectionHandoffV1> {
        self.run(|state| {
            resources.check_current()?;
            state.check_contact_outcome()?;
            let completion = state
                .contact_outcome_completion
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            if state.unlock_retiring
                || state.conversation_selection_handoff.is_some()
                || completion.retiring
                || completion.number != resources.pending.number
                || completion.name != resources.pending.outcome_name
                || !Rc::ptr_eq(
                    state
                        .contact_confirmation_handoff
                        .as_ref()
                        .ok_or(CoreSessionErrorV1)?,
                    &resources.shared,
                )
                || !resources
                    .shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1)?
                    .as_ref()
                    .is_some_and(|p| Rc::ptr_eq(p, &resources.pending))
                || resources.pending.outcome_published.get() == Some(false)
            {
                return Err(CoreSessionErrorV1);
            }
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreConversationSelectionHandoffV1>()
                        + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                source: Rc::clone(&resources.shared),
                contact: Rc::clone(&resources.pending),
                pending: RefCell::new(None),
                status: Cell::new(Status::Active),
                _memory: memory,
            });
            shared.check()?;
            state.conversation_selection_handoff = Some(Rc::clone(&shared));
            Ok(CoreConversationSelectionHandoffV1 { shared })
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_conversation_selection_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.conversation_selection_handoff {
            shared.check()?;
        }
        Ok(())
    }
    fn decode_conversation_selection(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<Zeroizing<[u8; 16]>> {
        self.storage
            .with_bytes(original, |bytes| {
                let command = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|n| n != command.request_id()) {
                    return Err(StorageErrorV1::Unavailable);
                }
                let UntrustedCommandV1::SelectConversation { contact } = command.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*contact.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn conversation_selection_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let contact = self.decode_conversation_selection(original, None)?;
        let Some(shared) = &self.conversation_selection_handoff else {
            return Ok(Some(RefusalV1::Unavailable));
        };
        if !shared.published()? || contact != shared.contact.outcome_name {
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
                .any(|r| r.command == CommandKindV1::SelectConversation && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_conversation_selection(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::SelectConversation || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() {
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let number = request.number;
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let contact = self.decode_conversation_selection(&original, Some(number))?;
        let Some(shared) = &self.conversation_selection_handoff else {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            return Ok(());
        };
        if !shared.published()? || contact != shared.contact.outcome_name {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .storage
            .charge_core_work_metadata(
                BACKING
                    + mem::size_of::<Pending>()
                    + mem::size_of::<CoreConversationSelectionWorkV1>()
                    + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let name = self.issuer.issue()?;
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(shared.contact.deadline);
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let pending = Rc::new(Pending {
            original,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            taken: Cell::new(false),
            held: Cell::new(false),
            refused: Cell::new(false),
            collected: Cell::new(false),
            name,
            reserved: Cell::new(false),
            completed: Cell::new(false),
            published: Cell::new(None),
            _memory: memory,
        });
        pending.remaining()?;
        *slot = Some(pending);
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn collect_conversation_selection(&mut self) -> Result<bool> {
        let collected = self.collect_conversation_completion()?;
        let Some(shared) = &self.conversation_selection_handoff else {
            return Ok(collected);
        };
        shared.check()?;
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let Some(pending) = &*slot else {
            return Ok(collected);
        };
        if pending.collected.get() {
            if !pending.held.get() {
                *slot = None;
                return Ok(true);
            }
            return Ok(collected);
        }
        if !pending.refused.get() {
            return Ok(collected);
        }
        let mut changed = collected;
        if !pending.collected.get() {
            let request = self
                .requests
                .iter_mut()
                .flatten()
                .find(|r| r.number == pending.number)
                .ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::SelectConversation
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
        Ok(changed)
    }
    pub(in crate::core_session) fn cancel_conversation_selection(&mut self) {
        self.conversation_completion = None;
        if let Some(shared) = self.conversation_selection_handoff.take()
            && shared.status.get() != Status::Abandoned
        {
            shared.status.set(Status::Retired);
            if let Ok(slot) = shared.pending.try_borrow()
                && let Some(pending) = &*slot
            {
                pending.published.set(None);
                pending.collected.set(true);
            }
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::SelectConversation && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::PeerRequestEventV1;
    use crate::core_session::tests::{close_and_check, fixture, next_event, queue, request};
    use contract::{
        command::{CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1},
        response::RefusalV1,
    };

    #[test]
    fn ordinary_encrypted_selection_does_not_install_an_intake_or_publish_a_view() {
        const NAME: [u8; 16] = [7; 16];
        let (pool, mut core, mut client) = fixture();
        queue(
            &mut core,
            &mut client,
            &request(
                1,
                UntrustedCommandV1::SelectConversation {
                    contact: UntrustedReferenceV1::new(ReferenceKindV1::Contact, &NAME).unwrap(),
                },
            ),
        );
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number: 1,
                command: CommandKindV1::SelectConversation,
                refusal: RefusalV1::Unavailable,
            }
        ));
        assert!(
            core.state
                .as_ref()
                .unwrap()
                .conversation_selection_handoff
                .is_none()
        );
        assert_eq!(core.state.as_ref().unwrap().count(), 0);
        assert_eq!(client.counts().unwrap().requests, 0);
        close_and_check(&pool, &mut core, &mut client);
    }
}
