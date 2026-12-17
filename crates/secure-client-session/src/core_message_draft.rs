//! Exact bounded compose intake from a published conversation, without output authority.
use super::{CoreConversationListHandoffV1, Shared as Catalogue, message::Parent};
use crate::{
    CoreConversationListReservationV1, CoreConversationResourcesV1, CoreSessionErrorV1,
    CoreUnlockIntentV1, RetainedBytesV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{
        CommandDecodeLimitsV1, MAX_DRAFT_BYTES_V1, ReferenceKindV1, UntrustedCommandV1,
        UntrustedReferenceV1,
    },
    decode_canonical_command_v1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    string::String,
    time::Duration,
};
use zeroize::Zeroizing;

// One original compose request at a time. Encoded output is separate. A fixed
// native adapter must verify its actual request/future/result fit this ceiling.
const BACKING: usize = 32 * 1024;

#[path = "core_draft_resources.rs"]
mod resources;
pub use resources::{CoreMessageDraftOutputFenceV1, CoreMessageDraftResourcesV1};
#[path = "core_draft_delivery.rs"]
mod delivery;
pub(in crate::core_session) use delivery::Completion;
#[path = "core_message_send.rs"]
pub(in crate::core_session) mod send;
pub use send::{
    CoreMessageSendDataChargeV1, CoreMessageSendHandoffV1, CoreMessageSendOutcomeOutputFenceV1,
    CoreMessageSendOutcomeResourcesV1, CoreMessageSendPreparationBackingV1, CoreMessageSendWorkV1,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}
struct Input {
    conversation: Zeroizing<[u8; 16]>,
    body: Zeroizing<String>,
    _memory: MetadataCharge,
}
impl Input {
    fn capture(
        storage: &mut crate::AttachmentStorageV1,
        original: &RetainedBytesV1,
        number: u64,
        conversation: Zeroizing<[u8; 16]>,
    ) -> Result<Self> {
        let memory = original
            .charge_core_work_metadata(MAX_DRAFT_BYTES_V1 + mem::size_of::<Pending>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        let body = storage
            .with_bytes(original, |bytes| {
                let decoded = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                let UntrustedCommandV1::PrepareDraft {
                    conversation: name,
                    body,
                } = decoded.command()
                else {
                    return Err(StorageErrorV1::Unavailable);
                };
                if decoded.request_id() != number || name.opaque() != &*conversation {
                    return Err(StorageErrorV1::Unavailable);
                }
                let mut text = Zeroizing::new(String::new());
                text.try_reserve_exact(body.len())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if text.capacity() > MAX_DRAFT_BYTES_V1 {
                    return Err(StorageErrorV1::Unavailable);
                }
                text.push_str(body);
                Ok(text)
            })
            .map_err(|_| CoreSessionErrorV1)?;
        Ok(Self {
            conversation,
            body,
            _memory: memory,
        })
    }
}

struct Pending {
    input: Input,
    parent: Parent,
    number: u64,
    deadline: u64,
    clock: RefCell<ProtocolClock>,
    original: RetainedBytesV1,
    taken: Cell<bool>,
    held: Cell<bool>,
    retired: Cell<bool>,
    refused: Cell<bool>,
    collected: Cell<bool>,
    completed: Cell<bool>,
    retired_normally: Cell<bool>,
    published: Cell<Option<bool>>,
    draft: Zeroizing<[u8; 16]>,
    reserved: Cell<bool>,
    resources_held: Cell<bool>,
    send_claimed: Cell<bool>,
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
        self.deadline
            .checked_sub(now)
            .filter(|n| *n > 0)
            .map(Duration::from_nanos)
            .ok_or(CoreSessionErrorV1)
    }
}
pub(in crate::core_session) struct Shared {
    catalogue: Rc<Catalogue>,
    pending: RefCell<Option<Rc<Pending>>>,
    status: Cell<Status>,
    _memory: MetadataCharge,
}
impl Shared {
    fn check_pending(&self, pending: &Rc<Pending>) -> Result<()> {
        self.check()?;
        let slot = self.pending.try_borrow().map_err(|_| CoreSessionErrorV1)?;
        if !slot.as_ref().is_some_and(|p| Rc::ptr_eq(p, pending))
            || !pending.taken.get()
            || !pending.held.get()
            || pending.collected.get()
            || !self.pending_current(pending)?
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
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
        if !self.is_current()? || pending.retired.get() || pending.refused.get() {
            return Ok(false);
        }
        let current = (|| {
            pending.remaining()?;
            pending
                .parent
                .current(&self.catalogue, &pending.input.conversation)
        })();
        if !matches!(current, Ok(true)) {
            pending.retired.set(true);
        }
        current
    }
}

/// Exclusive draft intake under this core's original completed-unlock catalogue.
/// Each request must target a still-published catalogue entry or selected
/// conversation from that same scope. Installation grants no native/send/output
/// authority. Active drop abandons the core; normal scope retirement cancels it.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageDraftHandoffV1;
/// let forged = CoreMessageDraftHandoffV1 { shared: Default::default() };
/// ```
pub struct CoreMessageDraftHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreMessageDraftHandoffV1 {
    /// Observe original scope retirement without driving core or native work.
    /// # Errors
    /// Abandoned intake or original scope/storage/clock failure.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.is_current()
    }

    /// Take exact accepted compose inputs once, charging native backing first.
    /// `None` means no current unclaimed request, never successful preparation.
    /// # Errors
    /// Original loss, reentrant access or ordinary data-budget exhaustion.
    pub fn take_request(&mut self) -> Result<Option<CoreMessageDraftWorkV1>> {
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
        if pending.taken.get() || !self.shared.pending_current(&pending)? {
            return Ok(None);
        }
        let memory = if let Ok(memory) = pending.original.charge_core_work_metadata(
            BACKING
                + mem::size_of::<CoreMessageDraftWorkV1>()
                + mem::size_of::<CoreMessageDraftDataChargeV1>()
                + 512,
        ) {
            Rc::new(memory)
        } else {
            pending.refused.set(true);
            return Err(CoreSessionErrorV1);
        };
        pending.taken.set(true);
        pending.held.set(true);
        let work = CoreMessageDraftWorkV1 {
            shared: Rc::clone(&self.shared),
            pending,
            memory,
            data_issued: false,
        };
        work.check_current()?;
        Ok(Some(work))
    }
}
impl Drop for CoreMessageDraftHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One accepted immutable `PrepareDraft` request, with original published parent,
/// text and inherited minimum deadline. No caller selects a replacement target,
/// body, author, route or native result. Backing follows actual owners through
/// cancellation; it neither renews unlock nor keeps native custody alive.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageDraftWorkV1;
/// fn copy(w: &CoreMessageDraftWorkV1) -> CoreMessageDraftWorkV1 { w.clone() }
/// ```
pub struct CoreMessageDraftWorkV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
    memory: Rc<MetadataCharge>,
    data_issued: bool,
}
impl CoreMessageDraftWorkV1 {
    fn with_pending<R>(&self, use_pending: impl FnOnce(&Pending) -> Result<R>) -> Result<R> {
        self.check_current()?;
        let value = use_pending(&self.pending)?;
        self.check_current()?;
        Ok(value)
    }
    /// Check the original request, exact parent publication, scope and clocks.
    /// # Errors
    /// Released, cancelled, expired, foreign, retired or lost original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.shared.check_pending(&self.pending)
    }
    /// Require the same completed unlock; matching descriptions grant nothing.
    /// # Errors
    /// Foreign/incomplete/retired unlock, request or parent publication.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.with_pending(|_| self.shared.catalogue.scope.check_intent(intent))
    }
    /// Borrow exact literal compose input without a new text copy. Callbacks
    /// grant no authority; native work must retain its separate data charge and
    /// all original source/child/desktop restrictions. Panic refuses this work.
    /// Callback copies/effects cannot be retracted by this owner.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreMessageDraftWorkV1;
    /// fn escape(w: &CoreMessageDraftWorkV1) -> &str { w.with_inputs(|_, b| b).unwrap() }
    /// ```
    /// # Errors
    /// Original loss or release before/after callback; returned data is discarded.
    pub fn with_inputs<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>, &'a str) -> R,
    ) -> Result<R> {
        self.with_pending(|pending| {
            let mut guard = BorrowGuard {
                pending,
                armed: true,
            };
            let name = UntrustedReferenceV1::new(
                ReferenceKindV1::Conversation,
                &pending.input.conversation,
            )
            .map_err(|_| CoreSessionErrorV1)?;
            let value = prepare(name, &pending.input.body);
            self.check_current()?;
            guard.armed = false;
            Ok(value)
        })
    }
    /// Retain the already charged native backing once, across actual queue and
    /// result cleanup. This is accounting only, without an owner or work permit.
    /// # Errors
    /// Original loss, repeat extraction or retirement.
    pub fn reserve_native_data(&mut self) -> Result<CoreMessageDraftDataChargeV1> {
        self.check_current()?;
        if self.data_issued {
            return Err(CoreSessionErrorV1);
        }
        self.data_issued = true;
        Ok(CoreMessageDraftDataChargeV1 {
            memory: Rc::clone(&self.memory),
        })
    }
    /// Match the actual retained native copy's charge to this original work.
    /// Accounting identity is not a native result, output or sending permit.
    /// # Errors
    /// Foreign/unissued charge or original work/parent/scope loss.
    pub fn check_native_data(&self, data: &CoreMessageDraftDataChargeV1) -> Result<()> {
        self.check_current()?;
        if !self.data_issued || !Rc::ptr_eq(&self.memory, &data.memory) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Original remaining allowance, never a replacement clock.
    /// # Errors
    /// Expired or lost request, parent or scope.
    pub fn remaining(&self) -> Result<Duration> {
        self.with_pending(Pending::remaining)
    }
    /// Precharged native request/future/result ceiling; encoded output is separate.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Consume a fixed refusal. No successful completion or draft reference.
    /// # Errors
    /// Lost original request or parent; unfinished drop abandons the intake.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        if self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        self.pending.refused.set(true);
        Ok(())
    }
}
struct BorrowGuard<'a> {
    pending: &'a Pending,
    armed: bool,
}
impl Drop for BorrowGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.pending.refused.set(true);
        }
    }
}
impl Drop for CoreMessageDraftWorkV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active
            && !self.pending.retired.get()
            && !self.pending.refused.get()
        {
            self.shared.status.set(Status::Abandoned);
        }
        self.pending.held.set(false);
    }
}

/// Noncloneable charge that follows the actual native copy until cleanup.
/// Holds no core/profile/native owner and cannot validate or resume any work.
pub struct CoreMessageDraftDataChargeV1 {
    memory: Rc<MetadataCharge>,
}
impl CoreMessageDraftDataChargeV1 {
    /// Fixed ceiling shared with the original work; no extra memory is granted.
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
    CoreMessageDraftHandoffV1,
    CoreMessageDraftWorkV1,
    CoreMessageDraftDataChargeV1
);

impl LinuxCoreSessionV1 {
    /// Install compose intake under this exact core's live completed catalogue.
    /// This adds no native consumer, successful view or send permission.
    /// # Errors
    /// Foreign, duplicate or retired catalogue, or insufficient existing budget.
    pub fn install_message_draft_handoff(
        &mut self,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<CoreMessageDraftHandoffV1> {
        self.run(|state| {
            catalogue.shared.check_current()?;
            if state.unlock_retiring
                || state.draft_handoff.is_some()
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
                    mem::size_of::<Shared>() + mem::size_of::<CoreMessageDraftHandoffV1>() + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                catalogue: Rc::clone(&catalogue.shared),
                pending: RefCell::new(None),
                status: Cell::new(Status::Active),
                _memory: memory,
            });
            shared.check()?;
            state.draft_handoff = Some(Rc::clone(&shared));
            Ok(CoreMessageDraftHandoffV1 { shared })
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_draft_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.draft_handoff {
            shared.check()?;
        }
        Ok(())
    }
    fn draft_conversation(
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
                let UntrustedCommandV1::PrepareDraft { conversation, .. } = value.command() else {
                    return Err(StorageErrorV1::Unavailable);
                };
                Ok(Zeroizing::new(*conversation.opaque()))
            })
            .map_err(|_| CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn draft_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let conversation = self.draft_conversation(original, None)?;
        if self.message_parent(&conversation)?.is_none() {
            return Ok(Some(RefusalV1::Stale));
        }
        let shared = self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        if shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .is_some()
            || self
                .requests
                .iter()
                .flatten()
                .any(|r| r.command == CommandKindV1::PrepareDraft && r.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        Ok(None)
    }
    pub(in crate::core_session) fn begin_draft_request(&mut self, index: usize) -> Result<()> {
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::PrepareDraft || request.phase != Phase::Capture {
            return Err(CoreSessionErrorV1);
        }
        if request.refusal.is_some() {
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let number = request.number;
        let original = request.original.take().ok_or(CoreSessionErrorV1)?;
        let conversation = self.draft_conversation(&original, Some(number))?;
        let Some((parent, deadline)) = self.message_parent(&conversation)? else {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(RefusalV1::Stale);
            request.phase = Phase::Terminal;
            return Ok(());
        };
        let input = Input::capture(&mut self.storage, &original, number, conversation)?;
        let shared = self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        request.work_deadline = request.work_deadline.min(deadline);
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let pending = Rc::new(Pending {
            input,
            parent,
            number,
            deadline: request.work_deadline,
            clock: RefCell::new(clock),
            original,
            taken: Cell::new(false),
            held: Cell::new(false),
            retired: Cell::new(false),
            refused: Cell::new(false),
            collected: Cell::new(false),
            completed: Cell::new(false),
            retired_normally: Cell::new(false),
            published: Cell::new(None),
            draft: self.issuer.issue()?,
            reserved: Cell::new(false),
            resources_held: Cell::new(false),
            send_claimed: Cell::new(false),
        });
        if !shared.pending_current(&pending)? {
            return Err(CoreSessionErrorV1);
        }
        *slot = Some(pending);
        request.phase = Phase::NativePending;
        Ok(())
    }
    pub(in crate::core_session) fn collect_draft_request(&mut self) -> Result<bool> {
        let collected = self.collect_draft_completion()?;
        let Some(shared) = &self.draft_handoff else {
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
        if pending.completed.get() {
            if pending.retired.get() && !pending.held.get() && !pending.resources_held.get() {
                *shared
                    .pending
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)? = None;
                return Ok(true);
            }
            return Ok(collected);
        }
        if shared.pending_current(&pending)? {
            return Ok(collected);
        }
        let mut changed = collected;
        if !pending.collected.get() {
            let index = self.index(pending.number)?;
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::PrepareDraft
                || request.phase != Phase::NativePending
            {
                return Err(CoreSessionErrorV1);
            }
            request.refusal = Some(RefusalV1::Unavailable);
            request.phase = Phase::Terminal;
            pending.collected.set(true);
            changed = true;
        }
        if !pending.held.get() && !pending.resources_held.get() {
            *shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)? = None;
            changed = true;
        }
        Ok(changed)
    }
    pub(in crate::core_session) fn cancel_draft_handoff(&mut self) {
        self.cancel_send_handoff();
        self.draft_completion = None;
        if let Some(shared) = self.draft_handoff.take()
            && shared.status.get() != Status::Abandoned
        {
            shared.status.set(Status::Retired);
        }
        for request in self
            .requests
            .iter_mut()
            .flatten()
            .filter(|r| r.command == CommandKindV1::PrepareDraft && r.phase.pending())
        {
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}

impl CoreMessageDraftWorkV1 {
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
            let reference = UntrustedReferenceV1::new(
                ReferenceKindV1::Conversation,
                &pending.input.conversation,
            )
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
            let reference = UntrustedReferenceV1::new(
                ReferenceKindV1::Conversation,
                &pending.input.conversation,
            )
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

#[cfg(test)]
mod input_tests {
    use super::*;
    use crate::{
        BufferClassV1, PeerRequestEventV1,
        core_session::tests::{ATTACHMENT, close_and_check, fixture, next_event, queue},
    };
    use contract::{command::UntrustedRequestV1, encode_command_into_v1, encoded_command_len_v1};
    use std::vec;

    fn encoded(body: &str) -> Zeroizing<std::vec::Vec<u8>> {
        let request = UntrustedRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedCommandV1::PrepareDraft {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[3; 16])
                    .unwrap(),
                body,
            },
        )
        .unwrap();
        let mut bytes = Zeroizing::new(vec![0; encoded_command_len_v1(&request).unwrap()]);
        encode_command_into_v1(&request, &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn draft_input_copy_is_precharged_literal_and_releases_its_exact_charge() {
        for body in [
            String::from("é e\u{301}\0 <b>literal</b>"),
            "é".repeat(MAX_DRAFT_BYTES_V1 / 2),
        ] {
            let (pool, mut core, mut client) = fixture();
            let state = core.state.as_mut().unwrap();
            let bytes = encoded(&body);
            let original = state
                .storage
                .copy_from(BufferClassV1::Data, &bytes)
                .unwrap();
            let before = pool.test_usage();
            let input =
                Input::capture(&mut state.storage, &original, 1, Zeroizing::new([3; 16])).unwrap();
            assert_eq!(&*input.body, &body);
            assert!(pool.test_usage().0 >= before.0 + MAX_DRAFT_BYTES_V1);
            drop(input);
            assert_eq!(pool.test_usage(), before);
            drop(original);
            close_and_check(&pool, &mut core, &mut client);
        }
    }

    #[test]
    fn draft_input_wrong_number_target_or_budget_never_returns_a_partial_copy() {
        for fault in 0..3 {
            let (pool, mut core, mut client) = fixture();
            let state = core.state.as_mut().unwrap();
            let bytes = encoded("public literal text");
            let original = state
                .storage
                .copy_from(BufferClassV1::Data, &bytes)
                .unwrap();
            let mut charges = std::vec::Vec::new();
            if fault == 2 {
                while let Ok(charge) = original.charge_core_work_metadata(1024) {
                    charges.push(charge);
                }
            }
            assert!(
                Input::capture(
                    &mut state.storage,
                    &original,
                    if fault == 0 { 2 } else { 1 },
                    Zeroizing::new(if fault == 1 { [4; 16] } else { [3; 16] })
                )
                .is_err()
            );
            drop(charges);
            drop(original);
            close_and_check(&pool, &mut core, &mut client);
        }
    }

    #[test]
    fn encrypted_draft_syntax_never_installs_intake_or_claims_success() {
        let (pool, mut core, mut client) = fixture();
        let value = UntrustedRequestV1::new(
            &ATTACHMENT,
            1,
            UntrustedCommandV1::PrepareDraft {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &[3; 16])
                    .unwrap(),
                body: "literal",
            },
        )
        .unwrap();
        queue(&mut core, &mut client, &value);
        assert!(matches!(
            next_event(&mut core, &mut client),
            PeerRequestEventV1::Rejected {
                request_number: 1,
                command: CommandKindV1::PrepareDraft,
                refusal: RefusalV1::Unavailable
            }
        ));
        let state = core.state.as_ref().unwrap();
        assert!(state.draft_handoff.is_none());
        assert_eq!((state.count(), state.pending(), state.views()), (0, 0, 0));
        close_and_check(&pool, &mut core, &mut client);
    }
}
