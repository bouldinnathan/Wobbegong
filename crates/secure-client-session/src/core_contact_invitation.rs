//! Bounded invitation-file request ownership; native issuance stays external.
//!
//! The core retains only an exact accepted request and, after a checked native
//! result arrives, one bounded opaque file.  It never signs an invitation,
//! selects a profile, performs I/O, or treats an absent result as success.
use super::{
    CommandKindV1, CoreCompletedUnlockV1, CoreConversationListHandoffV1, CoreSessionErrorV1,
    CoreUnlockIntentV1, LinuxCoreSessionV1, Phase, RefusalV1, Result, State,
};
use crate::{RetainedBytesV1, StorageErrorV1, clock::ProtocolClock, retained::MetadataCharge};
use contract::{
    command::{
        CommandDecodeLimitsV1, ContactInvitationDirectionV1, MAX_CONTACT_INVITATION_CHUNK_BYTES_V1,
        MAX_CONTACT_INVITATION_FILE_BYTES_V1, ReferenceKindV1, UntrustedCommandV1,
        UntrustedReferenceV1,
    },
    decode_canonical_command_v1,
    response::UntrustedViewV1,
};
use std::{
    cell::{Cell, RefCell},
    fmt, mem,
    rc::Rc,
    time::Duration,
    vec::Vec,
};
use zeroize::Zeroizing;

const RESULT_BACKING: usize = MAX_CONTACT_INVITATION_FILE_BYTES_V1 + 1024;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Status {
    Active,
    Retired,
    Abandoned,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WorkStatus {
    Queued,
    Held,
    Completed,
    Refused,
    Retired,
}

/// Exact syntax copied from an accepted request; never caller-supplied state.
pub(in crate::core_session) enum RequestInput {
    Issue(ContactInvitationDirectionV1),
    Read {
        invitation: Zeroizing<[u8; 16]>,
        offset: u32,
    },
    Release {
        invitation: Zeroizing<[u8; 16]>,
    },
}

struct NativeResult {
    bytes: Zeroizing<Vec<u8>>,
    memory: MetadataCharge,
}

struct Pending {
    number: u64,
    direction: ContactInvitationDirectionV1,
    deadline: u64,
    original: RetainedBytesV1,
    clock: RefCell<ProtocolClock>,
    status: Cell<WorkStatus>,
    result: RefCell<Option<NativeResult>>,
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
        self.deadline
            .checked_sub(now)
            .filter(|remaining| *remaining > 0)
            .map(Duration::from_nanos)
            .ok_or(CoreSessionErrorV1)
    }
}

pub(in crate::core_session) struct Shared {
    scope: CoreCompletedUnlockV1,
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
        let current = (|| {
            if !self.scope.is_current()? {
                return Ok(false);
            }
            if let Some(pending) = self
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                && matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held)
            {
                pending.remaining()?;
            }
            Ok(true)
        })();
        match current {
            Ok(false) => self.status.set(Status::Retired),
            Err(_) => self.status.set(Status::Abandoned),
            Ok(true) => (),
        }
        current
    }

    fn check(&self) -> Result<()> {
        self.current()?.then_some(()).ok_or(CoreSessionErrorV1)
    }
}

/// Exclusive intake for one fresh invitation issuance on an exact unlock scope.
///
/// It does not issue, sign, write, expose or revoke an invitation.  The selected
/// native adapter must retain its own source/epoch/clock guards and return a
/// bounded result through the non-cloneable work object.
pub struct CoreContactInvitationHandoffV1 {
    shared: Rc<Shared>,
}
impl CoreContactInvitationHandoffV1 {
    /// Observe whether the original completed-unlock scope remains current.
    /// # Errors
    /// Abandonment, storage, completed-unlock or original deadline loss.
    pub fn is_current(&self) -> Result<bool> {
        self.shared.current()
    }

    /// Take the one retained issue request once; `None` means no issue is ready.
    /// # Errors
    /// Scope loss, reentrancy, expiry or allocation exhaustion.
    pub fn take_request(&mut self) -> Result<Option<CoreContactInvitationWorkV1>> {
        self.shared.check()?;
        let pending = self
            .shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending.filter(|pending| pending.status.get() == WorkStatus::Queued)
        else {
            return Ok(None);
        };
        pending.remaining()?;
        pending.status.set(WorkStatus::Held);
        let work = CoreContactInvitationWorkV1 {
            pending,
            shared: Rc::clone(&self.shared),
        };
        work.check_current()?;
        Ok(Some(work))
    }
}
impl Drop for CoreContactInvitationHandoffV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active {
            self.shared.status.set(Status::Abandoned);
        }
    }
}

/// One non-cloneable exact invitation-issue request.
///
/// The direction and deadline come from retained canonical command bytes.  It
/// cannot substitute a file, extend time, publish output, or make a terminal
/// success by being dropped.
pub struct CoreContactInvitationWorkV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl CoreContactInvitationWorkV1 {
    fn check_current(&self) -> Result<()> {
        self.shared.check()?;
        if self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        self.pending.remaining()?;
        self.shared.check()
    }

    /// Direction recorded in the canonical issue request.
    /// # Errors
    /// Scope, ownership or original deadline loss.
    pub fn direction(&self) -> Result<ContactInvitationDirectionV1> {
        self.check_current()?;
        Ok(self.pending.direction)
    }

    /// Remaining original request allowance, never a renewed deadline.
    /// # Errors
    /// Scope, storage or deadline loss.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_current()?;
        self.pending.remaining()
    }

    /// Require the exact completed unlock from the retained request lineage.
    /// This is an ownership/clock check, never native or output authority.
    /// # Errors
    /// Foreign, retired, incomplete or expired completed-unlock ownership.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.scope.check_intent(intent)?;
        self.check_current()
    }

    /// Move one selected-native result into this core's charged completion slot.
    ///
    /// A separate exact copy is made before accepting success, so the native
    /// owner may retire afterwards without lending its allocation to the core.
    /// Callers must keep their source/epoch/clock checks around this call.
    /// # Errors
    /// Wrong size, stale work, repeated completion or allocation failure.
    pub fn complete(self, bytes: Zeroizing<Vec<u8>>) -> Result<()> {
        self.check_current()?;
        if bytes.is_empty() || bytes.len() > MAX_CONTACT_INVITATION_FILE_BYTES_V1 {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                bytes
                    .len()
                    .checked_add(mem::size_of::<NativeResult>())
                    .and_then(|size| size.checked_add(512))
                    .ok_or(CoreSessionErrorV1)?,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let mut retained = Zeroizing::new(Vec::new());
        retained
            .try_reserve_exact(bytes.len())
            .map_err(|_| CoreSessionErrorV1)?;
        if retained.capacity() != bytes.len() {
            return Err(CoreSessionErrorV1);
        }
        retained.extend_from_slice(&bytes);
        self.check_current()?;
        let mut result = self
            .pending
            .result
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if result.is_some() || self.pending.status.get() != WorkStatus::Held {
            return Err(CoreSessionErrorV1);
        }
        *result = Some(NativeResult {
            bytes: retained,
            memory,
        });
        self.pending.status.set(WorkStatus::Completed);
        let outcome = self.shared.check();
        drop(result);
        drop(bytes);
        outcome
    }

    /// Complete only an unavailable refusal; it never creates a file or view.
    /// # Errors
    /// Stale/repeated work or source scope loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.check_current()?;
        self.pending.status.set(WorkStatus::Refused);
        self.shared.check()
    }
}
impl Drop for CoreContactInvitationWorkV1 {
    fn drop(&mut self) {
        if self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Refused);
        }
    }
}

impl fmt::Debug for CoreContactInvitationHandoffV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CoreContactInvitationHandoffV1([redacted])")
    }
}
impl fmt::Debug for CoreContactInvitationWorkV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CoreContactInvitationWorkV1([redacted])")
    }
}

/// Core-owned opaque invitation bytes after a checked native result is accepted.
pub(in crate::core_session) struct Completion {
    pub(super) number: u64,
    pub(super) invitation: Zeroizing<[u8; 16]>,
    pub(super) bytes: Zeroizing<Vec<u8>>,
    pub(super) published: bool,
    pub(super) releasing: Option<u64>,
    _memory: MetadataCharge,
}

impl LinuxCoreSessionV1 {
    /// Install bounded invitation-file intake under the exact catalogue unlock.
    /// No native issuance, file write, view publication or revocation occurs here.
    /// # Errors
    /// Foreign/retired catalogue, duplicate installation or exhausted backing.
    pub fn install_contact_invitation_handoff(
        &mut self,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<CoreContactInvitationHandoffV1> {
        self.run(|state| {
            if state.unlock_retiring || state.invitation_handoff.is_some() {
                return Err(CoreSessionErrorV1);
            }
            let scope = catalogue.sibling_unlock_scope()?;
            let memory = state
                .storage
                .charge_core_work_metadata(
                    mem::size_of::<Shared>()
                        + mem::size_of::<CoreContactInvitationHandoffV1>()
                        + mem::size_of::<CoreContactInvitationWorkV1>()
                        + RESULT_BACKING,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let shared = Rc::new(Shared {
                scope,
                status: Cell::new(Status::Active),
                pending: RefCell::new(None),
                _memory: memory,
            });
            shared.check()?;
            state.invitation_handoff = Some(Rc::clone(&shared));
            Ok(CoreContactInvitationHandoffV1 { shared })
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_contact_invitation_handoff(&self) -> Result<()> {
        if let Some(shared) = &self.invitation_handoff {
            shared.check()?;
        }
        if let Some(completion) = &self.invitation_completion
            && (completion.bytes.is_empty()
                || completion.bytes.len() > MAX_CONTACT_INVITATION_FILE_BYTES_V1)
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(in crate::core_session) fn has_contact_invitation_handoff(&self) -> bool {
        self.invitation_handoff.is_some()
    }

    fn decode_contact_invitation_request(
        &mut self,
        original: &RetainedBytesV1,
        number: Option<u64>,
    ) -> Result<RequestInput> {
        self.storage
            .with_bytes(original, |bytes| {
                let command = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                    .map_err(|_| StorageErrorV1::Unavailable)?;
                if number.is_some_and(|number| command.request_id() != number) {
                    return Err(StorageErrorV1::Unavailable);
                }
                match command.command() {
                    UntrustedCommandV1::IssueContactInvitation { direction } => {
                        Ok(RequestInput::Issue(*direction))
                    }
                    UntrustedCommandV1::ReadContactInvitation { invitation, offset } => {
                        if invitation.kind() != ReferenceKindV1::ContactInvitation {
                            return Err(StorageErrorV1::Unavailable);
                        }
                        Ok(RequestInput::Read {
                            invitation: Zeroizing::new(*invitation.opaque()),
                            offset: *offset,
                        })
                    }
                    UntrustedCommandV1::ReleaseContactInvitation { invitation } => {
                        if invitation.kind() != ReferenceKindV1::ContactInvitation {
                            return Err(StorageErrorV1::Unavailable);
                        }
                        Ok(RequestInput::Release {
                            invitation: Zeroizing::new(*invitation.opaque()),
                        })
                    }
                    _ => Err(StorageErrorV1::Unavailable),
                }
            })
            .map_err(|_| CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn contact_invitation_request_refusal(
        &mut self,
        original: &RetainedBytesV1,
    ) -> Result<Option<RefusalV1>> {
        let input = self.decode_contact_invitation_request(original, None)?;
        let shared = self.invitation_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        shared.check()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        if matches!(input, RequestInput::Issue(_)) {
            if pending.is_some() || self.invitation_completion.is_some() {
                return Ok(Some(RefusalV1::Busy));
            }
            return Ok(None);
        }
        if self
            .requests
            .iter()
            .flatten()
            .any(|request| contact_invitation_command(request.command) && request.phase.pending())
        {
            return Ok(Some(RefusalV1::Busy));
        }
        let valid = match input {
            RequestInput::Read { invitation, .. } | RequestInput::Release { invitation } => self
                .invitation_completion
                .as_ref()
                .is_some_and(|completion| {
                    completion.published
                        && completion.invitation.as_ref() == invitation.as_ref()
                        && completion.releasing.is_none()
                }),
            RequestInput::Issue(_) => return Err(CoreSessionErrorV1),
        };
        Ok(if valid { None } else { Some(RefusalV1::Stale) })
    }

    pub(in crate::core_session) fn begin_contact_invitation_request(
        &mut self,
        index: usize,
    ) -> Result<()> {
        let (number, command, deadline, original) = {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            if !contact_invitation_command(request.command) || request.phase != Phase::Capture {
                return Err(CoreSessionErrorV1);
            }
            if request.refusal.is_some() || request.generation != self.generation {
                request.refusal = Some(RefusalV1::Stale);
                request.phase = Phase::Terminal;
                return Ok(());
            }
            (
                request.number,
                request.command,
                request.work_deadline,
                request.original.take().ok_or(CoreSessionErrorV1)?,
            )
        };
        let input = self.decode_contact_invitation_request(&original, Some(number))?;
        match (command, input) {
            (CommandKindV1::IssueContactInvitation, RequestInput::Issue(direction)) => {
                let shared = self
                    .invitation_handoff
                    .as_ref()
                    .map(Rc::clone)
                    .ok_or(CoreSessionErrorV1)?;
                shared.check()?;
                let memory = original
                    .charge_core_work_metadata(
                        mem::size_of::<Pending>()
                            + mem::size_of::<CoreContactInvitationWorkV1>()
                            + 1024,
                    )
                    .map_err(|_| CoreSessionErrorV1)?;
                let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
                clock.completed().map_err(|_| CoreSessionErrorV1)?;
                let pending = Rc::new(Pending {
                    number,
                    direction,
                    deadline,
                    original,
                    clock: RefCell::new(clock),
                    status: Cell::new(WorkStatus::Queued),
                    result: RefCell::new(None),
                    _memory: memory,
                });
                pending.remaining()?;
                let mut slot = shared
                    .pending
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?;
                if slot.is_some() {
                    return Err(CoreSessionErrorV1);
                }
                *slot = Some(pending);
                self.requests[index]
                    .as_mut()
                    .ok_or(CoreSessionErrorV1)?
                    .phase = Phase::NativePending;
            }
            (CommandKindV1::ReadContactInvitation, input @ RequestInput::Read { .. }) => {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.invitation_input = Some(input);
                self.capture_snapshot(index)?;
            }
            (CommandKindV1::ReleaseContactInvitation, input @ RequestInput::Release { .. }) => {
                let RequestInput::Release { invitation } = &input else {
                    return Err(CoreSessionErrorV1);
                };
                let completion = self
                    .invitation_completion
                    .as_mut()
                    .ok_or(CoreSessionErrorV1)?;
                if !completion.published
                    || completion.releasing.is_some()
                    || completion.invitation.as_ref() != invitation.as_ref()
                {
                    return Err(CoreSessionErrorV1);
                }
                completion.releasing = Some(number);
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.invitation_input = Some(input);
                request.invitation_release_succeeded = true;
                request.phase = Phase::Terminal;
            }
            _ => return Err(CoreSessionErrorV1),
        }
        Ok(())
    }

    pub(in crate::core_session) fn collect_contact_invitation_request(&mut self) -> Result<bool> {
        let Some(shared) = self.invitation_handoff.as_ref().map(Rc::clone) else {
            return Ok(false);
        };
        shared.check()?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .clone();
        let Some(pending) = pending else {
            return Ok(false);
        };
        if matches!(pending.status.get(), WorkStatus::Queued | WorkStatus::Held) {
            if pending.remaining().is_ok() {
                return Ok(false);
            }
            pending.status.set(WorkStatus::Refused);
        }
        let index = self.index(pending.number)?;
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::IssueContactInvitation
            || request.phase != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        match pending.status.get() {
            WorkStatus::Completed => {
                let result = pending
                    .result
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?
                    .take()
                    .ok_or(CoreSessionErrorV1)?;
                if self.invitation_completion.is_some() {
                    return Err(CoreSessionErrorV1);
                }
                let invitation = self.issuer.issue()?;
                self.capture_snapshot(index)?;
                self.invitation_completion = Some(Completion {
                    number: pending.number,
                    invitation,
                    bytes: result.bytes,
                    published: false,
                    releasing: None,
                    _memory: result.memory,
                });
            }
            WorkStatus::Refused | WorkStatus::Retired => {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.refusal = Some(RefusalV1::Unavailable);
                request.phase = Phase::Terminal;
            }
            WorkStatus::Queued | WorkStatus::Held => return Ok(false),
        }
        *shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)? = None;
        Ok(true)
    }

    pub(in crate::core_session) fn contact_invitation_delivery(
        &mut self,
        request_number: u64,
        control_number: u64,
        view_token: &[u8; 16],
        generation: u64,
        remaining_age_ms: u64,
        deadline: u64,
    ) -> Result<super::Outgoing> {
        let input = self.requests[self.index(request_number)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .invitation_input
            .as_ref();
        let completion = self
            .invitation_completion
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let offset = match input {
            None if completion.number == request_number && !completion.published => 0,
            Some(RequestInput::Read { invitation, offset })
                if completion.published
                    && completion.invitation.as_ref() == invitation.as_ref()
                    && completion.releasing.is_none() =>
            {
                *offset
            }
            _ => return Err(CoreSessionErrorV1),
        };
        let start = usize::try_from(offset).map_err(|_| CoreSessionErrorV1)?;
        let end = start
            .checked_add(MAX_CONTACT_INVITATION_CHUNK_BYTES_V1)
            .map(|end| end.min(completion.bytes.len()))
            .ok_or(CoreSessionErrorV1)?;
        let chunk = completion
            .bytes
            .get(start..end)
            .filter(|chunk| !chunk.is_empty())
            .ok_or(CoreSessionErrorV1)?;
        let total = u32::try_from(completion.bytes.len()).map_err(|_| CoreSessionErrorV1)?;
        let complete = end == completion.bytes.len();
        let invitation =
            UntrustedReferenceV1::new(ReferenceKindV1::ContactInvitation, &completion.invitation)
                .map_err(|_| CoreSessionErrorV1)?;
        Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            contract::response::UntrustedResponseV1::ViewDelivery {
                control_number,
                view_token,
                projection_generation: generation,
                remaining_age_ms: remaining_age_ms
                    .try_into()
                    .map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::ContactInvitation {
                    invitation,
                    offset,
                    total_bytes: total,
                    bytes: chunk,
                    complete,
                },
            },
            crate::BufferClassV1::Data,
            deadline,
            super::After::Delivery(request_number, control_number),
        )
    }

    pub(in crate::core_session) fn publish_contact_invitation(
        &mut self,
        number: u64,
    ) -> Result<()> {
        let request = self.requests[self.index(number)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if request.command == CommandKindV1::IssueContactInvitation {
            let completion = self
                .invitation_completion
                .as_mut()
                .filter(|completion| completion.number == number && !completion.published)
                .ok_or(CoreSessionErrorV1)?;
            completion.published = true;
        } else if request.command != CommandKindV1::ReadContactInvitation {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(in crate::core_session) fn commit_contact_invitation_release(
        &mut self,
        number: u64,
    ) -> Result<()> {
        let completion = self
            .invitation_completion
            .as_ref()
            .filter(|completion| completion.published && completion.releasing == Some(number))
            .ok_or(CoreSessionErrorV1)?;
        if completion.bytes.is_empty() {
            return Err(CoreSessionErrorV1);
        }
        // Taking this only after the terminal response has entered the encrypted
        // queue drops and zeroizes the exact retained file; no empty view or
        // synthetic success is emitted along the way.
        drop(self.invitation_completion.take());
        Ok(())
    }

    pub(in crate::core_session) fn cancel_contact_invitation_handoff(&mut self) {
        if let Some(shared) = self.invitation_handoff.take() {
            if shared.status.get() != Status::Abandoned {
                shared.status.set(Status::Retired);
            }
            if let Ok(mut pending) = shared.pending.try_borrow_mut() {
                if let Some(pending) = pending.as_ref() {
                    pending.status.set(WorkStatus::Retired);
                }
                *pending = None;
            }
        }
        drop(self.invitation_completion.take());
        for request in self.requests.iter_mut().flatten().filter(|request| {
            contact_invitation_command(request.command) && request.phase.pending()
        }) {
            request.snapshot = None;
            request.invitation_release_succeeded = false;
            request.refusal = Some(RefusalV1::Unavailable);
            if request.phase == Phase::NativePending {
                request.phase = Phase::Terminal;
            }
        }
    }
}

pub(in crate::core_session) fn contact_invitation_command(command: CommandKindV1) -> bool {
    matches!(
        command,
        CommandKindV1::IssueContactInvitation
            | CommandKindV1::ReadContactInvitation
            | CommandKindV1::ReleaseContactInvitation
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_is_admitted_but_never_a_view_command() {
        assert!(contact_invitation_command(
            CommandKindV1::IssueContactInvitation
        ));
        assert!(contact_invitation_command(
            CommandKindV1::ReadContactInvitation
        ));
        assert!(contact_invitation_command(
            CommandKindV1::ReleaseContactInvitation
        ));
        assert!(super::super::contact_invitation_view_command(
            CommandKindV1::IssueContactInvitation
        ));
        assert!(super::super::contact_invitation_view_command(
            CommandKindV1::ReadContactInvitation
        ));
        assert!(!super::super::contact_invitation_view_command(
            CommandKindV1::ReleaseContactInvitation
        ));
    }
}
