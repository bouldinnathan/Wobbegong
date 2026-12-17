use crate::{
    DecryptedApplicationV1, SecureClientTlsPairV1, TlsChannelErrorV1, TlsLaneV1, TlsPeerMaterialV1,
    TlsQueueResultV1,
};
use core::{fmt, marker::PhantomData};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::{BorrowedFd, OwnedFd},
    fs::{FileType, Mode, OFlags, fcntl_getfl, fstat, open},
    io::{Errno, FdFlags, fcntl_getfd, read, write},
    time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    },
};
use std::{boxed::Box, collections::VecDeque, rc::Rc, vec::Vec};
use zeroize::{Zeroize, Zeroizing};

#[path = "linux_owner_clock.rs"]
mod clock;
use clock::{OwnerClock, SECOND_NS, ns_timespec};

#[cfg(feature = "linux-authentication-pipe-owner-v1-evidence")]
#[path = "linux_authentication.rs"]
mod authentication;
#[cfg(feature = "linux-authentication-pipe-owner-v1-evidence")]
pub use authentication::LinuxAuthenticationPipeOwnerV1;

#[cfg(feature = "linux-contact-confirmation-pipe-owner-v1-evidence")]
#[path = "linux_contact_confirmation.rs"]
mod contact_confirmation;
#[cfg(feature = "linux-contact-confirmation-pipe-owner-v1-evidence")]
pub use contact_confirmation::LinuxContactConfirmationPipeOwnerV1;

const DEADLINE_NS: u64 = 5 * SECOND_NS;
const CHUNK: usize = 4096;
const ORDINARY_CONTROL_SLOTS: usize = 3;
const CONTROL_SLOTS: usize = 4;

/// Four distinct pipe endpoints adopted from a future trusted broker.
///
/// Adoption checks FIFO shape, access direction, nonblocking/CLOEXEC flags and
/// distinct pipe identities. It does not prove peer identity or exclusive open
/// file descriptions. The broker must retain no aliases to these ends and must
/// prevent same-process code from changing descriptor flags/signal policy.
pub struct LinuxPipeDescriptorsV1 {
    control: PipeEnds,
    data: PipeEnds,
}

struct PipeEnds {
    input: OwnedFd,
    output: OwnedFd,
    input_identity: (u64, u64),
    output_identity: (u64, u64),
}

impl LinuxPipeDescriptorsV1 {
    /// Consume four distinct read/write pipe descriptors; never open a path.
    ///
    /// # Errors
    /// Any invalid descriptor consumes/closes all supplied ends. No file is
    /// deleted and no status flag, signal disposition or peer state is changed.
    pub fn new(
        control_input: OwnedFd,
        control_output: OwnedFd,
        data_input: OwnedFd,
        data_output: OwnedFd,
    ) -> Result<Self, TlsChannelErrorV1> {
        let identities = [
            pipe_identity(&control_input, false)?,
            pipe_identity(&control_output, true)?,
            pipe_identity(&data_input, false)?,
            pipe_identity(&data_output, true)?,
        ];
        for index in 0..identities.len() {
            if identities[..index].contains(&identities[index]) {
                return Err(TlsChannelErrorV1);
            }
        }
        Ok(Self {
            control: PipeEnds {
                input: control_input,
                output: control_output,
                input_identity: identities[0],
                output_identity: identities[1],
            },
            data: PipeEnds {
                input: data_input,
                output: data_output,
                input_identity: identities[2],
                output_identity: identities[3],
            },
        })
    }
}

fn pipe_identity(fd: &OwnedFd, writing: bool) -> Result<(u64, u64), TlsChannelErrorV1> {
    let flags = fcntl_getfl(fd).map_err(|_| TlsChannelErrorV1)?;
    let access = if writing {
        OFlags::WRONLY
    } else {
        OFlags::RDONLY
    };
    if flags & OFlags::ACCMODE != access
        || !flags.contains(OFlags::NONBLOCK)
        || flags.contains(OFlags::ASYNC)
        || !fcntl_getfd(fd)
            .map_err(|_| TlsChannelErrorV1)?
            .contains(FdFlags::CLOEXEC)
    {
        return Err(TlsChannelErrorV1);
    }
    let stat = fstat(fd).map_err(|_| TlsChannelErrorV1)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Fifo {
        return Err(TlsChannelErrorV1);
    }
    Ok((stat.st_dev, stat.st_ino))
}

impl PipeEnds {
    fn validate(&self) -> Result<(), TlsChannelErrorV1> {
        if pipe_identity(&self.input, false)? != self.input_identity
            || pipe_identity(&self.output, true)? != self.output_identity
        {
            return Err(TlsChannelErrorV1);
        }
        Ok(())
    }
}

/// Linux-only, thread-bound owner of a TLS pair and its four pipe ends.
///
/// This is a driven reactor, not a background thread or native GUI. Every API
/// checks the original BOOTTIME deadlines; `wait_once` waits on readiness and an
/// absolute kernel timer. The caller must keep driving it. No code can clear
/// this process's memory while it is unscheduled or suspended.
///
/// The host must keep SIGPIPE ignored and descriptor descriptions exclusively
/// owned for this object's lifetime. Observed changes refuse; no observation can
/// defeat a hostile same-process thread racing those kernel properties.
pub struct LinuxPipeOwnerV1 {
    state: Option<OwnerState>,
    _thread: PhantomData<Rc<()>>,
}

struct OwnerState {
    tls: SecureClientTlsPairV1,
    control: IoLane,
    data: IoLane,
    clock: OwnerClock,
    timer: OwnedFd,
    handshake_deadline: Option<u64>,
    output_retirement_deadline: Option<u64>,
}

// Keep the two lanes' inline I/O buffers in place during an operation. The
// exclusive borrow prevents access through another owner reference; every
// error or unwind closes both lanes before that borrow can be used again.
// This changes neither the order nor the number of the checked fences.
struct Operation<'a> {
    owner: &'a mut LinuxPipeOwnerV1,
    armed: bool,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.close();
        }
    }
}

/// Borrowed receive-age/transport fence, never an authorization or publication permit.
///
/// Available only inside `with_application`; no timestamp, deadline setter or
/// owning constructor is exposed. Recheck after parsing and immediately before
/// consuming a candidate. An observed failure remains sticky even if ignored.
/// Like its pipe owner, this guard cannot be sent or shared across threads.
pub struct ApplicationReadFenceV1<'a> {
    state: &'a mut OwnerState,
    deadline: u64,
    failed: bool,
    _thread: PhantomData<Rc<()>>,
}

impl ApplicationReadFenceV1<'_> {
    /// Recheck original age and both owned transports; never renew the deadline.
    /// # Errors
    /// Refuses observed expiry, descriptor/peer/clock loss or any prior failure.
    pub fn check_current(&mut self) -> Result<(), TlsChannelErrorV1> {
        if self.failed {
            return Err(TlsChannelErrorV1);
        }
        let result = (|| {
            self.state.poll_readiness(false)?;
            if self.state.check_now()? >= self.deadline {
                return Err(TlsChannelErrorV1);
            }
            Ok(())
        })();
        self.failed = result.is_err();
        result
    }
}

impl fmt::Debug for ApplicationReadFenceV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApplicationReadFenceV1([redacted])")
    }
}

struct IoLane {
    ends: PipeEnds,
    input: PendingBytes,
    output: PendingBytes,
    outer_record: OuterRecord,
    incoming_deadline: Option<u64>,
    wire_deadline: Option<u64>,
    queue: VecDeque<QueuedRecord>,
    front_started: bool,
}

struct QueuedRecord {
    body: Zeroizing<Vec<u8>>,
    deadline: u64,
    reserved: bool,
    constraint: Option<TlsOutputConstraintV1>,
}

/// Additional per-record restriction, never native authorization or an output grant.
///
/// This trusted-local, synchronous callback can only narrow existing transport
/// behavior. It must be bounded, recheck its original scope without renewing it,
/// and account for its captured memory in the enclosing owner's budget. Prefer
/// weak references so queued output cannot keep revoked authority alive. There
/// is no background execution or protection against hostile same-process code.
///
/// The callback stays owned through partial ciphertext writes. Errors and
/// unwinding close the pipe owner; bytes already written cannot be retracted.
/// `Ok(())` is only a constraint observation, not proof of peer delivery or of
/// the callback's correctness. This value cannot be cloned or extracted again.
///
/// ```compile_fail,E0599
/// use wobbegong_secure_client_channel::TlsOutputConstraintV1;
/// let constraint = TlsOutputConstraintV1::new(|| Ok(()));
/// let duplicate = constraint.clone();
/// ```
pub struct TlsOutputConstraintV1 {
    check: Box<dyn FnMut() -> Result<(), TlsChannelErrorV1>>,
    failed: bool,
}

impl TlsOutputConstraintV1 {
    /// Retain a trusted-local restriction; construction grants no authority.
    pub fn new(check: impl FnMut() -> Result<(), TlsChannelErrorV1> + 'static) -> Self {
        Self {
            check: Box::new(check),
            failed: false,
        }
    }

    /// Recheck this narrowing restriction; success grants no output authority.
    ///
    /// This lets an enclosing charged wrapper compose the same owned constraint,
    /// not extract or replace its callback. Failure or unwind permanently retires
    /// this value, even if a later observation would otherwise report success.
    /// # Errors
    /// The callback refused or this constraint previously failed or unwound.
    pub fn check_current(&mut self) -> Result<(), TlsChannelErrorV1> {
        if self.failed {
            return Err(TlsChannelErrorV1);
        }
        self.failed = true;
        let result = (self.check)();
        if result.is_ok() {
            self.failed = false;
        }
        result
    }
}

impl fmt::Debug for TlsOutputConstraintV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsOutputConstraintV1([redacted])")
    }
}

struct PendingBytes {
    bytes: Zeroizing<[u8; CHUNK]>,
    used: usize,
    offset: usize,
}

impl Default for PendingBytes {
    fn default() -> Self {
        Self {
            bytes: Zeroizing::new([0; CHUNK]),
            used: 0,
            offset: 0,
        }
    }
}

impl PendingBytes {
    fn remaining(&self) -> &[u8] {
        &self.bytes[self.offset..self.used]
    }
    fn empty(&self) -> bool {
        self.offset == self.used
    }
    fn advance(&mut self, count: usize) -> Result<(), TlsChannelErrorV1> {
        if count > self.used - self.offset {
            return Err(TlsChannelErrorV1);
        }
        self.bytes[self.offset..self.offset + count].zeroize();
        self.offset += count;
        if self.empty() {
            self.used = 0;
            self.offset = 0;
        }
        Ok(())
    }
}

/// A nonallocating retention observer, not a TLS validator or decoder.
/// Rustls remains authoritative; this tracks incomplete outer records so an
/// absent decrypted application cannot incorrectly retire a receive deadline.
#[derive(Default)]
struct OuterRecord {
    header: [u8; 5],
    header_used: usize,
    remaining: usize,
}

impl OuterRecord {
    fn observe(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.remaining != 0 {
                let count = self.remaining.min(input.len());
                self.remaining -= count;
                input = &input[count..];
            } else {
                let count = (5 - self.header_used).min(input.len());
                self.header[self.header_used..self.header_used + count]
                    .copy_from_slice(&input[..count]);
                self.header_used += count;
                input = &input[count..];
                if self.header_used == 5 {
                    self.remaining =
                        usize::from(u16::from_be_bytes([self.header[3], self.header[4]]));
                    self.header.zeroize();
                    self.header_used = 0;
                }
            }
        }
    }
    fn pending(&self) -> bool {
        self.header_used != 0 || self.remaining != 0
    }
}

impl IoLane {
    fn new(ends: PipeEnds, slots: usize) -> Self {
        Self {
            ends,
            input: PendingBytes::default(),
            output: PendingBytes::default(),
            outer_record: OuterRecord::default(),
            incoming_deadline: None,
            wire_deadline: None,
            queue: VecDeque::with_capacity(slots),
            front_started: false,
        }
    }
    fn deadlines(&self) -> impl Iterator<Item = u64> + '_ {
        self.incoming_deadline
            .into_iter()
            .chain(self.wire_deadline)
            .chain(self.queue.iter().map(|record| record.deadline))
    }
}

impl LinuxPipeOwnerV1 {
    /// Construct fresh GUI-side TLS within one fixed five-second pairing budget.
    ///
    /// # Errors
    /// Refuses invalid broker material, pipe/clock/signal prerequisites or setup
    /// failure. All adopted resources are dropped. This grants no GUI authority.
    pub fn gui(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, pipes, false)
    }

    /// Construct fresh core-side TLS without a listener, profile or unlock path.
    ///
    /// # Errors
    /// Same fail-closed setup checks as `gui`; no ambient signal policy is changed.
    pub fn core(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, pipes, true)
    }

    fn new(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
        core_role: bool,
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new_with_tls(pipes, || {
            if core_role {
                SecureClientTlsPairV1::core(material, attachment)
            } else {
                SecureClientTlsPairV1::gui(material, attachment)
            }
        })
    }

    // No public factory or preconstructed-pair import: both public profiles
    // start their fixed transport clock before constructing fresh TLS.
    fn new_with_tls(
        pipes: LinuxPipeDescriptorsV1,
        construct: impl FnOnce() -> Result<SecureClientTlsPairV1, TlsChannelErrorV1>,
    ) -> Result<Self, TlsChannelErrorV1> {
        let mut clock = OwnerClock::new()?;
        let deadline = new_deadline(clock.read()?)?;
        ensure_sigpipe_ignored()?;
        let tls = construct()?;
        let timer = timerfd_create(
            TimerfdClockId::Boottime,
            TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
        )
        .map_err(|_| TlsChannelErrorV1)?;
        let mut owner = Self {
            state: Some(OwnerState {
                tls,
                control: IoLane::new(pipes.control, CONTROL_SLOTS),
                data: IoLane::new(pipes.data, 1),
                clock,
                timer,
                handshake_deadline: Some(deadline),
                output_retirement_deadline: None,
            }),
            _thread: PhantomData,
        };
        owner.run(|state| {
            state.arm_timer()?;
            Ok(())
        })?;
        Ok(owner)
    }

    /// Queue one ordinary opaque control; three slots exclude the reserved slot.
    ///
    /// # Errors
    /// Invalid body, unpaired/expired/lost state fences the owner. Full ordinary
    /// capacity returns `Backpressure` without copying or renewing a deadline.
    pub fn queue_control(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Control, body, false, None, None)
    }

    /// Queue ordinary control with an additional original absolute BOOTTIME ceiling.
    /// The ceiling uses this process's pinned time namespace and can only shorten
    /// the transport deadline. It remains in force through every actual write.
    /// # Errors
    /// Ordinary control refusals or an already expired ceiling close both lanes.
    pub fn queue_control_before(
        &mut self,
        body: &[u8],
        deadline: u64,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Control, body, false, None, Some(deadline))
    }

    /// Use the one separately reserved opaque control slot, preserving FIFO order.
    ///
    /// No label is treated as an authenticated invalidation. A second reserved
    /// record closes the owner: semantic coalescing requires the future codec.
    /// # Errors
    /// Refuses unavailable reserve rather than silently losing a critical record.
    pub fn queue_reserved_control(
        &mut self,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Control, body, true, None, None)
    }

    /// Queue reserved control under the same nonrenewable BOOTTIME ceiling.
    /// # Errors
    /// Reserved-control refusals or an expired ceiling close both lanes.
    pub fn queue_reserved_control_before(
        &mut self,
        body: &[u8],
        deadline: u64,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Control, body, true, None, Some(deadline))
    }

    /// Queue one opaque data record, independent of all four control slots.
    /// # Errors
    /// Refuses empty/oversized, unpaired, expired or lost state. One occupied data
    /// slot returns `Backpressure`; kernel write completion is not delivery proof.
    pub fn queue_data(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Data, body, false, None, None)
    }

    /// Queue opaque data under an additional original absolute BOOTTIME ceiling.
    /// No supplied ceiling can extend the transport's existing five-second cap.
    /// # Errors
    /// Ordinary data refusals or an expired ceiling close both lanes.
    pub fn queue_data_before(
        &mut self,
        body: &[u8],
        deadline: u64,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Data, body, false, None, Some(deadline))
    }

    /// Queue opaque data with a retained additional restriction on its output.
    ///
    /// Checks before copying, before TLS admission and immediately before/after
    /// each actual write, including blocked/partial writes and sealed retirement.
    /// Original transport deadlines survive callback work. The constraint is
    /// consumed even on `Backpressure`, when it is dropped without being called.
    /// This does not authorize private data, erase caller copies, or retract any
    /// bytes already written. Outer native/private-output admission is still needed.
    /// # Errors
    /// Existing data-queue refusals or observed constraint failure close both lanes.
    /// Unwinding also closes; retrying with an unconstrained record cannot reopen.
    pub fn queue_constrained_data(
        &mut self,
        body: &[u8],
        constraint: TlsOutputConstraintV1,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(TlsLaneV1::Data, body, false, Some(constraint), None)
    }

    /// Retain both a narrowing guard and an original absolute BOOTTIME ceiling.
    ///
    /// The earlier of this ceiling and the ordinary transport deadline applies
    /// before/after callback work and every actual write, including sealed and
    /// partial output. Backpressure consumes the new guard without invoking it;
    /// neither that attempt nor a later retry renews the caller's ceiling.
    /// # Errors
    /// Ordinary constrained-data refusals or an expired ceiling close both lanes.
    pub fn queue_constrained_data_before(
        &mut self,
        body: &[u8],
        constraint: TlsOutputConstraintV1,
        deadline: u64,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.queue(
            TlsLaneV1::Data,
            body,
            false,
            Some(constraint),
            Some(deadline),
        )
    }

    fn queue(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
        reserved: bool,
        mut constraint: Option<TlsOutputConstraintV1>,
        before: Option<u64>,
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.run(|state| {
            let now = state.check_now()?;
            let maximum = if lane == TlsLaneV1::Control {
                1024
            } else {
                65_536
            };
            if !state.ready() || body.is_empty() || body.len() > maximum {
                return Err(TlsChannelErrorV1);
            }
            if before.is_some_and(|deadline| now >= deadline) {
                return Err(TlsChannelErrorV1);
            }
            let selected = state.lane(lane);
            if reserved && selected.queue.iter().any(|record| record.reserved) {
                return Err(TlsChannelErrorV1);
            }
            let full = if lane == TlsLaneV1::Data {
                !selected.queue.is_empty()
            } else if reserved {
                selected.queue.len() >= CONTROL_SLOTS
            } else {
                selected
                    .queue
                    .iter()
                    .filter(|record| !record.reserved)
                    .count()
                    >= ORDINARY_CONTROL_SLOTS
            };
            if full {
                return Ok(TlsQueueResultV1::Backpressure);
            }
            let deadline = new_deadline(now)?.min(before.unwrap_or(u64::MAX));
            if let Some(constraint) = constraint.as_mut() {
                constraint.check_current()?;
                state.check_retired_output_deadline(deadline)?;
            }
            let selected = state.lane(lane);
            // Outer retained-response accounting charges the actual body length.
            // Refuse allocator over-reservation; this copy never grows in queue.
            let mut copy = Zeroizing::new(Vec::new());
            copy.try_reserve_exact(body.len())
                .map_err(|_| TlsChannelErrorV1)?;
            if copy.capacity() != body.len() {
                return Err(TlsChannelErrorV1);
            }
            copy.extend_from_slice(body);
            selected.queue.push_back(QueuedRecord {
                body: copy,
                deadline,
                reserved,
                constraint,
            });
            state.arm_timer()?;
            Ok(TlsQueueResultV1::Queued)
        })
    }

    /// Drive one bounded nonblocking turn, control before data.
    /// # Errors
    /// EOF, descriptor loss, TLS failure, expired work or clock failure closes
    /// all descriptors and drops all this owner's retained application buffers.
    pub fn poll_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.run(OwnerState::drive)
    }

    /// Wait once on independent pipe readiness and an absolute BOOTTIME timer.
    ///
    /// Wait is at most one second (or earlier readiness); the absolute deadline
    /// remains fixed across calls/signals/trickle input. The owning event loop
    /// must call again. This does not spawn a background task or wake a suspended OS.
    /// # Errors
    /// Expiry or any fatal readiness/clock/transport error permanently closes.
    pub fn wait_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.run(|state| {
            if state.drive()? {
                return Ok(true);
            }
            state.poll_readiness(true)?;
            state.drive()
        })
    }

    /// Wait with one outer owner's readiness descriptor in the same bounded poll.
    ///
    /// The descriptor is borrowed, never read, duplicated or modified. It can
    /// shorten a wait, never extend any transport deadline. The outer owner must
    /// interpret and recheck its own wake cause; readiness is not authorization.
    /// # Errors
    /// Fatal readiness on any descriptor or transport expiry closes the pair.
    pub fn wait_once_with_wakeup(
        &mut self,
        wakeup: BorrowedFd<'_>,
    ) -> Result<bool, TlsChannelErrorV1> {
        self.run(|state| {
            if state.drive()? {
                return Ok(true);
            }
            state.poll_readiness_with_wakeup(true, Some(wakeup))?;
            state.drive()
        })
    }

    /// Wait for activity without reading, writing, encrypting or consuming data.
    ///
    /// This separate composition seam lets an outer owner revalidate its own
    /// prerequisites AFTER the bounded readiness wait and BEFORE invoking any
    /// transport progress. It borrows but never reads or modifies `wakeup`.
    /// Queued records and their original deadlines remain unchanged. Readiness
    /// is not a permission or receipt; call `poll_once` only after outer checks.
    /// The wait is at most one second and does not wake a suspended OS.
    /// # Errors
    /// Clock, descriptor, readiness or original deadline loss closes the owner.
    pub fn wait_for_activity_with_wakeup(
        &mut self,
        wakeup: BorrowedFd<'_>,
    ) -> Result<(), TlsChannelErrorV1> {
        // Ordinary `run` deliberately processes buffered framing during its
        // fences (including before application callbacks). This wait-only seam
        // must not call it. State remains consumed on refusal or unwinding.
        let mut state = self.state.take().ok_or(TlsChannelErrorV1)?;
        if state.output_retirement_deadline.is_some() {
            return Err(TlsChannelErrorV1);
        }
        state.poll_observed_readiness_with_wakeup(true, Some(wakeup))?;
        self.state = Some(state);
        Ok(())
    }

    /// Consume one record inside a callback while retaining its original age.
    ///
    /// The record is never returned; its bytes may only be borrowed in the
    /// callback. The original receive deadline and transport are checked before
    /// and after it. Callback errors or unwinding drop this entire pipe owner.
    /// Caller-created copies/effects cannot be erased or rolled back here. This
    /// synchronous seam is not native authorization or preemptive execution.
    /// # Errors
    /// Parse/callback refusal, expiry or transport loss closes the whole pair.
    pub fn with_application<R>(
        &mut self,
        lane: TlsLaneV1,
        callback: impl for<'a, 's> FnOnce(
            &'a [u8],
            &mut ApplicationReadFenceV1<'s>,
        ) -> Result<R, TlsChannelErrorV1>,
    ) -> Result<Option<R>, TlsChannelErrorV1> {
        self.run(|state| {
            if !state.ready() {
                return Ok(None);
            }
            let deadline = state.lane(lane).incoming_deadline;
            let Some(record) = state.tls.take_application(lane)? else {
                return Ok(None);
            };
            let deadline = deadline.ok_or(TlsChannelErrorV1)?;
            let mut fence = ApplicationReadFenceV1 {
                state,
                deadline,
                failed: false,
                _thread: PhantomData,
            };
            fence.check_current()?;
            let value = callback(record.as_bytes(), &mut fence)?;
            fence.check_current()?;
            let now = fence.state.check_now()?;
            drop(record);
            fence.state.refresh_retention(lane, now)?;
            fence.state.arm_timer()?;
            Ok(Some(value))
        })
    }

    /// Take one opaque record after rechecking its original retained-input age.
    ///
    /// Returned ownership is outside this transport's erasure/authorization scope.
    /// # Errors
    /// Expired or failed state cannot release a previously buffered record.
    pub fn take_application(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<Option<DecryptedApplicationV1>, TlsChannelErrorV1> {
        self.run(|state| {
            if !state.ready() {
                return Ok(None);
            }
            let record = state.tls.take_application(lane)?;
            let now = state.check_now()?;
            state.refresh_retention(lane, now)?;
            state.arm_timer()?;
            Ok(record)
        })
    }

    /// Current transport readiness, never process identity or authorization.
    /// # Errors
    /// Expired or lost state is fenced rather than reporting stale readiness.
    pub fn is_paired(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.run(|state| Ok(state.ready()))
    }

    /// Whether one lane has no queued or owned pending ciphertext output.
    ///
    /// This is a current local buffering observation, not proof of peer receipt,
    /// message delivery or durable storage. It never flushes or drops output.
    /// # Errors
    /// Observed expiry or transport loss closes rather than returning stale state.
    pub fn is_output_idle(&mut self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        self.run(|state| {
            let pending = state.tls.owner_progress(lane)?.output_bytes;
            let selected = state.lane(lane);
            Ok(selected.queue.is_empty() && selected.output.empty() && pending == 0)
        })
    }

    /// Irreversibly stop input and queue admission, retaining only queued output.
    ///
    /// This is local transport retirement, not a peer ACK or native permission.
    /// The enclosing owner must first finish its own terminal protocol and retain
    /// its original deadline. This mode adds a fixed five-second maximum without
    /// renewing any queued, partial-input or ciphertext deadline. Pipe ends stay
    /// owned until explicit close/drop so the peer can consume final output.
    /// # Errors
    /// Requires a live paired ordinary owner; repeated entry permanently closes.
    pub fn begin_output_retirement(&mut self) -> Result<(), TlsChannelErrorV1> {
        // Entry uses the ordinary live fences, including the post-work fence.
        self.run(|state| {
            if !state.ready() {
                return Err(TlsChannelErrorV1);
            }
            state.output_retirement_deadline = Some(new_deadline(state.check_now()?)?);
            state.arm_timer()
        })
    }

    /// Check sealed ownership and unchanged deadlines without reading or writing.
    /// # Errors
    /// Wrong mode, expiry, descriptor or clock uncertainty destroys the owner.
    pub fn check_output_retirement(&mut self) -> Result<(), TlsChannelErrorV1> {
        self.run_output_retirement(|_| Ok(()))
    }

    /// Drain one bounded output-only turn; true means only local full writes.
    ///
    /// No input is read, interpreted or admitted. Input EOF is irrelevant after
    /// sealing. A failed/partial pending write is never promoted to drainage.
    /// After full writes, peer closure does not undo that local observation.
    /// This never reports peer consumption, graceful exit or complete cleanup.
    /// # Errors
    /// Original expiry, failed writes, descriptor/TLS/clock loss closes ownership.
    pub fn poll_output_retirement(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.run_output_retirement(|state| {
            state.drive_output(TlsLaneV1::Control)?;
            state.drive_output(TlsLaneV1::Data)?;
            state.arm_timer()?;
            Ok(state.output_idle(TlsLaneV1::Control)? && state.output_idle(TlsLaneV1::Data)?)
        })
    }

    fn run_output_retirement<T>(
        &mut self,
        work: impl FnOnce(&mut OwnerState) -> Result<T, TlsChannelErrorV1>,
    ) -> Result<T, TlsChannelErrorV1> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(TlsChannelErrorV1)?;
        if state.output_retirement_deadline.is_none() || !state.ready() {
            return Err(TlsChannelErrorV1);
        }
        state.check_now()?;
        ensure_sigpipe_ignored()?;
        let result = work(state)?;
        state.check_now()?;
        operation.armed = false;
        Ok(result)
    }

    /// Drop the entire owned transport. No ACK or native cleanup proof is emitted.
    pub fn close(&mut self) {
        self.state = None;
    }

    /// Whether local teardown has run; an undriven expired owner may not yet close.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_none()
    }

    fn run<T>(
        &mut self,
        work: impl FnOnce(&mut OwnerState) -> Result<T, TlsChannelErrorV1>,
    ) -> Result<T, TlsChannelErrorV1> {
        // The exclusive guard stays armed across callbacks and both postchecks;
        // caught unwinding cannot reuse a partially consumed attachment.
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(TlsChannelErrorV1)?;
        if state.output_retirement_deadline.is_some() {
            return Err(TlsChannelErrorV1);
        }
        state.check_now()?;
        state.poll_readiness(false)?;
        let result = work(state)?;
        state.check_now()?;
        state.poll_readiness(false)?;
        operation.armed = false;
        Ok(result)
    }
}

/// Separate Linux owner for freshly constructed display-v2 TLS and four FIFOs.
///
/// This explicitly selects the v2 profile, not a negotiated v1 mode. Descriptor,
/// queue, record and read-fence types are shared transport values. No public
/// conversion, dereference or extraction exposes a v1 pair/owner or raw fd.
///
/// The fixed five-second BOOTTIME pairing deadline starts before TLS creation,
/// NOT before earlier child/bootstrap/toolkit work. A future enclosing owner
/// must retain and recheck its original startup deadline and live prerequisites;
/// the borrowed wakeup is readiness only. No Ready parser, once-only acceptor,
/// display descriptor, provider authorization or native dispatch is provided.
/// Material and supplied attachment/grant/transcript provenance remain external.
///
/// The same driven, thread-bound lifetime and SIGPIPE/exclusive-descriptor
/// prerequisites as [`LinuxPipeOwnerV1`] apply. Nothing progresses or erases
/// memory while the caller is unscheduled. Synchronous calls are not preempted.
///
/// ```compile_fail,E0308
/// use wobbegong_secure_client_channel::{LinuxDisplayPipeOwnerV2, LinuxPipeOwnerV1};
/// fn cannot_downgrade(owner: LinuxDisplayPipeOwnerV2) -> LinuxPipeOwnerV1 { owner }
/// ```
#[cfg(feature = "linux-display-pipe-owner-v2-evidence")]
pub struct LinuxDisplayPipeOwnerV2 {
    inner: LinuxPipeOwnerV1,
}

#[cfg(feature = "linux-display-pipe-owner-v2-evidence")]
impl LinuxDisplayPipeOwnerV2 {
    /// Construct fresh GUI-side display-v2 TLS under a transport-local deadline.
    /// # Errors
    /// Invalid context/material, pipe/clock/signal prerequisites or setup failure
    /// drops all consumed endpoints; no ambient signal or descriptor repair.
    pub fn gui(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript_sha256: [u8; 32],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        LinuxPipeOwnerV1::new_with_tls(pipes, || {
            crate::DisplayTlsPairV2::gui(material, attachment, grant, transcript_sha256)
                .map(crate::DisplayTlsPairV2::into_pipe_engine)
        })
        .map(|inner| Self { inner })
    }

    /// Construct fresh core-side display-v2 TLS; no listener or display is opened.
    /// # Errors
    /// Same fail-closed setup and consumed-endpoint cleanup as [`Self::gui`].
    pub fn core(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript_sha256: [u8; 32],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        LinuxPipeOwnerV1::new_with_tls(pipes, || {
            crate::DisplayTlsPairV2::core(material, attachment, grant, transcript_sha256)
                .map(crate::DisplayTlsPairV2::into_pipe_engine)
        })
        .map(|inner| Self { inner })
    }

    /// Queue opaque control in one of three ordinary slots, preserving FIFO age.
    /// # Errors
    /// Invalid body, unpaired/expired/lost state closes. Full returns backpressure.
    pub fn queue_control(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_control(body)
    }

    /// Queue opaque control in the separate single reserved FIFO slot.
    /// # Errors
    /// Invalid/unpaired/lost state or an occupied reserve closes the whole owner.
    /// The body has no trusted invalidation or Ready semantics here.
    pub fn queue_reserved_control(
        &mut self,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_reserved_control(body)
    }

    /// Queue one opaque data record independently of the four control slots.
    /// # Errors
    /// Invalid/unpaired/lost state closes. Occupied capacity returns backpressure.
    pub fn queue_data(&mut self, body: &[u8]) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_data(body)
    }

    /// Drive one bounded nonblocking turn, control before data, without renewal.
    /// # Errors
    /// EOF, descriptor/TLS/clock loss or any expired work closes all owned ends.
    pub fn poll_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.poll_once()
    }

    /// Drive and wait at most one second on readiness and the absolute timer.
    /// # Errors
    /// Expiry or fatal readiness/clock/transport error permanently closes.
    pub fn wait_once(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.wait_once()
    }

    /// Drive/wait with an additional borrowed, untouched readiness descriptor.
    /// Outer checks must surround this active operation; wakeup is not authority.
    /// # Errors
    /// Fatal readiness or transport expiry closes; outer deadlines never extend.
    pub fn wait_once_with_wakeup(
        &mut self,
        wakeup: BorrowedFd<'_>,
    ) -> Result<bool, TlsChannelErrorV1> {
        self.inner.wait_once_with_wakeup(wakeup)
    }

    /// Wait only: no read/write, TLS progress, queue consumption or deadline reset.
    /// Recheck the outer owner after this wait and before active transport work.
    /// The supplementary descriptor is borrowed, never consumed or modified.
    /// # Errors
    /// Clock, descriptor, readiness or original transport deadline loss closes.
    pub fn wait_for_activity_with_wakeup(
        &mut self,
        wakeup: BorrowedFd<'_>,
    ) -> Result<(), TlsChannelErrorV1> {
        self.inner.wait_for_activity_with_wakeup(wakeup)
    }

    /// Borrow one opaque decrypted record with its unchanged receive-age fence.
    /// Neither bytes nor fence authenticate a display/Ready claim. Caller-created
    /// copies/effects cannot be erased or rolled back by this synchronous owner.
    /// # Errors
    /// Callback refusal/unwind, expiry or transport loss closes all owned state.
    pub fn with_application<R>(
        &mut self,
        lane: TlsLaneV1,
        callback: impl for<'a, 's> FnOnce(
            &'a [u8],
            &mut ApplicationReadFenceV1<'s>,
        ) -> Result<R, TlsChannelErrorV1>,
    ) -> Result<Option<R>, TlsChannelErrorV1> {
        self.inner.with_application(lane, callback)
    }

    /// Take one opaque record after checking its original retained-input age.
    /// Returned ownership/copies lie outside this transport's erasure scope.
    /// # Errors
    /// Expired or failed state cannot release buffered application data.
    pub fn take_application(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<Option<DecryptedApplicationV1>, TlsChannelErrorV1> {
        self.inner.take_application(lane)
    }

    /// Current two-lane transport pairing, never mapped-window readiness.
    /// # Errors
    /// Expired or lost state closes instead of reporting stale success.
    pub fn is_paired(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.inner.is_paired()
    }

    /// Current local output emptiness, not a peer receipt, Ready or commit.
    /// # Errors
    /// Observed expiry or transport loss closes the pair.
    pub fn is_output_idle(&mut self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        self.inner.is_output_idle(lane)
    }

    /// Drop all owned transport state; no ACK or native cleanup receipt.
    pub fn close(&mut self) {
        self.inner.close();
    }

    /// Local closure only; an undriven expired owner may not yet have closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

#[cfg(feature = "linux-display-pipe-owner-v2-evidence")]
impl fmt::Debug for LinuxDisplayPipeOwnerV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxDisplayPipeOwnerV2([redacted])")
    }
}

impl OwnerState {
    fn ready(&self) -> bool {
        self.handshake_deadline.is_none() && self.tls.is_paired()
    }
    fn lane(&mut self, lane: TlsLaneV1) -> &mut IoLane {
        match lane {
            TlsLaneV1::Control => &mut self.control,
            TlsLaneV1::Data => &mut self.data,
        }
    }
    fn deadline(&self) -> Option<u64> {
        self.handshake_deadline
            .into_iter()
            .chain(self.output_retirement_deadline)
            .chain(self.control.deadlines())
            .chain(self.data.deadlines())
            .min()
    }
    fn check_now(&mut self) -> Result<u64, TlsChannelErrorV1> {
        let now = self.clock.read()?;
        if self.deadline().is_some_and(|deadline| now >= deadline) {
            return Err(TlsChannelErrorV1);
        }
        self.control.ends.validate()?;
        self.data.ends.validate()?;
        Ok(now)
    }
    fn arm_timer(&mut self) -> Result<(), TlsChannelErrorV1> {
        self.check_now()?;
        let value = ns_timespec(self.deadline().unwrap_or(0))?;
        timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::ABSTIME,
            &Itimerspec {
                it_value: value,
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
            },
        )
        .map_err(|_| TlsChannelErrorV1)?;
        self.check_now()?;
        Ok(())
    }
    fn refresh_retention(&mut self, lane: TlsLaneV1, now: u64) -> Result<(), TlsChannelErrorV1> {
        let progress = self.tls.owner_progress(lane)?;
        let selected = self.lane(lane);
        let incoming =
            !selected.input.empty() || selected.outer_record.pending() || progress.retained_input;
        maintain_deadline(&mut selected.incoming_deadline, incoming, now)?;
        let outgoing = !selected.output.empty() || progress.output_bytes != 0;
        maintain_deadline(&mut selected.wire_deadline, outgoing, now)?;
        Ok(())
    }
    fn drive(&mut self) -> Result<bool, TlsChannelErrorV1> {
        self.poll_readiness(false)?;
        let mut progressed = self.drive_lane(TlsLaneV1::Control)?;
        progressed |= self.drive_lane(TlsLaneV1::Data)?;
        let now = self.check_now()?;
        self.refresh_retention(TlsLaneV1::Control, now)?;
        self.refresh_retention(TlsLaneV1::Data, now)?;
        if self.tls.is_paired()
            && self.control.output.empty()
            && self.data.output.empty()
            && self.tls.owner_progress(TlsLaneV1::Control)?.output_bytes == 0
            && self.tls.owner_progress(TlsLaneV1::Data)?.output_bytes == 0
        {
            self.handshake_deadline = None;
        }
        self.arm_timer()?;
        Ok(progressed)
    }
    fn drive_lane(&mut self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        let (mut progressed, now, output_deadline) = self.drive_output(lane)?;
        let (tls, selected) = match lane {
            TlsLaneV1::Control => (&mut self.tls, &mut self.control),
            TlsLaneV1::Data => (&mut self.tls, &mut self.data),
        };
        if !selected.input.empty() {
            let used = tls.ingest_tls(lane, selected.input.remaining())?;
            selected
                .outer_record
                .observe(&selected.input.remaining()[..used]);
            selected.input.advance(used)?;
            progressed |= used != 0;
        }
        if selected.input.empty() && !tls.owner_progress(lane)?.held_application {
            match read(&selected.ends.input, &mut *selected.input.bytes) {
                Ok(0) => return Err(TlsChannelErrorV1),
                Ok(count) => {
                    maintain_deadline(&mut selected.incoming_deadline, true, now)?;
                    selected.input.used = count;
                    let used = tls.ingest_tls(lane, selected.input.remaining())?;
                    selected
                        .outer_record
                        .observe(&selected.input.remaining()[..used]);
                    selected.input.advance(used)?;
                    progressed = true;
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(_) => return Err(TlsChannelErrorV1),
            }
        }
        self.check_retired_output_deadline(output_deadline)?;
        Ok(progressed)
    }

    fn output_idle(&mut self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        let pending = self.tls.owner_output_pending(lane)?;
        let selected = self.lane(lane);
        Ok(selected.queue.is_empty() && selected.output.empty() && !pending)
    }

    // Return progress, original turn time and the retained post-operation fence.
    // Ordinary drive_lane retains its existing output/input turn scheduling;
    // the sealed caller instead completes its output-only fence here.
    fn drive_output(&mut self, lane: TlsLaneV1) -> Result<(bool, u64, u64), TlsChannelErrorV1> {
        let mut progressed = false;
        let now = self.check_now()?;
        // A successful final write may remove its queue/wire deadline below.
        // Retain the earliest pre-operation fence through the post-write check;
        // also cover a wire deadline first created by this drive.
        let output_deadline = self.deadline().unwrap_or(u64::MAX).min(new_deadline(now)?);
        self.check_output_constraint(lane, output_deadline)?;
        let ready = self.ready();
        let retiring = self.output_retirement_deadline.is_some();
        let pending = if retiring {
            self.tls.owner_output_pending(lane)?
        } else {
            self.tls.owner_progress(lane)?.output_bytes != 0
        };
        let (tls, selected) = match lane {
            TlsLaneV1::Control => (&mut self.tls, &mut self.control),
            TlsLaneV1::Data => (&mut self.tls, &mut self.data),
        };
        if !pending && selected.output.empty() {
            selected.wire_deadline = None;
            if selected.front_started {
                selected.queue.pop_front().ok_or(TlsChannelErrorV1)?;
                selected.front_started = false;
            }
        }
        if ready
            && !selected.front_started
            && let Some(record) = selected.queue.front()
        {
            let queued = if retiring {
                tls.owner_queue_output(lane, &record.body)?
            } else {
                tls.queue_application(lane, &record.body)?
            };
            if queued == TlsQueueResultV1::Queued {
                selected.front_started = true;
                progressed = true;
            }
        }
        if selected.output.empty() {
            let count = if retiring {
                tls.owner_drain_output(lane, &mut *selected.output.bytes)?
            } else {
                tls.drain_tls(lane, &mut *selected.output.bytes)?
            };
            selected.output.used = count;
            selected.output.offset = 0;
            if count != 0 {
                maintain_deadline(&mut selected.wire_deadline, true, now)?;
                progressed = true;
            }
        }
        if !selected.output.empty() {
            // End the split TLS/lane borrow before calling user-owned checks.
            // Callback work may consume time or alter aliased descriptors; the
            // helper rechecks both transports and the original clock afterwards.
            self.check_output_constraint(lane, output_deadline)?;
            ensure_sigpipe_ignored()?;
            let selected = self.lane(lane);
            match write(&selected.ends.output, selected.output.remaining()) {
                Ok(0) => return Err(TlsChannelErrorV1),
                Ok(count) => {
                    selected.output.advance(count)?;
                    progressed = true;
                }
                Err(Errno::AGAIN | Errno::INTR) => {}
                Err(_) => return Err(TlsChannelErrorV1),
            }
            // Keep the exact front constraint until this post-write check has
            // passed, even when the final write emptied every ciphertext buffer.
            self.check_output_constraint(lane, output_deadline)?;
        }
        if retiring {
            let (tls, selected) = match lane {
                TlsLaneV1::Control => (&mut self.tls, &mut self.control),
                TlsLaneV1::Data => (&mut self.tls, &mut self.data),
            };
            // Only sealed retirement needs same-turn record removal. Ordinary
            // turns keep their original next-turn bookkeeping and input order.
            // Partial writes retain both the exact bytes and the front record.
            if selected.output.empty() && !tls.owner_output_pending(lane)? {
                selected.wire_deadline = None;
                if selected.front_started {
                    selected.queue.pop_front().ok_or(TlsChannelErrorV1)?;
                    selected.front_started = false;
                    progressed = true;
                }
            }
            self.check_retired_output_deadline(output_deadline)?;
        }
        Ok((progressed, now, output_deadline))
    }
    fn check_output_constraint(
        &mut self,
        lane: TlsLaneV1,
        deadline: u64,
    ) -> Result<(), TlsChannelErrorV1> {
        if let Some(constraint) = self
            .lane(lane)
            .queue
            .front_mut()
            .and_then(|record| record.constraint.as_mut())
        {
            constraint.check_current()?;
            self.check_retired_output_deadline(deadline)?;
        }
        Ok(())
    }
    fn check_retired_output_deadline(&mut self, deadline: u64) -> Result<(), TlsChannelErrorV1> {
        if self.check_now()? >= deadline {
            return Err(TlsChannelErrorV1);
        }
        Ok(())
    }
    fn poll_readiness(&mut self, wait: bool) -> Result<(), TlsChannelErrorV1> {
        self.poll_readiness_with_wakeup(wait, None)
    }

    fn poll_readiness_with_wakeup(
        &mut self,
        wait: bool,
        wakeup: Option<BorrowedFd<'_>>,
    ) -> Result<(), TlsChannelErrorV1> {
        // Preserve ordinary active-call framing validation, in particular the
        // fence before entering an application callback with a borrowed record.
        self.check_now()?;
        self.tls.owner_progress(TlsLaneV1::Control)?;
        self.tls.owner_progress(TlsLaneV1::Data)?;
        self.poll_observed_readiness_with_wakeup(wait, wakeup)
    }

    fn poll_observed_readiness_with_wakeup(
        &mut self,
        wait: bool,
        wakeup: Option<BorrowedFd<'_>>,
    ) -> Result<(), TlsChannelErrorV1> {
        self.check_now()?;
        self.arm_timer()?;
        let control = self.tls.owner_readiness(TlsLaneV1::Control)?;
        let data = self.tls.owner_readiness(TlsLaneV1::Data)?;
        let read_interest = |held: bool, pending: &PendingBytes| {
            if held || !pending.empty() {
                PollFlags::empty()
            } else {
                PollFlags::IN
            }
        };
        let write_interest = |wants_write: bool, pending: &PendingBytes| {
            if wants_write || !pending.empty() {
                PollFlags::OUT
            } else {
                PollFlags::empty()
            }
        };
        let mut fds = [
            PollFd::new(
                &self.control.ends.input,
                read_interest(control.held_application, &self.control.input),
            ),
            PollFd::new(
                &self.control.ends.output,
                write_interest(control.wants_write, &self.control.output),
            ),
            PollFd::new(
                &self.data.ends.input,
                read_interest(data.held_application, &self.data.input),
            ),
            PollFd::new(
                &self.data.ends.output,
                write_interest(data.wants_write, &self.data.output),
            ),
            PollFd::new(&self.timer, PollFlags::IN),
            // Reusing the timer when no supplementary descriptor exists avoids
            // allocation and preserves the original one-timer behavior.
            wakeup.map_or_else(
                || PollFd::new(&self.timer, PollFlags::IN),
                |fd| PollFd::from_borrowed_fd(fd, PollFlags::IN),
            ),
        ];
        let timeout = Timespec {
            tv_sec: i64::from(wait),
            tv_nsec: 0,
        };
        match poll(&mut fds, Some(&timeout)) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(_) => return Err(TlsChannelErrorV1),
        }
        if fds.iter().any(|fd| {
            fd.revents()
                .intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL)
        }) {
            return Err(TlsChannelErrorV1);
        }
        let expired = fds[4].revents().contains(PollFlags::IN);
        self.check_now()?;
        if expired {
            return Err(TlsChannelErrorV1);
        }
        Ok(())
    }
}

fn new_deadline(now: u64) -> Result<u64, TlsChannelErrorV1> {
    now.checked_add(DEADLINE_NS).ok_or(TlsChannelErrorV1)
}

fn maintain_deadline(
    deadline: &mut Option<u64>,
    retained: bool,
    now: u64,
) -> Result<(), TlsChannelErrorV1> {
    if retained {
        if deadline.is_some_and(|expires| now >= expires) {
            return Err(TlsChannelErrorV1);
        }
        if deadline.is_none() {
            *deadline = Some(new_deadline(now)?);
        }
    } else {
        *deadline = None;
    }
    Ok(())
}

fn ensure_sigpipe_ignored() -> Result<(), TlsChannelErrorV1> {
    // A pipe has no MSG_NOSIGNAL. Require, never change, the host's stable policy.
    // Read bounded fixed procfs data; do not retain or report any process fields.
    let fd = open(
        c"/proc/thread-self/status",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| TlsChannelErrorV1)?;
    let mut bytes = Zeroizing::new([0_u8; 16_384]);
    let mut used = 0;
    loop {
        if used == bytes.len() {
            return Err(TlsChannelErrorV1);
        }
        let count = read(&fd, &mut bytes[used..]).map_err(|_| TlsChannelErrorV1)?;
        if count == 0 {
            break;
        }
        used += count;
    }
    sigpipe_ignored(&bytes[..used])
}

fn sigpipe_ignored(status: &[u8]) -> Result<(), TlsChannelErrorV1> {
    let mut matches = status
        .split(|byte| *byte == b'\n')
        .filter(|line| line.starts_with(b"SigIgn:"));
    let value = matches
        .next()
        .and_then(|line| line.strip_prefix(b"SigIgn:\t"))
        .ok_or(TlsChannelErrorV1)?;
    if matches.next().is_some() || value.len() != 16 || !value.iter().all(u8::is_ascii_hexdigit) {
        return Err(TlsChannelErrorV1);
    }
    let mask = u64::from_str_radix(
        core::str::from_utf8(value).map_err(|_| TlsChannelErrorV1)?,
        16,
    )
    .map_err(|_| TlsChannelErrorV1)?;
    if mask & (1 << 12) == 0 {
        return Err(TlsChannelErrorV1);
    }
    Ok(())
}

impl fmt::Debug for LinuxPipeDescriptorsV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxPipeDescriptorsV1([redacted])")
    }
}
impl fmt::Debug for LinuxPipeOwnerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxPipeOwnerV1([redacted])")
    }
}

#[cfg(test)]
#[path = "linux_owner_io_tests.rs"]
mod io_tests;
#[cfg(test)]
#[path = "linux_owner_tests.rs"]
mod tests;
