use core::{
    fmt,
    marker::PhantomData,
    sync::atomic::{AtomicU64, Ordering},
};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, fstatfs, open, stat},
    time::{DynamicClockId, Timespec, clock_gettime_dynamic},
};
use std::rc::Rc;

const NS_PER_MS: u64 = 1_000_000;
const NS_PER_SECOND: u64 = 1_000_000_000;
const VIEW_LIFETIME_MS: u64 = 5_000;
const VIEW_LIFETIME_NS: u64 = VIEW_LIFETIME_MS * NS_PER_MS;
// Linux UAPI include/uapi/linux/magic.h. This describes nsfs, not peer trust.
const NSFS_MAGIC: rustix::fs::FsWord = 0x6e73_6673;
static NEXT_CLOCK_OWNER: AtomicU64 = AtomicU64::new(1);

/// Fixed, payload-free refusal. Backend errors and correlation values are hidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewAgeErrorV1;

impl fmt::Display for ViewAgeErrorV1 {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("secure client view age unavailable")
    }
}

impl core::error::Error for ViewAgeErrorV1 {}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Scope {
    attachment: [u8; 16],
    view_token: [u8; 16],
    projection_generation: u64,
}

/// Shape-checked identifiers, never evidence of issuance or authentication.
pub struct UntrustedViewScopeV1(Scope);

impl UntrustedViewScopeV1 {
    /// Accept fixed-width, nonzero correlation values only.
    ///
    /// # Errors
    /// Refuses zero identifiers/generation. A success is still untrusted.
    pub fn new(
        attachment: [u8; 16],
        view_token: [u8; 16],
        projection_generation: u64,
    ) -> Result<Self, ViewAgeErrorV1> {
        if attachment == [0; 16] || view_token == [0; 16] || projection_generation == 0 {
            return Err(ViewAgeErrorV1);
        }
        Ok(Self(Scope {
            attachment,
            view_token,
            projection_generation,
        }))
    }
}

/// Unauthenticated relative budget for a future decoder/encoder, not a permit.
///
/// No absolute timestamp is exposed. Callers must authenticate the entire scope,
/// control number and budget with the peer before treating it as core output.
pub struct UntrustedViewAgeBudgetV1 {
    scope: Scope,
    control_number: u64,
    remaining_age_ms: u64,
}

impl UntrustedViewAgeBudgetV1 {
    /// Validate syntax only; caller-selected budgets do not establish freshness.
    ///
    /// # Errors
    /// Refuses control zero and budgets outside 1 through 5000 milliseconds.
    pub fn new(
        scope: &UntrustedViewScopeV1,
        control_number: u64,
        remaining_age_ms: u64,
    ) -> Result<Self, ViewAgeErrorV1> {
        if control_number == 0 || !(1..=VIEW_LIFETIME_MS).contains(&remaining_age_ms) {
            return Err(ViewAgeErrorV1);
        }
        Ok(Self {
            scope: scope.0,
            control_number,
            remaining_age_ms,
        })
    }

    /// Connection-local correlation only. Never log or advertise this value.
    #[must_use]
    pub fn attachment(&self) -> &[u8; 16] {
        &self.scope.attachment
    }

    /// Connection-local correlation only. Never log or advertise this value.
    #[must_use]
    pub fn view_token(&self) -> &[u8; 16] {
        &self.scope.view_token
    }

    /// Projection correlation, not native authorization or an OS event sequence.
    #[must_use]
    pub fn projection_generation(&self) -> u64 {
        self.scope.projection_generation
    }

    /// Original consume control correlation, never a new request allowance.
    #[must_use]
    pub fn control_number(&self) -> u64 {
        self.control_number
    }

    /// Relative age allowance; counting from receipt would incorrectly renew it.
    #[must_use]
    pub fn remaining_age_ms(&self) -> u64 {
        self.remaining_age_ms
    }
}

#[derive(Clone, Copy)]
struct Binding {
    owner: u64,
    generation: u64,
    scope: Scope,
}

/// Non-cloneable, one-use core age window. Contains no snapshot or authority.
pub struct CoreViewAgeV1 {
    binding: Binding,
    deadline: u64,
    _thread: PhantomData<Rc<()>>,
}

/// Non-cloneable consume start, recorded before emitting/queueing its control.
pub struct PendingViewConsumeV1 {
    binding: Binding,
    control_number: u64,
    started: u64,
    _thread: PhantomData<Rc<()>>,
}

/// Fixed client-local deadline; no payload and no authorization to publish one.
///
/// The owner must retain this alongside its renderer bytes, recheck immediately
/// before use and clear bytes on expiry, invalidation, failed checks or loss.
pub struct ClientViewAgeV1 {
    binding: Binding,
    deadline: u64,
    _thread: PhantomData<Rc<()>>,
}

/// Thread-bound, suspend-aware Linux age accounting, off by default.
///
/// Clock reads use fallible `CLOCK_BOOTTIME` and a pinned current time namespace.
/// A read failure, malformed/regressing reading, namespace/process change or
/// counter exhaustion permanently closes this context. No fallback clock exists.
/// Declaring an attachment does not authenticate a peer, grant a lease or prove
/// that core and client run on the same kernel. See the crate-level assumptions.
pub struct LinuxViewAgeClockV1 {
    owner: u64,
    generation: u64,
    attachment: [u8; 16],
    last_sample: Option<u64>,
    last_control: u64,
    process_id: u32,
    source: Option<ClockSource>,
    _thread: PhantomData<Rc<()>>,
}

impl LinuxViewAgeClockV1 {
    /// Bind one declared attachment and pin this thread's current time namespace.
    ///
    /// # Errors
    /// Refuses zero attachment, unavailable kernel/procfs access or exhausted
    /// process-local clock identities. No paths, errno or clock values escape.
    pub fn new(attachment: [u8; 16]) -> Result<Self, ViewAgeErrorV1> {
        if attachment == [0; 16] {
            return Err(ViewAgeErrorV1);
        }
        let source = ClockSource::Kernel(KernelClock {
            pin: NamespacePin::open()?,
        });
        Self::from_source(attachment, source)
    }

    fn from_source(attachment: [u8; 16], source: ClockSource) -> Result<Self, ViewAgeErrorV1> {
        let owner = allocate_owner(&NEXT_CLOCK_OWNER)?;
        let mut clock = Self {
            owner,
            generation: 1,
            attachment,
            last_sample: None,
            last_control: 0,
            process_id: std::process::id(),
            source: Some(source),
            _thread: PhantomData,
        };
        clock.read_now()?;
        Ok(clock)
    }

    /// Start the fixed five-second window **before** capturing any snapshot.
    ///
    /// # Errors
    /// Refuses a foreign attachment, unavailable clock or arithmetic exhaustion.
    /// This success supplies no native prerequisite/target/lifecycle validation.
    pub fn capture_view(
        &mut self,
        scope: &UntrustedViewScopeV1,
    ) -> Result<CoreViewAgeV1, ViewAgeErrorV1> {
        self.check_scope(scope.0)?;
        let now = self.read_now()?;
        let deadline = self.checked_deadline(now, VIEW_LIFETIME_NS)?;
        Ok(CoreViewAgeV1 {
            binding: self.binding(scope.0),
            deadline,
            _thread: PhantomData,
        })
    }

    /// Consume an age window once, after the future owner rechecks all authority.
    ///
    /// # Errors
    /// Refuses stale/foreign windows, control zero and less than one whole
    /// millisecond remaining. The input is consumed on **every** outcome.
    /// A budget still needs authenticated wire binding and current owner checks.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "consume the non-cloneable age window even on refusal"
    )]
    pub fn consume_core_view(
        &mut self,
        view: CoreViewAgeV1,
        control_number: u64,
    ) -> Result<UntrustedViewAgeBudgetV1, ViewAgeErrorV1> {
        self.check_binding(view.binding)?;
        if control_number == 0 {
            return Err(ViewAgeErrorV1);
        }
        let now = self.read_now()?;
        let remaining_age_ms = whole_remaining_ms(view.deadline, now)?;
        Ok(UntrustedViewAgeBudgetV1 {
            scope: view.binding.scope,
            control_number,
            remaining_age_ms,
        })
    }

    /// Record local consume start before any emission or queueing of the control.
    ///
    /// Control numbers strictly increase and are never reset on invalidation.
    /// Gaps allow other control types; exact-next protocol admission is not here.
    ///
    /// # Errors
    /// Refuses foreign scope, replayed/zero control, exhausted sequence or clock
    /// failure. Never retry a failed consume using a new timing origin for the
    /// same control. A dropped pending value cannot be recreated under its number.
    pub fn begin_consume(
        &mut self,
        scope: &UntrustedViewScopeV1,
        control_number: u64,
    ) -> Result<PendingViewConsumeV1, ViewAgeErrorV1> {
        self.check_scope(scope.0)?;
        if self.last_control == u64::MAX {
            self.close();
            return Err(ViewAgeErrorV1);
        }
        if control_number <= self.last_control {
            return Err(ViewAgeErrorV1);
        }
        self.last_control = control_number;
        let started = self.read_now()?;
        Ok(PendingViewConsumeV1 {
            binding: self.binding(scope.0),
            control_number,
            started,
            _thread: PhantomData,
        })
    }

    /// Correlate one reply and fix its deadline at **consume start + budget**.
    ///
    /// Never use receipt time plus budget. This checks syntax/correlation/age
    /// only; it cannot authenticate the budget or authorize a renderer payload.
    ///
    /// # Errors
    /// Consumes the pending attempt even on mismatched scope/control, stale
    /// generation, unavailable clock, arithmetic failure or expiry.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "consume the non-cloneable pending attempt even on refusal"
    )]
    pub fn accept_consumption(
        &mut self,
        pending: PendingViewConsumeV1,
        budget: &UntrustedViewAgeBudgetV1,
    ) -> Result<ClientViewAgeV1, ViewAgeErrorV1> {
        self.check_binding(pending.binding)?;
        if pending.binding.scope != budget.scope || pending.control_number != budget.control_number
        {
            return Err(ViewAgeErrorV1);
        }
        let deadline =
            self.checked_deadline(pending.started, budget.remaining_age_ms * NS_PER_MS)?;
        let now = self.read_now()?;
        whole_remaining_ms(deadline, now)?;
        Ok(ClientViewAgeV1 {
            binding: pending.binding,
            deadline,
            _thread: PhantomData,
        })
    }

    /// Recheck the same deadline immediately before a callback/display use.
    ///
    /// Returns conservatively floored milliseconds for scheduling, **not** a
    /// fresh TTL. Owners must recheck on wake/resume and clear on any failure.
    /// This call cannot schedule erasure or retract pixels already displayed.
    ///
    /// # Errors
    /// Refuses stale/foreign/closed contexts and less than one millisecond left.
    pub fn check_current(&mut self, view: &ClientViewAgeV1) -> Result<u64, ViewAgeErrorV1> {
        self.check_binding(view.binding)?;
        let now = self.read_now()?;
        whole_remaining_ms(view.deadline, now)
    }

    /// Recheck the exact binding and clock, distinguishing ordinary expiry.
    ///
    /// `None` means less than one whole millisecond remains on the original
    /// deadline. No timestamp or renewed allowance is issued. A caller may
    /// discard an expired result; this does not retract callback side effects.
    ///
    /// # Errors
    /// Stale/foreign bindings, closed or invalid clocks and impossible budgets
    /// remain errors. They must never be treated as ordinary view expiry.
    pub fn check_current_or_expired(
        &mut self,
        view: &ClientViewAgeV1,
    ) -> Result<Option<u64>, ViewAgeErrorV1> {
        self.check_binding(view.binding)?;
        let now = self.read_now()?;
        match view.deadline.saturating_sub(now) / NS_PER_MS {
            0 => Ok(None),
            remaining @ 1..=VIEW_LIFETIME_MS => Ok(Some(remaining)),
            _ => Err(ViewAgeErrorV1),
        }
    }

    /// Invalidate **all** old windows on every lifecycle/navigation notification.
    ///
    /// Even repeated `Unlocked` notifications require invalidation. Does not reset
    /// control numbers or establish new authorization. Reopening a clock must
    /// destroy old pending state and use a fresh authenticated attachment.
    ///
    /// # Errors
    /// A closed clock or exhausted private generation remains permanently closed.
    pub fn invalidate(&mut self) -> Result<(), ViewAgeErrorV1> {
        self.ensure_open()?;
        if let Some(next) = self.generation.checked_add(1) {
            self.generation = next;
            Ok(())
        } else {
            self.close();
            Err(ViewAgeErrorV1)
        }
    }

    /// Permanently fence this context and release the pinned namespace handle.
    /// Does not clear renderer bytes; their separate owner must do that.
    pub fn close(&mut self) {
        self.source = None;
    }

    /// Local closed state only, never peer authentication or native lifecycle.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.source.is_none()
    }

    fn ensure_open(&mut self) -> Result<(), ViewAgeErrorV1> {
        if self.is_closed() || self.process_id != std::process::id() {
            self.close();
            return Err(ViewAgeErrorV1);
        }
        Ok(())
    }

    fn check_scope(&mut self, scope: Scope) -> Result<(), ViewAgeErrorV1> {
        self.ensure_open()?;
        if scope.attachment != self.attachment {
            return Err(ViewAgeErrorV1);
        }
        Ok(())
    }

    fn check_binding(&mut self, binding: Binding) -> Result<(), ViewAgeErrorV1> {
        self.check_scope(binding.scope)?;
        if binding.owner != self.owner || binding.generation != self.generation {
            return Err(ViewAgeErrorV1);
        }
        Ok(())
    }

    fn binding(&self, scope: Scope) -> Binding {
        Binding {
            owner: self.owner,
            generation: self.generation,
            scope,
        }
    }

    fn checked_deadline(&mut self, start: u64, allowance: u64) -> Result<u64, ViewAgeErrorV1> {
        if let Some(deadline) = start.checked_add(allowance) {
            Ok(deadline)
        } else {
            self.close();
            Err(ViewAgeErrorV1)
        }
    }

    fn read_now(&mut self) -> Result<u64, ViewAgeErrorV1> {
        self.ensure_open()?;
        let reading = self.source.as_mut().ok_or(ViewAgeErrorV1)?.read();
        match reading {
            Ok(now) if self.last_sample.is_none_or(|previous| now >= previous) => {
                self.last_sample = Some(now);
                Ok(now)
            }
            _ => {
                self.close();
                Err(ViewAgeErrorV1)
            }
        }
    }
}

fn allocate_owner(counter: &AtomicU64) -> Result<u64, ViewAgeErrorV1> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1).ok_or(ViewAgeErrorV1)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
}

fn whole_remaining_ms(deadline: u64, now: u64) -> Result<u64, ViewAgeErrorV1> {
    let remaining = deadline.checked_sub(now).ok_or(ViewAgeErrorV1)? / NS_PER_MS;
    if !(1..=VIEW_LIFETIME_MS).contains(&remaining) {
        return Err(ViewAgeErrorV1);
    }
    Ok(remaining)
}

fn timespec_ns(value: Timespec) -> Result<u64, ViewAgeErrorV1> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| ViewAgeErrorV1)?;
    let nanos = u64::try_from(value.tv_nsec).map_err(|_| ViewAgeErrorV1)?;
    if nanos >= NS_PER_SECOND {
        return Err(ViewAgeErrorV1);
    }
    seconds
        .checked_mul(NS_PER_SECOND)
        .and_then(|base| base.checked_add(nanos))
        .ok_or(ViewAgeErrorV1)
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct NamespaceIdentity {
    device: u64,
    inode: u64,
}

struct NamespacePin {
    _fd: OwnedFd,
    identity: NamespaceIdentity,
}

impl NamespacePin {
    fn current_identity() -> Result<NamespaceIdentity, ViewAgeErrorV1> {
        // Keep the original nsfs-validated descriptor pinned; sample the fixed
        // current namespace link on both sides of BOOTTIME. No cached live check.
        let value = stat(c"/proc/thread-self/ns/time").map_err(|_| ViewAgeErrorV1)?;
        Ok(NamespaceIdentity {
            device: value.st_dev,
            inode: value.st_ino,
        })
    }

    fn open() -> Result<Self, ViewAgeErrorV1> {
        // Follow only this fixed kernel namespace magic link. O_NOFOLLOW would
        // refuse it; callers cannot substitute a path. Trusted procfs is assumed.
        let fd = open(
            c"/proc/thread-self/ns/time",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| ViewAgeErrorV1)?;
        if fstatfs(&fd).map_err(|_| ViewAgeErrorV1)?.f_type != NSFS_MAGIC {
            return Err(ViewAgeErrorV1);
        }
        let stat = fstat(&fd).map_err(|_| ViewAgeErrorV1)?;
        Ok(Self {
            _fd: fd,
            identity: NamespaceIdentity {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
        })
    }
}

#[derive(Clone, Copy)]
struct ClockSample {
    before: NamespaceIdentity,
    value: Timespec,
    after: NamespaceIdentity,
}

fn checked_sample(expected: NamespaceIdentity, sample: ClockSample) -> Result<u64, ViewAgeErrorV1> {
    if sample.before != expected || sample.after != expected {
        return Err(ViewAgeErrorV1);
    }
    timespec_ns(sample.value)
}

struct KernelClock {
    pin: NamespacePin,
}

impl KernelClock {
    fn read(&self) -> Result<u64, ViewAgeErrorV1> {
        let before = NamespacePin::current_identity()?;
        if before != self.pin.identity {
            return Err(ViewAgeErrorV1);
        }
        let value = clock_gettime_dynamic(DynamicClockId::Boottime).map_err(|_| ViewAgeErrorV1)?;
        let after = NamespacePin::current_identity()?;
        checked_sample(
            self.pin.identity,
            ClockSample {
                before,
                value,
                after,
            },
        )
    }
}

enum ClockSource {
    Kernel(KernelClock),
    #[cfg(test)]
    Scripted {
        identity: NamespaceIdentity,
        samples: std::collections::VecDeque<Result<ClockSample, ViewAgeErrorV1>>,
    },
}

impl ClockSource {
    fn read(&mut self) -> Result<u64, ViewAgeErrorV1> {
        match self {
            Self::Kernel(clock) => clock.read(),
            #[cfg(test)]
            Self::Scripted { identity, samples } => {
                checked_sample(*identity, samples.pop_front().ok_or(ViewAgeErrorV1)??)
            }
        }
    }
}

macro_rules! redacted_debug {
    ($($type:ty),+ $(,)?) => {$(
        impl fmt::Debug for $type {
            fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
                output.write_str(concat!(stringify!($type), "([redacted])"))
            }
        }
    )+};
}
redacted_debug!(
    UntrustedViewScopeV1,
    UntrustedViewAgeBudgetV1,
    CoreViewAgeV1,
    PendingViewConsumeV1,
    ClientViewAgeV1,
    LinuxViewAgeClockV1
);

#[cfg(test)]
#[path = "linux_tests.rs"]
mod tests;

#[cfg(test)]
mod atomic_allocation_compatibility_tests {
    use super::{AtomicU64, Ordering, allocate_owner as allocate};
    use std::sync::{Barrier, Mutex};
    use std::vec::Vec;

    #[test]
    fn zero_and_final_identifier_follow_the_original_policy() {
        let zero = AtomicU64::new(0);
        assert_eq!(allocate(&zero).unwrap(), 0);
        assert_eq!(zero.load(Ordering::Relaxed), 1);
        let end = AtomicU64::new(u64::MAX);
        for _ in 0..4 {
            assert!(allocate(&end).is_err());
            assert_eq!(end.load(Ordering::Relaxed), u64::MAX);
        }
    }

    #[test]
    fn concurrent_allocations_are_unique_and_cover_the_exact_sequence() {
        let counter = AtomicU64::new(1);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..128 {
                        let value = allocate(counter).unwrap();
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (1..=1024).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), 1025);
    }

    #[test]
    fn contended_exhaustion_never_reopens_or_duplicates_the_counter() {
        let initial = u64::MAX - 8;
        let counter = AtomicU64::new(initial);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(16);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    if let Ok(value) = allocate(counter) {
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (initial..u64::MAX).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        for _ in 0..4 {
            assert!(allocate(&counter).is_err());
            assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        }
    }
}
