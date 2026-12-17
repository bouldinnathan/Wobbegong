//! Original BOOTTIME and time-namespace fence; never renewed by progress.
use super::{Binding, REFUSED, Result, checked};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, fstatfs, open},
    time::{DynamicClockId, clock_gettime_dynamic},
};
use std::time::{Duration, Instant};
pub(super) const SECOND: u64 = 1_000_000_000;
pub(super) const CEREMONY: u64 = 120 * SECOND;
const STARTUP: u64 = 5 * SECOND;

struct Pin {
    // Standalone clocks retain the namespace; the optional core join also
    // duplicates this exact owner for the once-consumed observation.
    #[cfg_attr(
        not(all(
            any(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-host-evidence"
            ),
            feature = "native-linux-authentication-prompt-evidence"
        )),
        allow(dead_code)
    )]
    fd: OwnedFd,
    identity: (u64, u64),
}
impl Pin {
    fn new() -> Result<Self> {
        let fd = checked(open(
            c"/proc/thread-self/ns/time",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ))?;
        if checked(fstatfs(&fd))?.f_type != 0x6e73_6673 {
            return Err(REFUSED);
        }
        let info = checked(fstat(&fd))?;
        Ok(Self {
            fd,
            identity: (info.st_dev, info.st_ino),
        })
    }
}
pub(super) struct Clock {
    pin: Pin,
    process: u32,
    last: u64,
    start: u64,
    end: u64,
    startup: u64,
    ready: bool,
}
impl Clock {
    // A paired credential host has no operation authority while idle. Keep its
    // ORIGINAL process/namespace/monotonic epoch after startup; each request has
    // a separate ordinary Clock whose ceremony deadline is always enforced.
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(super) fn check_host_epoch(&mut self) -> Result<()> {
        if !self.ready {
            return Err(REFUSED);
        }
        self.sample().map(|_| ())
    }

    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(super) fn narrow_host_receipt(&mut self, end: u64) -> Result<()> {
        self.check()?;
        if !self.ready || end == 0 || end > self.end {
            return Err(REFUSED);
        }
        self.end = end;
        self.check()
    }
    pub(super) fn new(original: Instant) -> Result<Self> {
        let before = Instant::now();
        let remaining = original.checked_duration_since(before).ok_or(REFUSED)?;
        let mut clock = Self {
            pin: Pin::new()?,
            process: std::process::id(),
            last: 0,
            start: 0,
            end: u64::MAX,
            startup: u64::MAX,
            ready: false,
        };
        // Account for setup time before transferring an Instant budget to BOOTTIME.
        let start = clock.sample()?;
        let elapsed = Instant::now()
            .checked_duration_since(before)
            .ok_or(REFUSED)?;
        let remaining = remaining.checked_sub(elapsed).ok_or(REFUSED)?;
        let nanos = checked(u64::try_from(
            remaining.as_nanos().min(u128::from(CEREMONY)),
        ))?;
        clock.start = start;
        clock.end = start.checked_add(nanos).ok_or(REFUSED)?;
        clock.startup = start.checked_add(STARTUP).ok_or(REFUSED)?.min(clock.end);
        clock.check()?;
        Ok(clock)
    }
    fn sample(&mut self) -> Result<u64> {
        if std::process::id() != self.process || Pin::new()?.identity != self.pin.identity {
            return Err(REFUSED);
        }
        let t = checked(clock_gettime_dynamic(DynamicClockId::Boottime))?;
        let n = checked(u64::try_from(t.tv_sec))?
            .checked_mul(SECOND)
            .and_then(|s| {
                u64::try_from(t.tv_nsec)
                    .ok()
                    .filter(|n| *n < SECOND)
                    .and_then(|n| s.checked_add(n))
            })
            .ok_or(REFUSED)?;
        if n < self.last || Pin::new()?.identity != self.pin.identity {
            return Err(REFUSED);
        }
        self.last = n;
        Ok(n)
    }
    pub(super) fn check(&mut self) -> Result<()> {
        let now = self.sample()?;
        if now < self.start || now >= self.end || (!self.ready && now >= self.startup) {
            return Err(REFUSED);
        }
        Ok(())
    }
    pub(super) fn bind(&mut self, binding: &Binding) -> Result<()> {
        self.check()?;
        if !binding.valid()
            || binding.time_namespace != self.pin.identity
            || binding.start > self.last
        {
            return Err(REFUSED);
        }
        self.end = self.end.min(binding.deadline);
        self.startup = self
            .startup
            .min(binding.start.checked_add(STARTUP).ok_or(REFUSED)?);
        self.check()
    }
    pub(super) fn binding(&self) -> Binding {
        Binding {
            attempt: [0; 16],
            challenge: [0; 32],
            digest: [0; 32],
            start: self.start,
            deadline: self.end,
            time_namespace: self.pin.identity,
        }
    }
    pub(super) fn ready(&mut self) -> Result<()> {
        self.check()?;
        self.ready = true;
        self.check()
    }
    pub(super) fn retiring(&mut self) -> Result<()> {
        self.check()?;
        self.end = self
            .end
            .min(self.last.checked_add(2 * SECOND).ok_or(REFUSED)?);
        self.check()
    }
    pub(super) fn pam_deadline(&mut self) -> Result<Instant> {
        self.check()?;
        let earlier = Instant::now();
        self.check()?;
        earlier
            .checked_add(Duration::from_nanos(self.end - self.last))
            .ok_or(REFUSED)
    }

    // A finished prompt may pass a check to its actual retained core operation.
    // The original binding, not the later receipt-construction time, caps this
    // independent consumption clock. Thirty seconds from ceremony START is
    // conservative relative to thirty seconds from genuine PAM completion.
    // Retirement still had to finish under its unchanged two-second clock.
    #[cfg(all(
        any(
            feature = "native-linux-core-unlock-context-evidence",
            feature = "native-linux-authentication-host-evidence"
        ),
        feature = "native-linux-authentication-prompt-evidence"
    ))]
    pub(super) fn consumption(&mut self, binding: &Binding) -> Result<Self> {
        self.check()?;
        if !self.ready
            || !binding.valid()
            || binding.start != self.start
            || binding.time_namespace != self.pin.identity
            || binding.deadline < self.end
        {
            return Err(REFUSED);
        }
        let end = binding
            .deadline
            .min(binding.start.checked_add(30 * SECOND).ok_or(REFUSED)?);
        let mut receipt = Self {
            pin: Pin {
                fd: checked(self.pin.fd.try_clone())?,
                identity: self.pin.identity,
            },
            process: self.process,
            last: self.last,
            start: self.start,
            end,
            startup: end,
            ready: true,
        };
        receipt.check()?;
        self.check()?;
        Ok(receipt)
    }
}

#[cfg(all(
    test,
    any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ),
    feature = "native-linux-authentication-prompt-evidence"
))]
mod consumption_tests {
    use super::*;

    fn original(clock: &Clock) -> Binding {
        let mut binding = clock.binding();
        binding.attempt = [1; 16];
        binding.challenge = [2; 32];
        binding.digest = [3; 32];
        binding
    }

    #[test]
    fn consumption_keeps_original_start_namespace_and_shorter_deadline() {
        for seconds in [10, 90] {
            let mut clock = Clock::new(Instant::now() + Duration::from_secs(seconds)).unwrap();
            let binding = original(&clock);
            assert!(clock.consumption(&binding).is_err());
            clock.ready().unwrap();
            clock.retiring().unwrap();
            let retirement = clock.binding().deadline;
            let mut receipt = clock.consumption(&binding).unwrap();
            assert_eq!(clock.binding().deadline, retirement);
            assert_eq!(receipt.start, binding.start);
            assert_eq!(receipt.pin.identity, binding.time_namespace);
            assert_eq!(
                receipt.end,
                binding.deadline.min(binding.start + 30 * SECOND)
            );
            let end = receipt.end;
            receipt.pam_deadline().unwrap();
            assert_eq!(receipt.end, end);
        }
    }

    #[test]
    fn consumption_refuses_changed_binding_process_namespace_and_expired_parent() {
        for case in 0..6 {
            let mut clock = Clock::new(Instant::now() + Duration::from_secs(10)).unwrap();
            clock.ready().unwrap();
            let mut binding = original(&clock);
            match case {
                0 => binding.start += 1,
                1 => binding.time_namespace.1 ^= 1,
                2 => binding.deadline = binding.start + 1,
                3 => clock.process = clock.process.wrapping_add(1),
                4 => clock.pin.identity.1 ^= 1,
                _ => clock.end = clock.start,
            }
            assert!(clock.consumption(&binding).is_err());
        }
    }

    #[test]
    fn retained_consumption_clock_expires_without_receipt_time_renewal() {
        let mut clock = Clock::new(Instant::now() + Duration::from_secs(90)).unwrap();
        clock.ready().unwrap();
        let binding = original(&clock);
        clock.retiring().unwrap();
        let mut receipt = clock.consumption(&binding).unwrap();
        assert_eq!(receipt.end, binding.start + 30 * SECOND);
        receipt.end = receipt.start;
        assert!(receipt.check().is_err());
        assert!(receipt.pam_deadline().is_err());
        assert_eq!(receipt.end, receipt.start);
    }
}
