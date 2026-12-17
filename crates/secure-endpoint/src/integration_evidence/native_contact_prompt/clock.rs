//! Original BOOTTIME and time-namespace fence; never renewed by progress.
use super::{REFUSED, Result, checked, protocol::Binding};
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, fstatfs, open, stat},
    time::{DynamicClockId, clock_gettime_dynamic},
};
use std::time::Instant;
pub(super) const SECOND: u64 = 1_000_000_000;
pub(super) const CEREMONY: u64 = 120 * SECOND;
const STARTUP: u64 = 5 * SECOND;

struct Pin {
    // Retain the namespace descriptor until this original clock is destroyed.
    _fd: OwnedFd,
    identity: (u64, u64),
}
impl Pin {
    fn current_identity() -> Result<(u64, u64)> {
        // The original validated descriptor pins the namespace identity until
        // this clock is dropped. Observe the same fixed procfs link around each
        // sample without allocating another temporary namespace descriptor.
        let info = checked(stat(c"/proc/thread-self/ns/time"))?;
        Ok((info.st_dev, info.st_ino))
    }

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
            _fd: fd,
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
    #[cfg(test)]
    pub(super) fn expire_fixture(&mut self) {
        self.end = self.start;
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
        if std::process::id() != self.process || Pin::current_identity()? != self.pin.identity {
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
        if n < self.last || Pin::current_identity()? != self.pin.identity {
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
    // Realtime plus its BOOTTIME sampling interval, under the same original
    // process, namespace and operation ceiling. This does not authenticate UTC.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn sample_realtime(&mut self) -> Result<(u64, u64, u64)> {
        self.check()?;
        let before = self.last;
        let t = checked(clock_gettime_dynamic(DynamicClockId::Known(
            rustix::time::ClockId::Realtime,
        )))?;
        let wall = checked(u64::try_from(t.tv_sec))?
            .checked_mul(SECOND)
            .and_then(|seconds| {
                u64::try_from(t.tv_nsec)
                    .ok()
                    .filter(|nanos| *nanos < SECOND)
                    .and_then(|nanos| seconds.checked_add(nanos))
            })
            .ok_or(REFUSED)?;
        self.check()?;
        Ok((wall, before, self.last))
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
        self.end = self.retirement_ceiling()?;
        self.check()
    }
    // The parent keeps this separate from the original observation clock. It
    // must collect a successfully reaped child's receipt before this ceiling;
    // storage use afterward still has the original, never-renewed deadline.
    pub(super) fn retirement_ceiling(&mut self) -> Result<u64> {
        self.check()?;
        Ok(self
            .end
            .min(self.last.checked_add(2 * SECOND).ok_or(REFUSED)?))
    }
    pub(super) fn check_before(&mut self, ceiling: u64) -> Result<()> {
        self.check()?;
        if self.last >= ceiling {
            return Err(REFUSED);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    fn valid(clock: &Clock) -> Binding {
        let mut b = clock.binding();
        b.attempt = [1; 16];
        b.challenge = [2; 32];
        b.digest = [3; 32];
        b
    }
    #[test]
    fn startup_ready_and_retirement_only_narrow_the_original_deadline() {
        let mut clock = Clock::new(Instant::now() + Duration::from_secs(90)).unwrap();
        let end = clock.end;
        let startup = clock.startup;
        assert!(startup <= clock.start + STARTUP && startup <= end);
        clock.ready().unwrap();
        assert_eq!(clock.end, end);
        clock.retiring().unwrap();
        let retiring = clock.end;
        assert!(retiring <= end && retiring <= clock.last + 2 * SECOND);
        clock.retiring().unwrap();
        assert!(clock.end <= retiring);
    }
    #[test]
    fn separate_retirement_ceiling_never_renews_original_observation_time() {
        let mut clock = Clock::new(Instant::now() + Duration::from_secs(30)).unwrap();
        clock.ready().unwrap();
        let original = clock.end;
        let ceiling = clock.retirement_ceiling().unwrap();
        assert!(ceiling < original && ceiling <= clock.last + 2 * SECOND);
        assert_eq!(clock.end, original);
        clock.check_before(ceiling).unwrap();
        assert!(clock.check_before(clock.start).is_err());
        // An expired collection ceiling does not alter the independently bounded
        // clock; the parent permanently refuses collection on that error.
        clock.check().unwrap();
        assert_eq!(clock.end, original);
        clock.expire_fixture();
        assert!(clock.check_before(u64::MAX).is_err());
        assert!(clock.retirement_ceiling().is_err());
    }
    #[test]
    fn child_binding_preserves_earlier_parent_startup_and_total_deadlines() {
        let mut parent = Clock::new(Instant::now() + Duration::from_secs(30)).unwrap();
        let b = valid(&parent);
        let mut child = Clock::new(Instant::now() + Duration::from_secs(90)).unwrap();
        child.bind(&b).unwrap();
        assert!(child.end <= b.deadline && child.startup <= b.start + STARTUP);
        parent.ready().unwrap();
        parent.retiring().unwrap();
        let shorter = valid(&parent);
        child.bind(&shorter).unwrap();
        assert!(child.end <= shorter.deadline);
    }
    #[test]
    fn expired_original_process_namespace_and_invalid_binding_refuse() {
        assert!(Clock::new(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()).is_err());
        for fault in 0..5 {
            let mut clock = Clock::new(Instant::now() + Duration::from_secs(30)).unwrap();
            let mut b = valid(&clock);
            match fault {
                0 => clock.end = clock.start,
                1 => clock.process = clock.process.wrapping_add(1),
                2 => clock.pin.identity.1 ^= 1,
                3 => b.start = u64::MAX,
                _ => b.time_namespace.1 ^= 1,
            }
            assert!(clock.bind(&b).is_err());
        }
    }
}
