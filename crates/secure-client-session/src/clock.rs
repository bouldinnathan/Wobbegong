//! Private same-process/time-namespace fence and original composite deadline.
use crate::linux::ProtocolErrorV1;
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{Mode, OFlags, fstat, fstatfs, open, stat},
    time::{
        DynamicClockId, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec,
        clock_gettime_dynamic, timerfd_create, timerfd_settime,
    },
};

const SECOND: u64 = 1_000_000_000;
const HANDSHAKE: u64 = 5 * SECOND;
const NSFS: rustix::fs::FsWord = 0x6e73_6673;

struct Pin {
    _fd: OwnedFd,
    identity: (u64, u64),
}

impl Pin {
    fn current_identity() -> Result<(u64, u64), ProtocolErrorV1> {
        // The original validated descriptor stays open. Device/inode equality
        // identifies that pinned namespace; follow the same fixed procfs link
        // before and after every clock observation without opening another fd.
        let value = stat(c"/proc/thread-self/ns/time").map_err(|_| ProtocolErrorV1)?;
        Ok((value.st_dev, value.st_ino))
    }

    fn open() -> Result<Self, ProtocolErrorV1> {
        let fd = open(
            c"/proc/thread-self/ns/time",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| ProtocolErrorV1)?;
        if fstatfs(&fd).map_err(|_| ProtocolErrorV1)?.f_type != NSFS {
            return Err(ProtocolErrorV1);
        }
        let value = fstat(&fd).map_err(|_| ProtocolErrorV1)?;
        Ok(Self {
            _fd: fd,
            identity: (value.st_dev, value.st_ino),
        })
    }
}

pub(crate) struct ProtocolClock {
    pin: Pin,
    process: u32,
    last: Option<u64>,
    deadline: Option<u64>,
    timer: OwnedFd,
}

// Only the fixed send-context owner consumes wall time. This is an OS clock
// observation, not authenticated network time or a replacement protocol clock.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[derive(Clone, Copy)]
pub(crate) struct RealtimeObservation {
    pub(crate) before: u64,
    pub(crate) unix_nanos: u64,
    pub(crate) after: u64,
}

impl ProtocolClock {
    #[cfg(all(test, feature = "linux-core-unlock-intent-evidence"))]
    pub(crate) fn invalidate_process_for_test(&mut self) {
        self.process = 0;
    }

    pub(crate) fn new() -> Result<Self, ProtocolErrorV1> {
        let mut clock = Self {
            pin: Pin::open()?,
            process: std::process::id(),
            last: None,
            deadline: None,
            timer: timerfd_create(
                TimerfdClockId::Boottime,
                TimerfdFlags::NONBLOCK | TimerfdFlags::CLOEXEC,
            )
            .map_err(|_| ProtocolErrorV1)?,
        };
        clock.deadline = Some(
            clock
                .sample()?
                .checked_add(HANDSHAKE)
                .ok_or(ProtocolErrorV1)?,
        );
        clock.arm()?;
        clock.check()?;
        Ok(clock)
    }

    #[cfg(all(test, feature = "linux-request-client-evidence"))]
    pub(crate) fn expire_original_deadline_for_test(&mut self) {
        self.deadline = Some(0);
    }

    fn sample(&mut self) -> Result<u64, ProtocolErrorV1> {
        if std::process::id() != self.process || Pin::current_identity()? != self.pin.identity {
            return Err(ProtocolErrorV1);
        }
        let value = clock_gettime_dynamic(DynamicClockId::Boottime).map_err(|_| ProtocolErrorV1)?;
        if Pin::current_identity()? != self.pin.identity {
            return Err(ProtocolErrorV1);
        }
        let now = nanos(value)?;
        if self.last.is_some_and(|last| now < last) {
            return Err(ProtocolErrorV1);
        }
        self.last = Some(now);
        Ok(now)
    }

    pub(crate) fn check(&mut self) -> Result<(), ProtocolErrorV1> {
        let now = self.sample()?;
        if self.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(ProtocolErrorV1);
        }
        Ok(())
    }

    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn current_time(&mut self) -> Result<u64, ProtocolErrorV1> {
        self.check()?;
        self.last.ok_or(ProtocolErrorV1)
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn realtime_observation(&mut self) -> Result<RealtimeObservation, ProtocolErrorV1> {
        let before = self.current_time()?;
        let value = clock_gettime_dynamic(DynamicClockId::Known(rustix::time::ClockId::Realtime))
            .map_err(|_| ProtocolErrorV1)?;
        let after = self.current_time()?;
        let unix_nanos = nanos(value)?;
        if unix_nanos == 0 || after < before {
            return Err(ProtocolErrorV1);
        }
        Ok(RealtimeObservation {
            before,
            unix_nanos,
            after,
        })
    }

    pub(crate) fn completed(&mut self) -> Result<(), ProtocolErrorV1> {
        self.check()?;
        self.deadline = None;
        self.arm()
    }

    pub(crate) fn wakeup(&self) -> BorrowedFd<'_> {
        self.timer.as_fd()
    }

    fn arm(&self) -> Result<(), ProtocolErrorV1> {
        let value = self.deadline.unwrap_or(0);
        timerfd_settime(
            &self.timer,
            TimerfdTimerFlags::ABSTIME,
            &Itimerspec {
                it_interval: Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                },
                it_value: Timespec {
                    tv_sec: (value / SECOND).try_into().map_err(|_| ProtocolErrorV1)?,
                    tv_nsec: (value % SECOND).try_into().map_err(|_| ProtocolErrorV1)?,
                },
            },
        )
        .map_err(|_| ProtocolErrorV1)?;
        Ok(())
    }
}

fn nanos(value: Timespec) -> Result<u64, ProtocolErrorV1> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| ProtocolErrorV1)?;
    let part = u64::try_from(value.tv_nsec).map_err(|_| ProtocolErrorV1)?;
    if part >= SECOND {
        return Err(ProtocolErrorV1);
    }
    seconds
        .checked_mul(SECOND)
        .and_then(|base| base.checked_add(part))
        .ok_or(ProtocolErrorV1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(
        clippy::used_underscore_binding,
        reason = "verify the descriptor retained solely to pin namespace lifetime"
    )]
    fn current_namespace_lookup_matches_the_retained_descriptor() {
        let pin = Pin::open().unwrap();
        let held = fstat(&pin._fd).unwrap();
        assert_eq!(pin.identity, (held.st_dev, held.st_ino));
        for _ in 0..16 {
            assert_eq!(Pin::current_identity().unwrap(), pin.identity);
        }
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    #[test]
    fn realtime_sampling_preserves_process_namespace_and_original_deadline_checks() {
        let mut clock = ProtocolClock::new().unwrap();
        let a = clock.realtime_observation().unwrap();
        let b = clock.realtime_observation().unwrap();
        assert!(a.unix_nanos > 0 && a.before <= a.after && a.after <= b.before);
        clock.process = 0;
        assert!(clock.realtime_observation().is_err());
        let mut clock = ProtocolClock::new().unwrap();
        clock.pin.identity.1 ^= 1;
        assert!(clock.realtime_observation().is_err());
        let mut clock = ProtocolClock::new().unwrap();
        clock.deadline = Some(0);
        assert!(clock.realtime_observation().is_err());
        assert_eq!(clock.deadline, Some(0));
    }

    #[test]
    fn private_clock_and_process_corruption_refuse_without_os_changes() {
        let mut clock = ProtocolClock::new().unwrap();
        clock.process = 0;
        assert!(clock.check().is_err());
        let mut clock = ProtocolClock::new().unwrap();
        clock.last = Some(u64::MAX);
        assert!(clock.check().is_err());
        let mut clock = ProtocolClock::new().unwrap();
        clock.pin.identity.1 ^= 1;
        assert!(clock.check().is_err());
    }

    #[test]
    fn completion_cannot_revive_an_expired_original_deadline() {
        let mut clock = ProtocolClock::new().unwrap();
        clock.deadline = Some(0);
        assert!(clock.completed().is_err());
        assert_eq!(clock.deadline, Some(0));
    }

    #[test]
    fn timespec_conversions_refuse_negative_noncanonical_and_overflow_values() {
        assert_eq!(
            nanos(Timespec {
                tv_sec: 1,
                tv_nsec: 9
            }),
            Ok(SECOND + 9)
        );
        for value in [
            Timespec {
                tv_sec: -1,
                tv_nsec: 0,
            },
            Timespec {
                tv_sec: 0,
                tv_nsec: -1,
            },
            Timespec {
                tv_sec: 0,
                tv_nsec: 1_000_000_000,
            },
            Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 0,
            },
        ] {
            assert!(nanos(value).is_err());
        }
    }
}
