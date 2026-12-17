use super::TlsChannelErrorV1;
use rustix::{
    fd::OwnedFd,
    fs::{Mode, OFlags, fstat, fstatfs, open, stat},
    time::{DynamicClockId, Timespec, clock_gettime_dynamic},
};

pub(super) const SECOND_NS: u64 = 1_000_000_000;
const NSFS_MAGIC: rustix::fs::FsWord = 0x6e73_6673;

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
    fn current_identity() -> Result<NamespaceIdentity, TlsChannelErrorV1> {
        // Keep the original validated descriptor alive to pin its identity.
        // Observe the same fixed kernel link around every BOOTTIME sample.
        let current = stat(c"/proc/thread-self/ns/time").map_err(|_| TlsChannelErrorV1)?;
        Ok(NamespaceIdentity {
            device: current.st_dev,
            inode: current.st_ino,
        })
    }

    fn open() -> Result<Self, TlsChannelErrorV1> {
        // Fixed kernel magic link; trusted procfs/mount namespace is a prerequisite.
        let fd = open(
            c"/proc/thread-self/ns/time",
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|_| TlsChannelErrorV1)?;
        if fstatfs(&fd).map_err(|_| TlsChannelErrorV1)?.f_type != NSFS_MAGIC {
            return Err(TlsChannelErrorV1);
        }
        let stat = fstat(&fd).map_err(|_| TlsChannelErrorV1)?;
        Ok(Self {
            _fd: fd,
            identity: NamespaceIdentity {
                device: stat.st_dev,
                inode: stat.st_ino,
            },
        })
    }
}

pub(super) struct OwnerClock {
    pin: NamespacePin,
    process_id: u32,
    last: Option<u64>,
    #[cfg(test)]
    pub(super) fail_next: bool,
}

impl OwnerClock {
    pub(super) fn new() -> Result<Self, TlsChannelErrorV1> {
        let mut clock = Self {
            pin: NamespacePin::open()?,
            process_id: std::process::id(),
            last: None,
            #[cfg(test)]
            fail_next: false,
        };
        clock.read()?;
        Ok(clock)
    }

    pub(super) fn read(&mut self) -> Result<u64, TlsChannelErrorV1> {
        #[cfg(test)]
        if core::mem::take(&mut self.fail_next) {
            return Err(TlsChannelErrorV1);
        }
        if std::process::id() != self.process_id {
            return Err(TlsChannelErrorV1);
        }
        if NamespacePin::current_identity()? != self.pin.identity {
            return Err(TlsChannelErrorV1);
        }
        let value =
            clock_gettime_dynamic(DynamicClockId::Boottime).map_err(|_| TlsChannelErrorV1)?;
        if NamespacePin::current_identity()? != self.pin.identity {
            return Err(TlsChannelErrorV1);
        }
        let now = timespec_ns(value)?;
        if self.last.is_some_and(|last| now < last) {
            return Err(TlsChannelErrorV1);
        }
        self.last = Some(now);
        Ok(now)
    }
}

pub(super) fn timespec_ns(value: Timespec) -> Result<u64, TlsChannelErrorV1> {
    let seconds = u64::try_from(value.tv_sec).map_err(|_| TlsChannelErrorV1)?;
    let nanos = u64::try_from(value.tv_nsec).map_err(|_| TlsChannelErrorV1)?;
    if nanos >= SECOND_NS {
        return Err(TlsChannelErrorV1);
    }
    seconds
        .checked_mul(SECOND_NS)
        .and_then(|base| base.checked_add(nanos))
        .ok_or(TlsChannelErrorV1)
}

pub(super) fn ns_timespec(value: u64) -> Result<Timespec, TlsChannelErrorV1> {
    Ok(Timespec {
        tv_sec: (value / SECOND_NS)
            .try_into()
            .map_err(|_| TlsChannelErrorV1)?,
        tv_nsec: (value % SECOND_NS)
            .try_into()
            .map_err(|_| TlsChannelErrorV1)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_process_continuity_mismatch_refuses_without_changing_os_state() {
        let mut clock = OwnerClock::new().unwrap();
        assert_ne!(clock.process_id, 0);
        // Private expected-state corruption, not a real fork/process campaign.
        clock.process_id = 0;
        assert!(clock.read().is_err());
    }

    #[test]
    fn private_namespace_continuity_mismatch_refuses_without_entering_namespaces() {
        let mut clock = OwnerClock::new().unwrap();
        // Mutate only the test-owned expectation. No setns/unshare or host change.
        clock.pin.identity.inode ^= 1;
        assert!(clock.read().is_err());
    }

    #[test]
    fn a_sample_below_the_private_high_water_refuses_without_clock_changes() {
        let mut clock = OwnerClock::new().unwrap();
        clock.last = Some(u64::MAX);
        assert!(clock.read().is_err());
        assert_eq!(clock.last, Some(u64::MAX));
    }
}
