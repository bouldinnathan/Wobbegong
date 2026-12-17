//! Supplied-stream experiment only: no window, display admission or application IPC.
#![forbid(unsafe_code)]

use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::AsFd,
    fs::{FileType, Mode, OFlags, fcntl_getfl, fstat, makedev, open},
    io::{Errno, fcntl_dupfd_cloexec},
    net::{AddressFamily, SocketType, getpeername, sockopt},
    process::{Resource, Rlimit, getrlimit, getuid, setrlimit},
    time::{DynamicClockId, Timespec, clock_gettime_dynamic},
};
use std::{io::ErrorKind, os::unix::net::UnixStream, process::ExitCode};
use wayland_client::{
    Connection, Dispatch, QueueHandle, backend::WaylandError, protocol::wl_callback,
};

const SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    Refused,
    Expired,
}
type Result<T> = std::result::Result<T, Failure>;

fn now() -> Result<u64> {
    let time = clock_gettime_dynamic(DynamicClockId::Boottime).map_err(|_| Failure::Refused)?;
    let seconds = u64::try_from(time.tv_sec).map_err(|_| Failure::Refused)?;
    let nanos = u64::try_from(time.tv_nsec).map_err(|_| Failure::Refused)?;
    if nanos >= SECOND {
        return Err(Failure::Refused);
    }
    seconds
        .checked_mul(SECOND)
        .and_then(|value| value.checked_add(nanos))
        .ok_or(Failure::Refused)
}

struct Budget {
    last: u64,
    deadline: u64,
}
impl Budget {
    fn new(start: u64) -> Result<Self> {
        Ok(Self {
            last: start,
            deadline: start.checked_add(SECOND).ok_or(Failure::Refused)?,
        })
    }
    fn at(&mut self, time: u64) -> Result<()> {
        if time < self.last {
            return Err(Failure::Refused);
        }
        self.last = time;
        if time >= self.deadline {
            return Err(Failure::Expired);
        }
        Ok(())
    }
    fn check(&mut self) -> Result<()> {
        self.at(now()?)
    }
}

#[derive(Default)]
struct Observation {
    done: bool,
    refused: bool,
}
impl Dispatch<wl_callback::WlCallback, ()> for Observation {
    fn event(
        state: &mut Self,
        _: &wl_callback::WlCallback,
        event: wl_callback::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        if state.done || !matches!(event, wl_callback::Event::Done { .. }) {
            state.refused = true;
        }
        state.done = true;
    }
}

fn retryable(error: WaylandError) -> Result<()> {
    match error {
        WaylandError::Io(error) if error.kind() == ErrorKind::WouldBlock => Ok(()),
        _ => Err(Failure::Refused),
    }
}

fn drive(stream: UnixStream, budget: &mut Budget) -> Result<()> {
    budget.check()?;
    let original = fstat(&stream).map_err(|_| Failure::Refused)?;
    let connection = Connection::from_socket(stream).map_err(|_| Failure::Refused)?;
    let adopted = fstat(connection.as_fd()).map_err(|_| Failure::Refused)?;
    if (original.st_dev, original.st_ino) != (adopted.st_dev, adopted.st_ino) {
        return Err(Failure::Refused);
    }
    let mut queue = connection.new_event_queue::<Observation>();
    let mut observation = Observation::default();
    // A single public sync request; no registry, surface, buffer or application data.
    let _callback = connection.display().sync(&queue.handle(), ());
    loop {
        budget.check()?;
        if let Err(error) = connection.flush() {
            retryable(error)?;
        }
        // This library drains pending events, not a proven per-call time budget.
        // The isolated executable has resource limits and an independent parent.
        let count = queue
            .dispatch_pending(&mut observation)
            .map_err(|_| Failure::Refused)?;
        budget.check()?;
        if observation.refused || count > 1 {
            return Err(Failure::Refused);
        }
        if observation.done {
            return Ok(());
        }
        if let Some(guard) = connection.prepare_read() {
            let fd = guard.connection_fd();
            let mut fds = [PollFd::new(&fd, PollFlags::IN)];
            match poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 10_000_000,
                }),
            ) {
                Err(Errno::INTR) | Ok(0) => (),
                Err(_) => return Err(Failure::Refused),
                Ok(_) => {
                    budget.check()?;
                    match guard.read() {
                        Ok(count) if count <= 8 => (),
                        Ok(_) => return Err(Failure::Refused),
                        Err(error) => retryable(error)?,
                    }
                }
            }
        }
    }
}

fn limits() -> Result<()> {
    for (resource, cap) in [
        (Resource::Core, 0),
        (Resource::As, 256 * 1024 * 1024),
        (Resource::Cpu, 2),
        (Resource::Nofile, 64),
    ] {
        let previous = getrlimit(resource);
        let value = previous
            .current
            .unwrap_or(cap)
            .min(previous.maximum.unwrap_or(cap))
            .min(cap);
        setrlimit(
            resource,
            Rlimit {
                current: Some(value),
                maximum: Some(value),
            },
        )
        .map_err(|_| Failure::Refused)?;
    }
    Ok(())
}

fn supplied_stream() -> Result<UnixStream> {
    if getuid().is_root()
        || std::env::args_os().take(2).count() != 1
        || std::env::vars_os().next().is_some()
        || std::env::current_dir().map_err(|_| Failure::Refused)? != std::path::Path::new("/")
    {
        return Err(Failure::Refused);
    }
    for fd in [std::io::stdout().as_fd(), std::io::stderr().as_fd()] {
        let info = fstat(fd).map_err(|_| Failure::Refused)?;
        if FileType::from_raw_mode(info.st_mode) != FileType::CharacterDevice
            || info.st_rdev != makedev(1, 3)
        {
            return Err(Failure::Refused);
        }
    }
    let stdin = std::io::stdin();
    let fd = stdin.as_fd();
    if sockopt::socket_domain(fd).map_err(|_| Failure::Refused)? != AddressFamily::UNIX
        || sockopt::socket_type(fd).map_err(|_| Failure::Refused)? != SocketType::STREAM
        || !fcntl_getfl(fd)
            .map_err(|_| Failure::Refused)?
            .contains(OFlags::NONBLOCK)
    {
        return Err(Failure::Refused);
    }
    getpeername(fd).map_err(|_| Failure::Refused)?;
    let owned = fcntl_dupfd_cloexec(fd, 3).map_err(|_| Failure::Refused)?;
    let null = open(
        c"/dev/null",
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Failure::Refused)?;
    rustix::stdio::dup2_stdin(null).map_err(|_| Failure::Refused)?;
    Ok(UnixStream::from(owned))
}

fn run() -> Result<()> {
    let mut budget = Budget::new(now()?)?;
    limits()?;
    drive(supplied_stream()?, &mut budget)
}

fn main() -> ExitCode {
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(Failure::Expired)) => ExitCode::from(72),
        _ => ExitCode::from(71),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_budget_is_not_extended_by_progress() {
        let mut budget = Budget::new(10).unwrap();
        assert_eq!(budget.at(11), Ok(()));
        assert_eq!(budget.at(SECOND + 9), Ok(()));
        assert_eq!(budget.at(SECOND + 10), Err(Failure::Expired));
        assert_eq!(Budget::new(u64::MAX).err(), Some(Failure::Refused));
    }

    #[test]
    fn regressing_clock_and_non_backpressure_errors_refuse() {
        assert_eq!(Budget::new(10).unwrap().at(9), Err(Failure::Refused));
        assert_eq!(
            retryable(WaylandError::Io(ErrorKind::WouldBlock.into())),
            Ok(())
        );
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::UnexpectedEof,
            ErrorKind::InvalidData,
        ] {
            assert_eq!(
                retryable(WaylandError::Io(kind.into())),
                Err(Failure::Refused)
            );
        }
    }
}
