//! Shared bounded Linux observations; never authentication or unlock authority.
use rustix::{
    fd::OwnedFd,
    fs::{self, Mode, OFlags},
    io::{Errno, FdFlags, fcntl_getfd},
    net::{
        self, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SocketType, UCred, sockopt,
    },
    time::{DynamicClockId, Timespec, clock_gettime_dynamic},
};
use std::{
    ffi::CStr,
    fmt,
    fs::File,
    io::{IoSliceMut, Read},
    mem::MaybeUninit,
    time::{Duration, Instant},
};
/// Uniform, content-free refusal, including cooldown, contention and I/O failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeAuthenticationAttemptErrorV1;
impl fmt::Display for NativeAuthenticationAttemptErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("authentication attempt unavailable")
    }
}
impl std::error::Error for NativeAuthenticationAttemptErrorV1 {}
pub(super) type Result<T> = std::result::Result<T, NativeAuthenticationAttemptErrorV1>;
pub(super) const REFUSED: NativeAuthenticationAttemptErrorV1 = NativeAuthenticationAttemptErrorV1;
pub(super) fn checked<T, E>(value: std::result::Result<T, E>) -> Result<T> {
    value.map_err(|_| REFUSED)
}

pub(super) const SECOND: u64 = 1_000_000_000;

pub(super) const PROC_LIMIT: u64 = 16 * 1024;
pub(super) const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
pub(super) struct Namespace {
    pub(super) _fd: OwnedFd,
    pub(super) identity: (u64, u64),
}
impl Namespace {
    pub(super) fn open(path: &std::ffi::CStr) -> Result<Self> {
        let fd = checked(fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ))?;
        if checked(fs::fstatfs(&fd))?.f_type != 0x6e73_6673 {
            return Err(REFUSED);
        }
        let info = checked(fs::fstat(&fd))?;
        Ok(Self {
            _fd: fd,
            identity: (info.st_dev, info.st_ino),
        })
    }
}
pub(super) fn nanos(value: Timespec) -> Result<u64> {
    let seconds = checked(u64::try_from(value.tv_sec))?;
    let part = checked(u64::try_from(value.tv_nsec))?;
    if part >= SECOND {
        return Err(REFUSED);
    }
    seconds
        .checked_mul(SECOND)
        .and_then(|s| s.checked_add(part))
        .ok_or(REFUSED)
}
pub(super) fn boottime() -> Result<u64> {
    nanos(checked(clock_gettime_dynamic(DynamicClockId::Boottime))?)
}

pub(super) struct Deadline {
    pub(super) original: Instant,
    pub(super) start: u64,
    pub(super) end: u64,
}
impl Deadline {
    pub(super) fn new(original: Instant) -> Result<Self> {
        // Sample BOOTTIME first: delay/suspend while translating the earlier
        // caller deadline may only shorten, never renew, this operation's budget.
        let start = boottime()?;
        let remaining = original
            .checked_duration_since(Instant::now())
            .ok_or(REFUSED)?
            .min(Duration::from_secs(5));
        let nanos = checked(u64::try_from(remaining.as_nanos()))?;
        let deadline = Self {
            original,
            start,
            end: start.checked_add(nanos).ok_or(REFUSED)?,
        };
        deadline.check()?;
        Ok(deadline)
    }
    pub(super) fn check(&self) -> Result<()> {
        let now = boottime()?;
        if Instant::now() >= self.original || now < self.start || now >= self.end {
            return Err(REFUSED);
        }
        Ok(())
    }
}

pub(super) fn uid_valid(uid: u32) -> bool {
    // Conservatively exclude the common unmapped/overflow identity as well.
    !matches!(uid, 0 | 65534 | u32::MAX)
}
pub(super) fn socket_check(socket: &OwnedFd, expected: UCred) -> Result<()> {
    if checked(sockopt::socket_domain(socket))? != AddressFamily::UNIX
        || checked(sockopt::socket_type(socket))? != SocketType::SEQPACKET
        || checked(sockopt::socket_acceptconn(socket))?
        || checked(sockopt::socket_peercred(socket))? != expected
        || !checked(sockopt::socket_passcred(socket))?
        || !checked(fcntl_getfd(socket))?.contains(FdFlags::CLOEXEC)
        || !checked(fs::fcntl_getfl(socket))?.contains(OFlags::NONBLOCK)
    {
        return Err(REFUSED);
    }
    checked(net::getpeername(socket))?;
    Ok(())
}
#[cfg(feature = "native-linux-authentication-attempt-evidence")]
pub(super) fn namespace(root: &File, path: &CStr) -> Result<(u64, u64)> {
    // The proc directory is already pinned. Following these kernel ns links is
    // intentional; normal proc files below are opened NOFOLLOW.
    let fd = checked(fs::openat(root, path, READ, Mode::empty()))?;
    if checked(fs::fstatfs(&fd))?.f_type != 0x6e73_6673 {
        return Err(REFUSED);
    }
    let info = checked(fs::fstat(&fd))?;
    Ok((info.st_dev, info.st_ino))
}
pub(super) fn proc_file(root: &File, path: &CStr) -> Result<Vec<u8>> {
    let fd = checked(fs::openat(
        root,
        path,
        READ | OFlags::NOFOLLOW,
        Mode::empty(),
    ))?;
    if checked(fs::fstatfs(&fd))?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(REFUSED);
    }
    let mut bytes = Vec::new();
    checked(File::from(fd).take(PROC_LIMIT + 1).read_to_end(&mut bytes))?;
    if bytes.len() as u64 > PROC_LIMIT {
        return Err(REFUSED);
    }
    Ok(bytes)
}
pub(super) fn numbers<const N: usize>(value: &str) -> Result<[u32; N]> {
    let mut fields = value.split_ascii_whitespace();
    let mut out = [0; N];
    for number in &mut out {
        let text = fields.next().ok_or(REFUSED)?;
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(REFUSED);
        }
        *number = checked(text.parse())?;
    }
    if fields.next().is_some() {
        return Err(REFUSED);
    }
    Ok(out)
}
pub(super) fn status(bytes: &[u8], expected: UCred) -> Result<()> {
    status_task(
        bytes,
        expected,
        expected.pid.as_raw_nonzero().get().unsigned_abs(),
    )
}
pub(super) fn status_task(bytes: &[u8], expected: UCred, tid: u32) -> Result<()> {
    if bytes.len() as u64 > PROC_LIMIT {
        return Err(REFUSED);
    }
    let text = checked(std::str::from_utf8(bytes))?;
    let pid = expected.pid.as_raw_nonzero().get().unsigned_abs();
    let names = ["Pid", "Tgid", "NSpid", "Uid", "Gid", "TracerPid"];
    let mut found = [false; 6];
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let Some(index) = names.iter().position(|field| *field == name) else {
            continue;
        };
        if found[index] {
            return Err(REFUSED);
        }
        found[index] = true;
        let valid = match index {
            0 | 2 => numbers::<1>(value)? == [tid],
            1 => numbers::<1>(value)? == [pid],
            3 => numbers::<4>(value)? == [expected.uid.as_raw(); 4],
            4 => numbers::<4>(value)? == [expected.gid.as_raw(); 4],
            5 => numbers::<1>(value)? == [0],
            _ => false,
        };
        if !valid {
            return Err(REFUSED);
        }
    }
    if found != [true; 6] {
        return Err(REFUSED);
    }
    Ok(())
}

pub(super) enum ReadState {
    Pending,
    Packet(usize),
    Eof,
}
#[cfg(feature = "native-linux-authentication-attempt-evidence")]
pub(super) fn receive_bounded(
    socket: &OwnedFd,
    expected: UCred,
    bytes: &mut [u8],
) -> Result<Option<usize>> {
    match receive_record(socket, expected, bytes)? {
        ReadState::Pending => Ok(None),
        ReadState::Packet(n) => Ok(Some(n)),
        ReadState::Eof => Err(REFUSED),
    }
}
pub(super) fn receive_record(
    socket: &OwnedFd,
    expected: UCred,
    bytes: &mut [u8],
) -> Result<ReadState> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let result = match net::recvmsg(
        socket,
        &mut [IoSliceMut::new(bytes)],
        &mut ancillary,
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(value) => value,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(ReadState::Pending),
        Err(_) => return Err(REFUSED),
    };
    let mut valid = result.bytes > 0
        && result.bytes <= bytes.len()
        && !result
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut credential = false;
    let mut ancillary_present = false;
    for item in ancillary.drain() {
        ancillary_present = true;
        match item {
            RecvAncillaryMessage::ScmCredentials(actual) => {
                valid &= !credential && actual == expected;
                credential = true;
            }
            RecvAncillaryMessage::ScmRights(fds) => {
                valid = false;
                for fd in fds {
                    drop(fd);
                }
            }
            _ => valid = false,
        }
    }
    // Linux may echo the requested CMSG_CLOEXEC bit even on an empty EOF.
    // No other return flags or ancillary data are accepted as EOF. The client
    // also requires RDHUP and its prior correlated encrypted debit reply.
    if result.bytes == 0
        && result.flags.bits() & !RecvFlags::CMSG_CLOEXEC.bits() == 0
        && !ancillary_present
    {
        return Ok(ReadState::Eof);
    }
    if !valid || !credential {
        return Err(REFUSED);
    }
    Ok(ReadState::Packet(result.bytes))
}
