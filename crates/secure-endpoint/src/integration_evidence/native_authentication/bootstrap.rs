//! Public certificate/bootstrap metadata only; never a credential transport.
use super::{
    Binding, REFUSED, Result, array,
    channel::{LinuxPipeDescriptorsV1, TlsPublicIdentityV1},
    checked, take,
};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{FileType, Mode, OFlags, fcntl_getfl, fstat, makedev, open},
    io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketType, UCred, recvmsg, sendmsg,
        sockopt,
    },
    pipe::{PipeFlags, pipe_with},
    process::{
        Pid, PidfdFlags, Signal, getegid, geteuid, getgid, getpid, getppid, getuid,
        parent_process_death_signal, pidfd_open, set_parent_process_death_signal,
    },
};
use std::{
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, Ordering},
};
const DOMAIN: &[u8] = b"org.wobbegong.authentication.public-bootstrap.v1";
const MAX: usize = DOMAIN.len() + 1 + 112 + 4 + 8192;
static CLAIMED: AtomicBool = AtomicBool::new(false);

pub(super) fn packet(role: u8, binding: &Binding, public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    if !matches!(role, 1 | 2) || !binding.valid() {
        return Err(REFUSED);
    }
    let mut bytes = Vec::with_capacity(MAX);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(role);
    bytes.extend_from_slice(&binding.attempt);
    bytes.extend_from_slice(&binding.challenge);
    bytes.extend_from_slice(&binding.digest);
    for n in [
        binding.start,
        binding.deadline,
        binding.time_namespace.0,
        binding.time_namespace.1,
    ] {
        bytes.extend_from_slice(&n.to_be_bytes());
    }
    for cert in [public.root_der(), public.leaf_der()] {
        if !(1..=4096).contains(&cert.len()) {
            return Err(REFUSED);
        }
        bytes.extend_from_slice(&checked(u16::try_from(cert.len()))?.to_be_bytes());
        bytes.extend_from_slice(cert);
    }
    Ok(bytes)
}
pub(super) fn parse(bytes: &[u8], role: u8) -> Result<(Binding, TlsPublicIdentityV1)> {
    if bytes.len() > MAX || !matches!(role, 1 | 2) {
        return Err(REFUSED);
    }
    let mut rest = bytes.strip_prefix(DOMAIN).ok_or(REFUSED)?;
    if take(&mut rest, 1)? != [role] {
        return Err(REFUSED);
    }
    let binding = Binding {
        attempt: array(&mut rest)?,
        challenge: array(&mut rest)?,
        digest: array(&mut rest)?,
        start: u64::from_be_bytes(array(&mut rest)?),
        deadline: u64::from_be_bytes(array(&mut rest)?),
        time_namespace: (
            u64::from_be_bytes(array(&mut rest)?),
            u64::from_be_bytes(array(&mut rest)?),
        ),
    };
    let mut cert = || {
        let n = usize::from(u16::from_be_bytes(array(&mut rest)?));
        if !(1..=4096).contains(&n) {
            return Err(REFUSED);
        }
        take(&mut rest, n)
    };
    let public = checked(TlsPublicIdentityV1::new(cert()?, cert()?))?;
    if !rest.is_empty() || !binding.valid() {
        return Err(REFUSED);
    }
    Ok((binding, public))
}
pub(super) fn send(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Result<bool> {
    send_bounded(socket, bytes, fds, MAX, 4)
}
// Named prompt wrappers keep the worker's exact public limits unchanged.
#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) fn send_prompt(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<bool> {
    send_bounded(socket, bytes, fds, MAX + 64, 6)
}
// A distinct opt-in host profile carries exactly three already admitted public
// executables. Worker/prompt descriptor acceptance remains exactly four/six.
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(super) fn send_host(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
) -> Result<bool> {
    send_bounded(socket, bytes, fds, MAX + 64, 7)
}
fn send_bounded(
    socket: BorrowedFd<'_>,
    bytes: &[u8],
    fds: &[BorrowedFd<'_>],
    limit: usize,
    rights: usize,
) -> Result<bool> {
    if bytes.len() > limit || !(fds.is_empty() || fds.len() == rights) {
        return Err(REFUSED);
    }
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(7))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(REFUSED);
    }
    match sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
    ) {
        Ok(n) if n == bytes.len() => Ok(true),
        Err(Errno::AGAIN | Errno::INTR) => Ok(false),
        _ => Err(REFUSED),
    }
}
pub(super) fn receive(
    socket: BorrowedFd<'_>,
    expected: UCred,
    rights: usize,
) -> Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    if !matches!(rights, 0 | 4) {
        return Err(REFUSED);
    }
    receive_bounded(socket, expected, rights, MAX)
}
#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) fn receive_prompt(
    socket: BorrowedFd<'_>,
    expected: UCred,
    rights: usize,
) -> Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    if !matches!(rights, 0 | 6) {
        return Err(REFUSED);
    }
    receive_bounded(socket, expected, rights, MAX + 64)
}
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(super) fn receive_host(
    socket: BorrowedFd<'_>,
    expected: UCred,
    rights: usize,
) -> Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    if !matches!(rights, 0 | 7) {
        return Err(REFUSED);
    }
    receive_bounded(socket, expected, rights, MAX + 64)
}
fn receive_bounded(
    socket: BorrowedFd<'_>,
    expected: UCred,
    rights: usize,
    limit: usize,
) -> Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut bytes = [0; MAX + 64];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(7), ScmCredentials(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let result = match recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut bytes[..limit])],
        &mut ancillary,
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(r) => r,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(None),
        Err(_) => return Err(REFUSED),
    };
    let mut valid = result.bytes > 0
        && !result
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut credentials = false;
    let mut got_rights = false;
    let mut fds = Vec::with_capacity(rights);
    for item in ancillary.drain() {
        match item {
            RecvAncillaryMessage::ScmCredentials(actual) => {
                valid &= !credentials && actual == expected;
                credentials = true;
            }
            RecvAncillaryMessage::ScmRights(received) => {
                valid &= !got_rights && rights != 0;
                got_rights = true;
                for fd in received {
                    if fds.len() < rights {
                        valid &=
                            fcntl_getfd(&fd).is_ok_and(|flags| flags.contains(FdFlags::CLOEXEC));
                        fds.push(fd);
                    } else {
                        valid = false;
                        drop(fd);
                    }
                }
            }
            _ => valid = false,
        }
    }
    if !valid || !credentials || fds.len() != rights || got_rights != (rights != 0) {
        return Err(REFUSED);
    }
    Ok(Some((bytes[..result.bytes].to_vec(), fds)))
}
pub(super) fn pipes() -> Result<(LinuxPipeDescriptorsV1, [OwnedFd; 4])> {
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (ci, wo) = checked(pipe_with(flags))?;
    let (wi, co) = checked(pipe_with(flags))?;
    let (di, wdo) = checked(pipe_with(flags))?;
    let (wdi, d_o) = checked(pipe_with(flags))?;
    Ok((
        checked(LinuxPipeDescriptorsV1::new(ci, co, di, d_o))?,
        [wi, wo, wdi, wdo],
    ))
}

pub(super) struct Parent {
    process: Pid,
    own: UCred,
    expected: UCred,
    pidfd: OwnedFd,
}
impl Parent {
    pub(super) fn check(&self) -> Result<()> {
        if getpid() != self.process
            || getppid() != Some(self.expected.pid)
            || getuid() != self.own.uid
            || geteuid() != self.own.uid
            || getgid() != self.own.gid
            || getegid() != self.own.gid
            || self.own.uid.is_root()
            || checked(parent_process_death_signal())? != Some(Signal::KILL)
        {
            return Err(REFUSED);
        }
        let mut fds = [rustix::event::PollFd::new(
            &self.pidfd,
            rustix::event::PollFlags::IN,
        )];
        if checked(rustix::event::poll(
            &mut fds,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        ))? != 0
        {
            return Err(REFUSED);
        }
        Ok(())
    }
    pub(super) fn expected(&self) -> UCred {
        self.expected
    }
}
fn null(fd: impl AsFd) -> Result<()> {
    let s = checked(fstat(fd))?;
    if FileType::from_raw_mode(s.st_mode) != FileType::CharacterDevice || s.st_rdev != makedev(1, 3)
    {
        return Err(REFUSED);
    }
    Ok(())
}
pub(super) fn claim() -> Result<(Parent, OwnedFd)> {
    claim_profile(false)
}
#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) fn claim_prompt() -> Result<(Parent, OwnedFd)> {
    claim_profile(true)
}
fn claim_profile(desktop: bool) -> Result<(Parent, OwnedFd)> {
    if CLAIMED.swap(true, Ordering::AcqRel)
        || std::env::args_os().take(2).count() != 1
        || (!desktop && std::env::vars_os().next().is_some())
        || checked(std::env::current_dir())? != std::path::Path::new("/")
    {
        return Err(REFUSED);
    }
    if desktop {
        checked(
            wobbegong_secure_client_session::TrustedDesktopWaylandV1::from_renderer_environment(),
        )?;
    }
    null(std::io::stdout())?;
    null(std::io::stderr())?;
    // Drop directory owners before checking the names; only its stale fd may vanish.
    let names = checked(
        checked(std::fs::read_dir("/proc/self/fd"))?
            .take(8)
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>(),
    )?;
    if names.len() >= 8 {
        return Err(REFUSED);
    }
    for name in names {
        let number: u32 = checked(name.to_str().ok_or(REFUSED)?.parse())?;
        if number > 2
            && !std::fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name))
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(REFUSED);
        }
    }
    let stdin = std::io::stdin();
    let fd = stdin.as_fd();
    let expected = UCred {
        pid: getppid().ok_or(REFUSED)?,
        uid: getuid(),
        gid: getgid(),
    };
    if checked(sockopt::socket_domain(fd))? != AddressFamily::UNIX
        || checked(sockopt::socket_type(fd))? != SocketType::SEQPACKET
        || !checked(sockopt::socket_passcred(fd))?
        || !checked(fcntl_getfl(fd))?.contains(OFlags::NONBLOCK)
        || checked(sockopt::socket_peercred(fd))? != expected
    {
        return Err(REFUSED);
    }
    let parent = Parent {
        process: getpid(),
        own: UCred {
            pid: getpid(),
            uid: getuid(),
            gid: getgid(),
        },
        expected,
        pidfd: checked(pidfd_open(expected.pid, PidfdFlags::NONBLOCK))?,
    };
    // Arm before keys/credentials, then close the registration race by checking
    // parentage and pidfd. This also covers a parent dying during blocked PAM.
    checked(set_parent_process_death_signal(Some(Signal::KILL)))?;
    parent.check()?;
    let socket = checked(fcntl_dupfd_cloexec(fd, 3))?;
    let dev_null = checked(open(
        c"/dev/null",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ))?;
    null(&dev_null)?;
    checked(rustix::stdio::dup2_stdin(&dev_null))?;
    parent.check()?;
    Ok((parent, socket))
}
