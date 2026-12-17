//! Public certificate/bootstrap metadata only; never a credential transport.
use super::{
    REFUSED, Result,
    channel::{LinuxPipeDescriptorsV1, TlsPublicIdentityV1},
    checked,
    protocol::{BOOTSTRAP, Binding},
};
use crate::integration_evidence::{cbor::Decoder, encode_bytes, encode_head, encode_unsigned};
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
pub(super) const MAX: usize = 9 * 1024;
static CLAIMED: AtomicBool = AtomicBool::new(false);

pub(super) fn packet(role: u8, binding: &Binding, public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    if !matches!(role, 1 | 2) || !binding.valid() {
        return Err(REFUSED);
    }
    let mut bytes = Vec::with_capacity(MAX);
    encode_head(4, 5, &mut bytes);
    encode_bytes(BOOTSTRAP, &mut bytes);
    encode_unsigned(u64::from(role), &mut bytes);
    binding.encode(&mut bytes);
    encode_bytes(public.root_der(), &mut bytes);
    encode_bytes(public.leaf_der(), &mut bytes);
    if bytes.len() > MAX {
        return Err(REFUSED);
    }
    Ok(bytes)
}
pub(super) fn parse(bytes: &[u8], role: u8) -> Result<(Binding, TlsPublicIdentityV1)> {
    if bytes.len() > MAX || !matches!(role, 1 | 2) {
        return Err(REFUSED);
    }
    let mut d = Decoder::new(bytes);
    if checked(d.head(4))? != 5
        || checked(d.bounded_bytes(BOOTSTRAP.len()))? != BOOTSTRAP
        || checked(d.head(0))? != u64::from(role)
    {
        return Err(REFUSED);
    }
    let binding = Binding::parse(&mut d)?;
    let root = checked(d.bounded_bytes(4096))?;
    let leaf = checked(d.bounded_bytes(4096))?;
    let public = checked(TlsPublicIdentityV1::new(root, leaf))?;
    checked(d.finish())?;
    Ok((binding, public))
}
pub(super) fn send(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>]) -> Result<bool> {
    send_bounded(socket, bytes, fds, MAX, 4)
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
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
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
fn receive_bounded(
    socket: BorrowedFd<'_>,
    expected: UCred,
    rights: usize,
    limit: usize,
) -> Result<Option<(Vec<u8>, Vec<OwnedFd>)>> {
    let mut bytes = [0; MAX];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4), ScmCredentials(1))];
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
    if CLAIMED.swap(true, Ordering::AcqRel)
        || std::env::args_os().take(2).count() != 1
        || checked(std::env::current_dir())? != std::path::Path::new("/")
    {
        return Err(REFUSED);
    }
    checked(wobbegong_secure_client_session::TrustedDesktopWaylandV1::from_renderer_environment())?;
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
    // parentage and pidfd. The actual parent must remain live through completion.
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::net::{SocketFlags, socketpair};

    fn pair(passcred: bool) -> (OwnedFd, OwnedFd, UCred) {
        let (a, b) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&b, passcred).unwrap();
        (
            a,
            b,
            UCred {
                pid: getpid(),
                uid: getuid(),
                gid: getgid(),
            },
        )
    }
    fn raw_send(socket: &OwnedFd, bytes: &[u8], fds: &[BorrowedFd<'_>]) {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            assert!(ancillary.push(SendAncillaryMessage::ScmRights(fds)));
        }
        assert_eq!(
            sendmsg(
                socket,
                &[IoSlice::new(bytes)],
                &mut ancillary,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL
            )
            .unwrap(),
            bytes.len()
        );
    }

    #[test]
    fn public_bootstrap_requires_exact_credentials_rights_and_cloexec() {
        for rights in [0, 4] {
            let (sender, receiver, expected) = pair(true);
            assert!(
                receive(receiver.as_fd(), expected, rights)
                    .unwrap()
                    .is_none()
            );
            let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
            let fds = vec![write.as_fd(); rights];
            assert!(send(sender.as_fd(), b"public metadata", &fds).unwrap());
            drop(fds);
            drop(write);
            let (bytes, descriptors) = receive(receiver.as_fd(), expected, rights)
                .unwrap()
                .unwrap();
            assert_eq!(bytes, b"public metadata");
            assert_eq!(descriptors.len(), rights);
            for fd in &descriptors {
                assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
            }
            drop(descriptors);
            assert_eq!(rustix::io::read(&read, &mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn missing_wrong_credentials_and_truncated_rights_refuse_and_close_every_fd() {
        for (passcred, wrong_pid, count, expected_count) in [
            (false, false, 4, 4),
            (true, true, 4, 4),
            (true, false, 1, 4),
            (true, false, 3, 4),
            (true, false, 5, 4),
            (true, false, 8, 4),
            (true, false, 4, 0),
            (true, false, 0, 4),
        ] {
            let (sender, receiver, mut expected) = pair(passcred);
            if wrong_pid {
                expected.pid = getppid().unwrap();
            }
            let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
            raw_send(&sender, b"public", &vec![write.as_fd(); count]);
            drop(write);
            assert!(receive(receiver.as_fd(), expected, expected_count).is_err());
            // No received writer survives refusal, including kernel-truncated rights.
            assert_eq!(rustix::io::read(&read, &mut [0; 1]).unwrap(), 0);
        }
    }

    #[test]
    fn oversized_empty_and_wrong_public_shape_refuse_without_leaking_rights() {
        let (sender, receiver, expected) = pair(true);
        let (read, write) = pipe_with(PipeFlags::NONBLOCK | PipeFlags::CLOEXEC).unwrap();
        assert!(send(sender.as_fd(), &[0; MAX + 1], &[]).is_err());
        assert!(send(sender.as_fd(), b"public", &[write.as_fd()]).is_err());
        assert!(receive(receiver.as_fd(), expected, 1).is_err());
        assert!(receive(receiver.as_fd(), expected, 0).unwrap().is_none());
        raw_send(&sender, &[0; MAX + 1], &[write.as_fd(); 4]);
        drop(write);
        assert!(receive(receiver.as_fd(), expected, 4).is_err());
        assert_eq!(rustix::io::read(&read, &mut [0; 1]).unwrap(), 0);
        raw_send(&sender, b"", &[]);
        assert!(receive(receiver.as_fd(), expected, 0).is_err());
    }
}
