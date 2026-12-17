//! One fixed historical category; no private data, handles or current authority.
use super::{CLAIMED, GuiPeerErrorV1, Parent, Result, entry_context, require_null};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{Mode, OFlags, open},
    io::{Errno, fcntl_dupfd_cloexec},
    net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, UCred, recvmsg},
};
use std::time::{Duration, Instant};
use std::{io::IoSliceMut, mem::MaybeUninit, sync::atomic::Ordering};

const LIMIT: Duration = Duration::from_secs(2);

/// Historical feedback supplied by an independently admitted parent after cleanup.
/// No variant attests delivery, cleanup, an unseen attempt or permission to retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoricalClosureNoticeV1 {
    /// No confirmed outcome is available.
    Unconfirmed,
    /// One observed send was refused; other attempts may differ.
    Refused,
    /// One observed send was locally queued, not necessarily delivered.
    LocallyQueued,
    /// An unsupported operation was observed; other outcomes are unknown.
    Unsupported,
}

impl HistoricalClosureNoticeV1 {
    /// Fixed versioned packet for a separately admitted inert presenter only.
    #[must_use]
    pub const fn packet(self) -> [u8; 8] {
        let category = match self {
            Self::Unconfirmed => 0,
            Self::Refused => 1,
            Self::LocallyQueued => 2,
            Self::Unsupported => 3,
        };
        [b'W', b'B', b'G', b'N', 1, category, 0, 0]
    }

    fn parse(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [b'W', b'B', b'G', b'N', 1, 0, 0, 0] => Ok(Self::Unconfirmed),
            [b'W', b'B', b'G', b'N', 1, 1, 0, 0] => Ok(Self::Refused),
            [b'W', b'B', b'G', b'N', 1, 2, 0, 0] => Ok(Self::LocallyQueued),
            [b'W', b'B', b'G', b'N', 1, 3, 0, 0] => Ok(Self::Unsupported),
            _ => Err(GuiPeerErrorV1),
        }
    }

    /// Static text only; never reflects caller-controlled text or identifiers.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::Unconfirmed => {
                "The connection closed without a confirmed outcome for your attempts. Reconnect and check before retrying."
            }
            Self::Refused => {
                "A send was refused before the connection closed. Other attempts may have a different outcome. Reconnect and check before retrying."
            }
            Self::LocallyQueued => {
                "A send was queued locally before the connection closed. Other attempts and current delivery status are unknown. Reconnect and check before retrying."
            }
            Self::Unsupported => {
                "An operation was unsupported before the connection closed. The outcome of other attempts is unknown. Reconnect and check before retrying."
            }
        }
    }
}

struct Input {
    parent: Parent,
    socket: OwnedFd,
    began: Instant,
}
impl Input {
    fn check(&self) -> Result<()> {
        self.parent.check()?;
        if self.began.elapsed() >= LIMIT {
            return Err(GuiPeerErrorV1);
        }
        Ok(())
    }
}

/// One-shot input for a dedicated no-argument, single-threaded presenter entry.
/// Shares the encrypted peer's exact entry/environment/credential checks, but
/// creates no TLS identity, storage, account or request owner. Success or refusal
/// disposes every input handle. A successful fixed notice may outlive its parent.
pub struct LinuxClosureNoticeInputV1(Option<Input>);

impl LinuxClosureNoticeInputV1 {
    /// Claim the dedicated stdin socket before GTK, threads or other descriptors.
    /// Caller independently authorizes the executable and selected desktop.
    /// # Errors
    /// Refuses repeated entry, surplus descriptors, wrong environment/context or
    /// parent credentials; no fallback category is fabricated on invalid input.
    pub fn from_inherited_trusted_desktop() -> Result<(Self, crate::TrustedDesktopWaylandV1)> {
        if CLAIMED.swap(true, Ordering::SeqCst) {
            return Err(GuiPeerErrorV1);
        }
        let desktop = crate::TrustedDesktopWaylandV1::from_renderer_environment()
            .map_err(|_| GuiPeerErrorV1)?;
        entry_context()?;
        let began = Instant::now();
        let stdin = std::io::stdin();
        let parent = Parent::capture(stdin.as_fd())?;
        let socket = fcntl_dupfd_cloexec(stdin.as_fd(), 3).map_err(|_| GuiPeerErrorV1)?;
        let null = open(
            c"/dev/null",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| GuiPeerErrorV1)?;
        require_null(&null)?;
        rustix::stdio::dup2_stdin(&null).map_err(|_| GuiPeerErrorV1)?;
        let input = Input {
            parent,
            socket,
            began,
        };
        input.check()?;
        Ok((Self(Some(input)), desktop))
    }

    /// Read at most one eight-byte packet with exact kernel parent credentials.
    /// No descriptor rights are admitted. `None` means pending within the original
    /// two-second bound; callers must continue polling or drop the input.
    /// # Errors
    /// Invalid input, parent loss, deadline or any call after a terminal result.
    pub fn poll_once(&mut self) -> Result<Option<HistoricalClosureNoticeV1>> {
        let input = self.0.take().ok_or(GuiPeerErrorV1)?;
        input.check()?;
        let result = receive(input.socket.as_fd(), input.parent.expected)?;
        input.check()?;
        if result.is_none() {
            self.0 = Some(input);
        }
        Ok(result)
    }
}

fn receive(socket: BorrowedFd<'_>, expected: UCred) -> Result<Option<HistoricalClosureNoticeV1>> {
    let mut bytes = [0; 8];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmCredentials(1), ScmRights(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let received = match recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut ancillary,
        RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
    ) {
        Ok(value) => value,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(None),
        Err(_) => return Err(GuiPeerErrorV1),
    };
    let mut valid = received.bytes == bytes.len()
        && !received
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut credentials = false;
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(actual) => {
                valid &= !credentials && actual == expected;
                credentials = true;
            }
            RecvAncillaryMessage::ScmRights(rights) => {
                valid = false;
                for fd in rights {
                    drop(fd);
                }
            }
            _ => valid = false,
        }
    }
    if !valid || !credentials {
        return Err(GuiPeerErrorV1);
    }
    HistoricalClosureNoticeV1::parse(&bytes).map(Some)
}

#[cfg(test)]
mod tests {
    use super::super::send_reply;
    use super::*;
    use rustix::{
        net::{AddressFamily, SendAncillaryBuffer, SendFlags, SocketType, sendmsg, sockopt},
        process::{getgid, getpid, getppid, getuid},
    };
    use std::io::IoSlice;
    use std::vec;

    #[test]
    fn received_descriptor_is_refused_and_closed() {
        use rustix::net::{SendAncillaryMessage, SocketFlags, socketpair};
        let pair = || {
            socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .unwrap()
        };
        let (sender, receiver) = pair();
        let (right, probe) = pair();
        sockopt::set_socket_passcred(&receiver, true).unwrap();
        let packet = HistoricalClosureNoticeV1::Refused.packet();
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut ancillary = SendAncillaryBuffer::new(&mut space);
        let rights = [right.as_fd()];
        assert!(ancillary.push(SendAncillaryMessage::ScmRights(&rights)));
        assert_eq!(
            sendmsg(
                sender.as_fd(),
                &[IoSlice::new(&packet)],
                &mut ancillary,
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL
            )
            .unwrap(),
            packet.len()
        );
        drop(right);
        let expected = UCred {
            pid: getpid(),
            uid: getuid(),
            gid: getgid(),
        };
        assert!(receive(receiver.as_fd(), expected).is_err());
        // EOF proves the receiver did not retain the transferred endpoint.
        assert_eq!(rustix::io::read(&probe, &mut [0; 1]).unwrap(), 0);
    }

    #[test]
    fn fixed_notice_grammar_refuses_extensions_and_unknown_categories() {
        for value in [
            HistoricalClosureNoticeV1::Unconfirmed,
            HistoricalClosureNoticeV1::Refused,
            HistoricalClosureNoticeV1::LocallyQueued,
            HistoricalClosureNoticeV1::Unsupported,
        ] {
            let packet = value.packet();
            assert_eq!(HistoricalClosureNoticeV1::parse(&packet), Ok(value));
            for length in 0..packet.len() {
                assert!(HistoricalClosureNoticeV1::parse(&packet[..length]).is_err());
            }
            let mut extended = packet.to_vec();
            extended.push(0);
            assert!(HistoricalClosureNoticeV1::parse(&extended).is_err());
            for index in 0..packet.len() {
                let mut changed = packet;
                changed[index] = 255;
                assert!(HistoricalClosureNoticeV1::parse(&changed).is_err());
            }
        }
    }

    #[test]
    fn actual_socket_requires_exact_credentialed_packet_and_refuses_truncation() {
        use rustix::net::{SocketFlags, socketpair};
        for (packet, wrong) in [
            (HistoricalClosureNoticeV1::Refused.packet().to_vec(), false),
            (HistoricalClosureNoticeV1::Refused.packet().to_vec(), true),
            (vec![0; 9], false),
            (vec![0; 7], false),
        ] {
            let (sender, receiver) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .unwrap();
            sockopt::set_socket_passcred(&receiver, true).unwrap();
            let expected = UCred {
                pid: if wrong { getppid().unwrap() } else { getpid() },
                uid: getuid(),
                gid: getgid(),
            };
            assert_eq!(receive(receiver.as_fd(), expected), Ok(None));
            assert!(send_reply(sender.as_fd(), &packet).unwrap());
            let result = receive(receiver.as_fd(), expected);
            if wrong || packet.len() != 8 {
                assert!(result.is_err());
            } else {
                assert_eq!(result, Ok(Some(HistoricalClosureNoticeV1::Refused)));
            }
        }
    }
}
