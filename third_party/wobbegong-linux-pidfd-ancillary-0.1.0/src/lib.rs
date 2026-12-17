#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(missing_docs)]

//! A narrow Linux-only ownership boundary for kernel-attached sender
//! credentials and pidfds on `SOCK_SEQPACKET` sockets.
//!
//! This crate performs no authorization. It returns only kernel-attached
//! identity material for a caller to join to its own fixed authorization
//! evidence. The public API is safe and exposes no raw descriptor constructor.

#[cfg(not(target_os = "linux"))]
compile_error!("wobbegong-linux-pidfd-ancillary supports Linux only");

use std::fmt;
use std::num::NonZeroI32;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

mod sys;

/// A fixed, redacted failure category.
///
/// No variant carries payload bytes, identities, paths, descriptor numbers, or
/// operating-system error values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum AncillaryError {
    /// The platform does not implement a required socket option or operation.
    UnsupportedKernel,
    /// The supplied descriptor is not a suitable Unix `SOCK_SEQPACKET` socket.
    InvalidSocket,
    /// A nonblocking receive has no packet available.
    WouldBlock,
    /// The caller supplied an empty payload buffer.
    EmptyPayloadBuffer,
    /// The packet payload did not fit in the supplied buffer.
    PayloadTruncated,
    /// The kernel reported truncated ancillary data.
    ControlTruncated,
    /// Ancillary framing, sizing, alignment, or trailing data was malformed.
    MalformedControl,
    /// An unrecognized ancillary level or type was present.
    UnknownControl,
    /// At least one forbidden `SCM_RIGHTS` message was present.
    RightsForbidden,
    /// No kernel credentials message was present.
    MissingCredentials,
    /// More than one kernel credentials message was present.
    DuplicateCredentials,
    /// No per-message kernel pidfd was present.
    MissingPidfd,
    /// More than one per-message kernel pidfd item was present.
    DuplicatePidfd,
    /// The kernel returned a negated pidfd allocation error.
    PidfdUnavailable,
    /// Kernel credentials contained a zero or negative PID.
    InvalidCredentials,
    /// A received or returned descriptor was not close-on-exec.
    NotCloexec,
    /// Another redacted operating-system I/O failure occurred.
    Io,
}

impl AncillaryError {
    const fn label(self) -> &'static str {
        match self {
            Self::UnsupportedKernel => "unsupported kernel operation",
            Self::InvalidSocket => "invalid socket",
            Self::WouldBlock => "receive would block",
            Self::EmptyPayloadBuffer => "empty payload buffer",
            Self::PayloadTruncated => "payload truncated",
            Self::ControlTruncated => "control data truncated",
            Self::MalformedControl => "malformed control data",
            Self::UnknownControl => "unknown control data",
            Self::RightsForbidden => "descriptor rights forbidden",
            Self::MissingCredentials => "credentials missing",
            Self::DuplicateCredentials => "credentials duplicated",
            Self::MissingPidfd => "pidfd missing",
            Self::DuplicatePidfd => "pidfd duplicated",
            Self::PidfdUnavailable => "pidfd unavailable",
            Self::InvalidCredentials => "credentials invalid",
            Self::NotCloexec => "descriptor not close-on-exec",
            Self::Io => "ancillary I/O failure",
        }
    }
}

impl fmt::Display for AncillaryError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

impl std::error::Error for AncillaryError {}

/// A configured, move-only owner of a Linux Unix `SOCK_SEQPACKET` receiver.
///
/// Construction succeeds only after `SO_PASSCRED` and `SO_PASSPIDFD` are set
/// and read back. The owned socket must already be close-on-exec.
pub struct ConfiguredSeqpacketReceiver {
    socket: OwnedFd,
}

impl ConfiguredSeqpacketReceiver {
    /// Takes ownership of a socket and enables the two required kernel sender
    /// identity attachments. Any failure closes the supplied descriptor.
    ///
    /// # Errors
    ///
    /// Returns a fixed [`AncillaryError`] when the descriptor is not a
    /// close-on-exec Unix `SOCK_SEQPACKET` socket, a required kernel option is
    /// unavailable or cannot be read back, or another I/O operation fails.
    pub fn configure(socket: OwnedFd) -> Result<Self, AncillaryError> {
        Ok(Self {
            socket: sys::configure_receiver(socket)?,
        })
    }

    /// Receives one packet with kernel-attached credentials and a pidfd.
    ///
    /// The call uses `MSG_CMSG_CLOEXEC`. Every safely reachable descriptor in
    /// recognized ancillary messages is owned immediately and closed on every
    /// refusal path. `WouldBlock` is non-authoritative and may be retried.
    ///
    /// # Errors
    ///
    /// Returns a fixed [`AncillaryError`] for unavailable input, syscall
    /// failure, truncation, malformed or unexpected control data, missing or
    /// duplicate required items, invalid credentials, or a descriptor that is
    /// not close-on-exec.
    pub fn recv_sender_packet(
        &mut self,
        payload: &mut [u8],
    ) -> Result<ReceivedSenderPacket, AncillaryError> {
        if payload.is_empty() {
            return Err(AncillaryError::EmptyPayloadBuffer);
        }
        sys::recv_sender_packet(&self.socket, payload)
    }
}

impl fmt::Debug for ConfiguredSeqpacketReceiver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ConfiguredSeqpacketReceiver { .. }")
    }
}

/// Positive kernel sender credentials from exactly one `SCM_CREDENTIALS` item.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct KernelSenderCredentials {
    pid: NonZeroI32,
    uid: u32,
    gid: u32,
}

impl KernelSenderCredentials {
    /// Returns the positive PID supplied by the kernel.
    #[must_use]
    pub const fn pid(self) -> NonZeroI32 {
        self.pid
    }

    /// Returns the raw kernel UID value.
    #[must_use]
    pub const fn uid(self) -> u32 {
        self.uid
    }

    /// Returns the raw kernel GID value.
    #[must_use]
    pub const fn gid(self) -> u32 {
        self.gid
    }
}

impl fmt::Debug for KernelSenderCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KernelSenderCredentials { .. }")
    }
}

/// A move-only, close-on-exec pidfd attached to one received message.
pub struct KernelSenderPidfd {
    descriptor: OwnedFd,
}

impl AsFd for KernelSenderPidfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

impl fmt::Debug for KernelSenderPidfd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("KernelSenderPidfd { .. }")
    }
}

/// A move-only, close-on-exec connection peer pidfd.
///
/// This identifies only the connected peer. It is distinct from the
/// per-message [`KernelSenderPidfd`] and does not authenticate a forwarded
/// message sender.
pub struct PeerPidfd {
    descriptor: OwnedFd,
}

impl AsFd for PeerPidfd {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.descriptor.as_fd()
    }
}

impl fmt::Debug for PeerPidfd {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PeerPidfd { .. }")
    }
}

/// Non-authoritative flags returned by `recvmsg` after refusal flags are
/// checked.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReturnFlags(i32);

impl ReturnFlags {
    /// Returns the platform flag bits for diagnostics only.
    #[must_use]
    pub const fn bits(self) -> i32 {
        self.0
    }
}

impl fmt::Debug for ReturnFlags {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ReturnFlags { .. }")
    }
}

/// One completely validated sender packet.
pub struct ReceivedSenderPacket {
    payload_len: usize,
    credentials: KernelSenderCredentials,
    sender_pidfd: KernelSenderPidfd,
    return_flags: ReturnFlags,
}

impl ReceivedSenderPacket {
    /// Returns the initialized prefix length in the caller's payload buffer.
    #[must_use]
    pub const fn payload_len(&self) -> usize {
        self.payload_len
    }

    /// Returns kernel-attached sender credentials.
    #[must_use]
    pub const fn credentials(&self) -> KernelSenderCredentials {
        self.credentials
    }

    /// Borrows the kernel-attached sender pidfd.
    #[must_use]
    pub const fn sender_pidfd(&self) -> &KernelSenderPidfd {
        &self.sender_pidfd
    }

    /// Returns non-authoritative receive flags.
    #[must_use]
    pub const fn return_flags(&self) -> ReturnFlags {
        self.return_flags
    }

    /// Consumes the packet and returns its move-only sender pidfd.
    #[must_use]
    pub fn into_sender_pidfd(self) -> KernelSenderPidfd {
        self.sender_pidfd
    }
}

impl fmt::Debug for ReceivedSenderPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ReceivedSenderPacket")
            .field("payload_len", &self.payload_len)
            .field("credentials", &"<redacted>")
            .field("sender_pidfd", &"<redacted>")
            .field("return_flags", &self.return_flags)
            .finish()
    }
}

/// Obtains a close-on-exec pidfd for a connected socket peer.
///
/// This operation is connection identity only. It must not replace the
/// per-message sender pidfd returned by
/// [`ConfiguredSeqpacketReceiver::recv_sender_packet`].
///
/// # Errors
///
/// Returns a fixed [`AncillaryError`] when the kernel option is unavailable,
/// the output is malformed, the returned descriptor is invalid or lacks
/// close-on-exec, or another I/O operation fails.
pub fn peer_pidfd(socket: BorrowedFd<'_>) -> Result<PeerPidfd, AncillaryError> {
    sys::peer_pidfd(socket)
}
