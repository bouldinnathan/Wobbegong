//! Public kernel-credential bootstrap only, never application or password IPC.
#[cfg(feature = "native-linux-authentication-attempt-channel-evidence")]
#[path = "native_authentication_attempt_channel.rs"]
mod encrypted;
use super::{Deadline, NativeAuthenticationAttemptLedgerV1, REFUSED, Result, Stamp, checked};
#[cfg(feature = "native-linux-authentication-attempt-channel-evidence")]
pub use encrypted::NativeAuthenticationAttemptChannelV1;
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::OwnedFd,
    fs::{self, Mode, OFlags},
    io::Errno,
    net::{self, SendFlags, UCred, sockopt},
    process::{PidfdFlags, pidfd_open},
};
use std::{fmt, fs::File, time::Instant};

// These are public bootstrap bytes, like public TLS certificates/challenges.
// No account selector, context digest, credential, key or permit goes on this wire.
const DOMAIN: &[u8] = b"org.wobbegong.authentication.attempt-peer.v1\0";
const PACKET: usize = DOMAIN.len() + 1 + 32;
fn packet(role: u8, nonce: &[u8; 32]) -> [u8; PACKET] {
    let mut bytes = [0; PACKET];
    bytes[..DOMAIN.len()].copy_from_slice(DOMAIN);
    bytes[DOMAIN.len()] = role;
    bytes[DOMAIN.len() + 1..].copy_from_slice(nonce);
    bytes
}
#[cfg(test)]
use super::common::numbers;
use super::common::{READ, namespace, proc_file, socket_check, status, uid_valid};
#[cfg(test)]
use rustix::{
    io::FdFlags,
    net::{AddressFamily, RecvFlags, SocketType},
};
#[cfg(test)]
use std::mem::MaybeUninit;

/// One kernel-bound account debit, not program authentication or unlock authority.
///
/// The separately admitted root service supplies an exclusively owned connected
/// `AF_UNIX` SEQPACKET descriptor from its protected listener. This type does not
/// create/discover a listener or approve its deployment. Callers of the same UID
/// can exhaust that account's cooldown; this is not application-code admission.
/// No renderer/private request/password is read. Only one public challenge/echo
/// with kernel `SCM_CREDENTIALS` is allowed. The future service must separately bind
/// encrypted application traffic and one original live operation to the debit.
///
/// Poll off the native/GUI loop: storage/proc I/O is bounded, not preemptible.
/// Dropping/cancelling never refunds a completed or uncertain charge. A successful
/// Boolean cannot be passed to native unlock as a permit. Peer UID observations
/// do not defend against a hostile same-user process, privileged sender or OS.
pub struct NativeAuthenticationAttemptPeerV1 {
    socket: Option<OwnedFd>,
    pidfd: OwnedFd,
    process: File,
    expected: UCred,
    root: Stamp,
    namespaces: [(u64, u64); 3],
    deadline: Deadline,
    challenge: [u8; 32],
    sent: bool,
    spent: bool,
}
impl fmt::Debug for NativeAuthenticationAttemptPeerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptPeerV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptLedgerV1 {
    /// Begin one caller-derived debit on an independently admitted connection.
    /// No caller-supplied UID/account is accepted. The peer must echo role 2 and
    /// the exact nonce in the public role-1 `attempt-peer.v1` bootstrap packet.
    /// # Errors
    /// Missing/mixed/root/overflow peer identity, unsafe socket, process/namespace
    /// loss, randomness, ledger or original-deadline refusal. Never charges here.
    pub fn begin_peer_debit(
        &self,
        socket: OwnedFd,
        original_deadline: Instant,
    ) -> Result<NativeAuthenticationAttemptPeerV1> {
        let deadline = Deadline::new(original_deadline)?;
        self.check(&deadline)?;
        let expected = checked(sockopt::socket_peercred(&socket))?;
        if !uid_valid(expected.uid.as_raw())
            || !uid_valid(expected.gid.as_raw())
            || expected.pid.as_raw_nonzero().get().unsigned_abs() == std::process::id()
        {
            return Err(REFUSED);
        }
        checked(sockopt::set_socket_passcred(&socket, true))?;
        socket_check(&socket, expected)?;
        // A numeric PID by itself is not admission. Open before the challenge,
        // then require fresh sender credentials and liveness after the response.
        // Reuse after this open makes this retained pidfd terminal, not reusable.
        let pidfd = checked(pidfd_open(expected.pid, PidfdFlags::NONBLOCK))?;
        let process = File::from(checked(fs::open(
            format!("/proc/{}", expected.pid.as_raw_nonzero()),
            READ | OFlags::NOFOLLOW | OFlags::DIRECTORY,
            Mode::empty(),
        ))?);
        if checked(fs::fstatfs(&process))?.f_type != fs::PROC_SUPER_MAGIC {
            return Err(REFUSED);
        }
        let own = File::from(checked(fs::open(
            c"/proc/thread-self",
            READ | OFlags::DIRECTORY,
            Mode::empty(),
        ))?);
        let namespaces = [
            namespace(&own, c"ns/user")?,
            namespace(&own, c"ns/time")?,
            namespace(&own, c"ns/pid")?,
        ];
        let mut challenge = [0; 32];
        checked(getrandom::fill(&mut challenge))?;
        if challenge == [0; 32] {
            return Err(REFUSED);
        }
        let peer = NativeAuthenticationAttemptPeerV1 {
            socket: Some(socket),
            pidfd,
            process,
            expected,
            root: self.stamp,
            namespaces,
            deadline,
            challenge,
            sent: false,
            spent: false,
        };
        peer.check(self)?;
        Ok(peer)
    }
}
impl NativeAuthenticationAttemptPeerV1 {
    fn check(&self, ledger: &NativeAuthenticationAttemptLedgerV1) -> Result<()> {
        ledger.check(&self.deadline)?;
        if self.spent || self.root != ledger.stamp {
            return Err(REFUSED);
        }
        let socket = self.socket.as_ref().ok_or(REFUSED)?;
        socket_check(socket, self.expected)?;
        self.live()?;
        status(&proc_file(&self.process, c"status")?, self.expected)?;
        for (index, name) in [c"ns/user", c"ns/time", c"ns/pid"].iter().enumerate() {
            if namespace(&self.process, name)? != self.namespaces[index] {
                return Err(REFUSED);
            }
        }
        if self.namespaces[0] != ledger.user.identity || self.namespaces[1] != ledger.time.identity
        {
            return Err(REFUSED);
        }
        // A fork into another PID namespace may reuse the owner's numeric PID.
        // The namespace, not that integer alone, must also remain the same.
        if super::Namespace::open(c"/proc/thread-self/ns/pid")?.identity != self.namespaces[2] {
            return Err(REFUSED);
        }
        self.live()?;
        ledger.check(&self.deadline)
    }
    fn live(&self) -> Result<()> {
        let socket = self.socket.as_ref().ok_or(REFUSED)?;
        let mut events = [
            PollFd::new(&self.pidfd, PollFlags::IN),
            PollFd::new(socket, PollFlags::RDHUP),
        ];
        if checked(poll(
            &mut events,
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
    fn receive(&self) -> Result<Option<[u8; PACKET]>> {
        let mut bytes = [0; PACKET + 1];
        match self.receive_bounded(&mut bytes)? {
            Some(PACKET) => Ok(Some(checked(bytes[..PACKET].try_into())?)),
            Some(_) => Err(REFUSED),
            None => Ok(None),
        }
    }
    // Caller-owned bounded public/ciphertext storage, never unencrypted app data.
    // Both protocols retain exact sender checking and drain unwanted rights.
    fn receive_bounded(&self, bytes: &mut [u8]) -> Result<Option<usize>> {
        super::common::receive_bounded(self.socket.as_ref().ok_or(REFUSED)?, self.expected, bytes)
    }
    fn close(&mut self) {
        self.spent = true;
        if let Some(socket) = self.socket.take() {
            let _ = net::shutdown(&socket, net::Shutdown::Both);
        }
    }
    /// One nonblocking bootstrap step followed by at most one synchronous debit.
    /// `false` means pending; `true` observes one synchronized charge, not an
    /// authentication result. Any repeat/error closes and permanently spends this
    /// owner. A peer disappearing during sync may leave a charge but never success.
    /// # Errors
    /// Wrong/extra/truncated records or rights, stale/forwarded sender, scope or
    /// clock change, cooldown, storage loss or reuse. Never retries/refunds a charge.
    pub fn poll_debit(&mut self, ledger: &mut NativeAuthenticationAttemptLedgerV1) -> Result<bool> {
        let result = self.advance(ledger);
        if !matches!(result, Ok(false)) {
            self.close();
        }
        result
    }
    fn advance(&mut self, ledger: &mut NativeAuthenticationAttemptLedgerV1) -> Result<bool> {
        self.check(ledger)?;
        if !self.sent {
            match net::send(
                self.socket.as_ref().ok_or(REFUSED)?,
                &packet(1, &self.challenge),
                SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
            ) {
                Ok(PACKET) => self.sent = true,
                Err(Errno::AGAIN | Errno::INTR) => return Ok(false),
                _ => return Err(REFUSED),
            }
            self.check(ledger)?;
            return Ok(false);
        }
        let Some(reply) = self.receive()? else {
            return Ok(false);
        };
        self.check(ledger)?;
        if reply != packet(2, &self.challenge) || self.receive()?.is_some() {
            return Err(REFUSED);
        }
        // The sole UID comes from the kernel, not a payload or caller parameter.
        // `advance` cannot yield between debit and spending this owner.
        ledger.debit_scoped(self.expected.uid.as_raw(), &self.deadline)?;
        self.check(ledger)?;
        Ok(true)
    }
}

#[cfg(test)]
#[path = "native_authentication_attempt_peer_tests.rs"]
mod tests;
