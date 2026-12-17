//! Unprivileged, retained request correlation with an independently selected service.
use super::{
    native_authentication_attempt_common::{
        Deadline, Namespace, READ, REFUSED, ReadState, Result, checked, numbers, proc_file,
        receive_record, socket_check, status, status_task, uid_valid,
    },
    native_authentication_attempt_protocol::{
        Budget, CHUNK, DOMAIN, Input, LANES, PUBLIC_MAX, WIRE_MAX, application, parse_public,
        parse_tls, public_packet, reply_nonce, tls_packet, transcript,
    },
};
use nix::unistd::{getresgid, getresuid};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::{AsRawFd, OwnedFd},
    fs::{self, AtFlags, FileType, Mode, OFlags, Stat},
    io::Errno,
    net::{
        self, AddressFamily, SendFlags, SocketAddrUnix, SocketFlags, SocketType, UCred, sockopt,
    },
    process::{Gid, Pid, PidfdFlags, Uid, pidfd_open},
};
use std::{fmt, fs::File, thread::ThreadId, time::Instant};
use wobbegong_secure_client_channel::{
    AuthenticationTlsPairV1 as Pair, LocalTlsIdentityV1, TlsLaneV1 as Lane, TlsQueueResultV1,
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Stamp {
    fn of(info: Stat, kind: FileType) -> Result<Self> {
        if FileType::from_raw_mode(info.st_mode) != kind
            || info.st_uid != 0
            || info.st_gid != 0
            || info.st_nlink == 0
            || info.st_mode & 0o7000 != 0
            || (kind == FileType::Directory && info.st_mode & 0o022 != 0)
            || (kind == FileType::Socket && (info.st_nlink != 1 || info.st_mode & 0o111 != 0))
        {
            return Err(REFUSED);
        }
        Ok(Self {
            device: info.st_dev,
            inode: info.st_ino,
            mode: info.st_mode,
            uid: info.st_uid,
            gid: info.st_gid,
        })
    }
}
fn name_valid(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Independently selected protected root-service endpoint, not service discovery.
///
/// The caller must admit the directory and service program through trusted local
/// configuration. Root metadata alone is not executable provenance. The pinned
/// root-owned directory is non-writable by other accounts; the named root-owned
/// socket may be writable for connection without granting directory replacement.
/// Abstract service endpoints, symlinks and ambient path discovery are not accepted.
///
/// No listener/service is installed. The root service must own both its listening
/// socket and all sending connections in the same process. Socket activation or
/// forwarding to another sender is not supported by this version.
#[must_use]
pub struct NativeAuthenticationAttemptServiceV1 {
    directory: File,
    name: String,
    directory_stamp: Stamp,
    socket_stamp: Stamp,
}
impl fmt::Debug for NativeAuthenticationAttemptServiceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptServiceV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptServiceV1 {
    /// Retain another owner of this exact already-admitted counter endpoint.
    ///
    /// Preserves the original directory and socket stamps, checking both the
    /// original and duplicate. It never rediscovers or repins a replacement
    /// service. Intended for configuring Unlock and fresh-operation consumers
    /// before active supervision; it grants no debit, account result or consent.
    /// # Errors
    /// The original endpoint changed, descriptor duplication failed, or the
    /// duplicate no longer matches the original stamps. No fallback is attempted.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub fn try_duplicate(&self) -> Result<Self> {
        self.check()?;
        let duplicate = Self {
            directory: File::from(checked(rustix::io::fcntl_dupfd_cloexec(
                &self.directory,
                3,
            ))?),
            name: self.name.clone(),
            directory_stamp: self.directory_stamp,
            socket_stamp: self.socket_stamp,
        };
        duplicate.check()?;
        Ok(duplicate)
    }

    /// Pin an independently admitted directory and one strict socket basename.
    /// # Errors
    /// Unsafe name/type/ownership/mode or changing directory/socket observations.
    pub fn from_directory(directory: File, name: &str) -> Result<Self> {
        if !name_valid(name) {
            return Err(REFUSED);
        }
        let directory_stamp = Stamp::of(checked(fs::fstat(&directory))?, FileType::Directory)?;
        let reopened = File::from(checked(fs::openat(
            &directory,
            c".",
            READ | OFlags::DIRECTORY | OFlags::NOFOLLOW,
            Mode::empty(),
        ))?);
        let socket_stamp = Stamp::of(
            checked(fs::statat(&reopened, name, AtFlags::SYMLINK_NOFOLLOW))?,
            FileType::Socket,
        )?;
        drop(directory);
        let service = Self {
            directory: reopened,
            name: name.to_owned(),
            directory_stamp,
            socket_stamp,
        };
        service.check()?;
        Ok(service)
    }
    fn check(&self) -> Result<()> {
        if Stamp::of(checked(fs::fstat(&self.directory))?, FileType::Directory)?
            != self.directory_stamp
            || Stamp::of(
                checked(fs::statat(
                    &self.directory,
                    self.name.as_str(),
                    AtFlags::SYMLINK_NOFOLLOW,
                ))?,
                FileType::Socket,
            )? != self.socket_stamp
        {
            return Err(REFUSED);
        }
        Ok(())
    }
    /// Connect freshly for one retained request. No UID/account selector crosses IPC.
    ///
    /// The context is only correlation input. The future native owner must derive
    /// it from its own live request, reconcile the kernel UID with its native
    /// account, and check that request before and after consuming the observation.
    /// # Errors
    /// Root/mixed/overflow caller, stale service, full listener, deadline or peer
    /// refusal. Nonblocking connection is attempted once, never retried elsewhere.
    pub fn begin_debit(
        self,
        context: [u8; 32],
        original_deadline: Instant,
    ) -> Result<NativeAuthenticationAttemptClientV1> {
        let scope = Zeroizing::new(context);
        let deadline = Deadline::new(original_deadline)?;
        if *scope == [0; 32] {
            return Err(REFUSED);
        }
        let local = LocalOwner::capture()?;
        self.check()?;
        let socket = checked(net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        ))?;
        // Before connect, so an immediately queued bootstrap has credentials.
        checked(sockopt::set_socket_passcred(&socket, true))?;
        let path = format!("/proc/self/fd/{}/{}", self.directory.as_raw_fd(), self.name);
        checked(net::connect(&socket, &checked(SocketAddrUnix::new(path))?))?;
        self.check()?;
        let expected = checked(sockopt::socket_peercred(&socket))?;
        if expected.uid.as_raw() != 0
            || expected.gid.as_raw() != 0
            || expected.pid.as_raw_nonzero().get().unsigned_abs() == std::process::id()
        {
            return Err(REFUSED);
        }
        socket_check(&socket, expected)?;
        // Pin before fresh client key generation / TLS response to the root offer.
        // Numeric PID by itself is never service admission.
        let pidfd = checked(pidfd_open(expected.pid, PidfdFlags::NONBLOCK))?;
        let process = open_proc(
            format!("/proc/{}", expected.pid.as_raw_nonzero()),
            OFlags::NOFOLLOW,
        )?;
        let state = State {
            service: self,
            socket,
            expected,
            pidfd,
            process,
            local: Some(local),
            deadline: Some(deadline),
            scope,
            confirmation: Zeroizing::new([0; 32]),
            pair: None,
            offer: None,
            input: None,
            output: None,
            received: Budget::default(),
            sent: Budget::default(),
            phase: Phase::Request,
        };
        state.check(false)?;
        Ok(NativeAuthenticationAttemptClientV1 { state: Some(state) })
    }
}

fn open_proc(path: impl rustix::path::Arg, extra: OFlags) -> Result<File> {
    let file = File::from(checked(fs::open(
        path,
        READ | OFlags::DIRECTORY | extra,
        Mode::empty(),
    ))?);
    if checked(fs::fstatfs(&file))?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(REFUSED);
    }
    Ok(file)
}
struct LocalOwner {
    expected: UCred,
    thread: ThreadId,
    task: File,
    tid: u32,
    namespaces: [Namespace; 3],
}
impl LocalOwner {
    fn capture() -> Result<Self> {
        let uid = checked(getresuid())?;
        let gid = checked(getresgid())?;
        if !uid_valid(uid.real.as_raw()) || !uid_valid(gid.real.as_raw()) {
            return Err(REFUSED);
        }
        let expected = UCred {
            pid: Pid::from_raw(checked(i32::try_from(std::process::id()))?).ok_or(REFUSED)?,
            uid: Uid::from_raw(uid.real.as_raw()),
            gid: Gid::from_raw(gid.real.as_raw()),
        };
        // Following this kernel self link is intentional, unlike numeric peers.
        let task = open_proc(c"/proc/thread-self", OFlags::empty())?;
        let bytes = proc_file(&task, c"status")?;
        let text = checked(std::str::from_utf8(&bytes))?;
        let tid = numbers::<1>(
            text.lines()
                .find_map(|line| line.strip_prefix("Pid:"))
                .ok_or(REFUSED)?,
        )?[0];
        let owner = Self {
            expected,
            thread: std::thread::current().id(),
            task,
            tid,
            namespaces: [
                Namespace::open(c"/proc/thread-self/ns/user")?,
                Namespace::open(c"/proc/thread-self/ns/time")?,
                Namespace::open(c"/proc/thread-self/ns/pid")?,
            ],
        };
        owner.check()?;
        Ok(owner)
    }
    fn check(&self) -> Result<()> {
        let uid = checked(getresuid())?;
        let gid = checked(getresgid())?;
        if std::thread::current().id() != self.thread
            || std::process::id() != self.expected.pid.as_raw_nonzero().get().unsigned_abs()
            || [
                uid.real.as_raw(),
                uid.effective.as_raw(),
                uid.saved.as_raw(),
            ] != [self.expected.uid.as_raw(); 3]
            || [
                gid.real.as_raw(),
                gid.effective.as_raw(),
                gid.saved.as_raw(),
            ] != [self.expected.gid.as_raw(); 3]
        {
            return Err(REFUSED);
        }
        status_task(&proc_file(&self.task, c"status")?, self.expected, self.tid)?;
        for (index, name) in [
            c"/proc/thread-self/ns/user",
            c"/proc/thread-self/ns/time",
            c"/proc/thread-self/ns/pid",
        ]
        .iter()
        .enumerate()
        {
            if Namespace::open(name)?.identity != self.namespaces[index].identity {
                return Err(REFUSED);
            }
        }
        Ok(())
    }
}

/// A single-use observation of a correlated encrypted post-debit service reply.
/// Not native intent, password verification, a credential-spawn or unlock permit.
/// It is not cloneable, serializable or constructible from copied wire fields.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationAttemptDebitV1;
/// let _ = NativeAuthenticationAttemptDebitV1::default();
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationAttemptDebitV1;
/// fn duplicate(debit: NativeAuthenticationAttemptDebitV1) { let _ = debit.clone(); }
/// ```
#[must_use]
pub struct NativeAuthenticationAttemptDebitV1 {
    scope: Zeroizing<[u8; 32]>,
    local: LocalOwner,
    deadline: Deadline,
}
impl fmt::Debug for NativeAuthenticationAttemptDebitV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptDebitV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptDebitV1 {
    /// Consume once against independently retained context and native account UID.
    /// These arguments are checked for equality, not their provenance. The native
    /// owner must obtain them from its current trusted source, never GUI reports.
    /// # Errors
    /// Wrong context/account, changed local process/thread/credentials or expiry.
    pub fn consume_matching(self, context: &[u8; 32], account_uid: u32) -> Result<()> {
        self.deadline.check()?;
        self.local.check()?;
        if *context != *self.scope || account_uid != self.local.expected.uid.as_raw() {
            return Err(REFUSED);
        }
        self.deadline.check()
    }
}

/// Retained unprivileged owner of one encrypted account-wide debit request.
///
/// Every received packet requires the original kernel root sender; pidfd and
/// bounded proc observations fence reuse/death/mixed identities. The client does
/// not attempt privileged reads of root namespace links: root-side peer admission
/// checks equal namespaces. Local namespaces and all local IDs stay pinned.
/// Root/OS/program admission, keyloggers and screen capture remain outside this
/// boundary. A same-account caller can exhaust that account's cooldown.
///
/// Drive off the GUI/native supervision loop: bounded proc/crypto operations are
/// not preemptible. No blocking connect/read, alternate endpoint or renewed budget.
#[must_use]
pub struct NativeAuthenticationAttemptClientV1 {
    state: Option<State>,
}
impl fmt::Debug for NativeAuthenticationAttemptClientV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptClientV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptClientV1 {
    // Concrete application storage, including rejected maximum-size data-lane
    // input. Excludes rustls/crypto allocator internals, kernel and OS stack RSS.
    // The transcript Budget is a work counter, not an accumulating allocation.
    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    pub(in crate::integration_evidence) fn application_backing_bound() -> usize {
        std::mem::size_of::<Self>()
            + std::mem::size_of::<NativeAuthenticationAttemptDebitV1>()
            + 2 * PUBLIC_MAX
            + 9 * 4096
            + 2 * WIRE_MAX
            + 2 * (usize::try_from(super::native_authentication_attempt_common::PROC_LIMIT)
                .expect("fixed 16 KiB proc bound fits supported targets")
                + 1)
            + 65_536
            + 1024
            + 16 * 1024
    }

    /// Bounded IPC progress. A completed observation is returned only once.
    /// The matching encrypted reply follows the service's durable charge; socket
    /// closure alone never proves a debit or root processing of our echo.
    /// # Errors
    /// Stale owner/service/deadline, malformed/extra/wrong-context input, TLS or
    /// work-budget refusal, cancellation and reuse. A charge is never refunded.
    pub fn poll_debit(&mut self) -> Result<Option<NativeAuthenticationAttemptDebitV1>> {
        let result = self.state.as_mut().ok_or(REFUSED)?.advance();
        match result {
            Ok(false) => Ok(None),
            Ok(true) => {
                let mut state = self.state.take().ok_or(REFUSED)?;
                Ok(Some(NativeAuthenticationAttemptDebitV1 {
                    scope: std::mem::replace(&mut state.scope, Zeroizing::new([0; 32])),
                    local: state.local.take().ok_or(REFUSED)?,
                    deadline: state.deadline.take().ok_or(REFUSED)?,
                }))
            }
            Err(error) => {
                self.cancel();
                Err(error)
            }
        }
    }
    /// Spend and close this owner. Dropping it has the same non-refunding effect.
    pub fn cancel(&mut self) {
        self.state = None;
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Request,
    Reply,
    Confirm,
    Closing,
}
struct State {
    service: NativeAuthenticationAttemptServiceV1,
    socket: OwnedFd,
    expected: UCred,
    pidfd: OwnedFd,
    process: File,
    local: Option<LocalOwner>,
    deadline: Option<Deadline>,
    scope: Zeroizing<[u8; 32]>,
    confirmation: Zeroizing<[u8; 32]>,
    pair: Option<Pair>,
    offer: Option<Vec<u8>>,
    input: Option<Input>,
    output: Option<Vec<u8>>,
    received: Budget,
    sent: Budget,
    phase: Phase,
}
impl Drop for State {
    fn drop(&mut self) {
        let _ = net::shutdown(&self.socket, net::Shutdown::Both);
        if let Some(pair) = &mut self.pair {
            pair.close();
        }
        self.scope.zeroize();
        self.confirmation.zeroize();
    }
}
impl State {
    fn check(&self, allow_close: bool) -> Result<bool> {
        self.deadline.as_ref().ok_or(REFUSED)?.check()?;
        self.local.as_ref().ok_or(REFUSED)?.check()?;
        self.service.check()?;
        socket_check(&self.socket, self.expected)?;
        let mut events = [
            PollFd::new(&self.pidfd, PollFlags::IN),
            PollFd::new(&self.socket, PollFlags::RDHUP),
        ];
        checked(poll(
            &mut events,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        ))?;
        let socket_events = events[1].revents();
        if !events[0].revents().is_empty()
            || socket_events.intersects(PollFlags::ERR | PollFlags::NVAL)
            || (!allow_close && !socket_events.is_empty())
        {
            return Err(REFUSED);
        }
        status(&proc_file(&self.process, c"status")?, self.expected)?;
        // Repeat the liveness sample after reading proc, before consuming data.
        checked(poll(
            &mut events,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        ))?;
        if !events[0].revents().is_empty()
            || events[1]
                .revents()
                .intersects(PollFlags::ERR | PollFlags::NVAL)
            || (!allow_close && !events[1].revents().is_empty())
        {
            return Err(REFUSED);
        }
        self.deadline.as_ref().ok_or(REFUSED)?.check()?;
        Ok(events[1]
            .revents()
            .intersects(PollFlags::RDHUP | PollFlags::HUP))
    }
    fn send(&self, bytes: &[u8]) -> Result<bool> {
        match net::send(
            &self.socket,
            bytes,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(n) if n == bytes.len() => Ok(true),
            Err(Errno::AGAIN | Errno::INTR) => Ok(false),
            _ => Err(REFUSED),
        }
    }
    fn bootstrap(&mut self) -> Result<()> {
        if let Some(reply) = &self.offer {
            if self.send(reply)? {
                self.offer = None;
            }
            return Ok(());
        }
        let mut bytes = [0; PUBLIC_MAX + 1];
        match receive_record(&self.socket, self.expected, &mut bytes)? {
            ReadState::Pending => return Ok(()),
            ReadState::Eof => return Err(REFUSED),
            ReadState::Packet(n) => {
                self.received.charge(n)?;
                let offer = &bytes[..n];
                let nonce: [u8; 32] = checked(
                    offer
                        .get(DOMAIN.len() + 1..DOMAIN.len() + 33)
                        .ok_or(REFUSED)?
                        .try_into(),
                )?;
                if nonce[..16] == [0; 16] {
                    return Err(REFUSED);
                }
                let public = parse_public(offer, 1, &nonce)?;
                self.check(false)?;
                let identity = checked(LocalTlsIdentityV1::authentication_worker())?;
                let reply = public_packet(2, &nonce, identity.public_identity())?;
                self.pair = Some(checked(Pair::worker(
                    checked(identity.bind_peer(public))?,
                    checked(nonce[..16].try_into())?,
                    nonce,
                    transcript(offer, &reply),
                ))?);
                self.sent.charge(reply.len())?;
                self.offer = Some(reply);
            }
        }
        Ok(())
    }
    fn receive_tls(&mut self) -> Result<bool> {
        if self.input.is_none() {
            let mut bytes = [0; WIRE_MAX + 1];
            match receive_record(&self.socket, self.expected, &mut bytes)? {
                ReadState::Pending => {}
                ReadState::Eof => return Ok(true),
                ReadState::Packet(n) => {
                    self.received.charge(n)?;
                    let (lane, bytes) = parse_tls(&bytes[..n])?;
                    self.input = Some(Input {
                        lane,
                        bytes: bytes.to_vec(),
                        used: 0,
                    });
                }
            }
        }
        if let Some(input) = &mut self.input {
            let n = checked(
                self.pair
                    .as_mut()
                    .ok_or(REFUSED)?
                    .ingest_tls(input.lane, &input.bytes[input.used..]),
            )?;
            if n > input.bytes.len() - input.used {
                return Err(REFUSED);
            }
            input.used += n;
            if input.used == input.bytes.len() {
                self.input = None;
            }
        }
        Ok(false)
    }
    fn flush(&mut self) -> Result<()> {
        if let Some(bytes) = &self.output {
            if !self.send(bytes)? {
                return Ok(());
            }
            self.output = None;
        }
        for lane in LANES {
            let mut bytes = [0; CHUNK];
            let n = checked(
                self.pair
                    .as_mut()
                    .ok_or(REFUSED)?
                    .drain_tls(lane, &mut bytes),
            )?;
            if n == 0 {
                continue;
            }
            let packet = tls_packet(lane, &bytes[..n])?;
            self.sent.charge(packet.len())?;
            if !self.send(&packet)? {
                self.output = Some(packet);
                break;
            }
        }
        Ok(())
    }
    fn advance(&mut self) -> Result<bool> {
        self.check(self.phase == Phase::Closing)?;
        if self.pair.is_none() || self.offer.is_some() {
            self.bootstrap()?;
            self.check(false)?;
            return Ok(false);
        }
        let eof = self.receive_tls()?;
        let closed = self.check(self.phase == Phase::Closing)?;
        let pair = self.pair.as_mut().ok_or(REFUSED)?;
        if checked(pair.take_application(Lane::Data))?.is_some() {
            return Err(REFUSED);
        }
        if let Some(body) = checked(pair.take_application(Lane::Control))? {
            if self.phase != Phase::Reply
                || self.input.is_some()
                || checked(pair.take_application(Lane::Control))?.is_some()
            {
                return Err(REFUSED);
            }
            self.confirmation = reply_nonce(body.as_bytes(), &self.scope)?;
            self.phase = Phase::Confirm;
        }
        if eof {
            if self.phase != Phase::Closing
                || !closed
                || self.input.is_some()
                || self.output.is_some()
                || *self.confirmation == [0; 32]
            {
                return Err(REFUSED);
            }
            for lane in LANES {
                if checked(pair.drain_tls(lane, &mut [0; CHUNK]))? != 0 {
                    return Err(REFUSED);
                }
            }
            self.check(true)?;
            return Ok(true);
        }
        if pair.is_paired() && self.phase == Phase::Request {
            if checked(pair.queue_application(Lane::Control, &application(1, &self.scope, None)?))?
                == TlsQueueResultV1::Queued
            {
                self.phase = Phase::Reply;
            }
        } else if self.phase == Phase::Confirm
            && checked(pair.queue_application(
                Lane::Control,
                &application(3, &self.scope, Some(&self.confirmation))?,
            ))? == TlsQueueResultV1::Queued
        {
            self.phase = Phase::Closing;
        }
        // A terminal socket may contain buffered final bytes, but is never a
        // reason to emit more data or accept a missing authenticated receipt.
        if !closed {
            self.flush()?;
        }
        self.check(self.phase == Phase::Closing)?;
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_evidence::native_authentication_attempt_protocol::APPLICATION;
    #[test]
    fn service_names_are_bounded_single_components() {
        for name in ["", ".", "..", "a/b", "/socket", "a\0b", "é", "-socket"] {
            assert!(!name_valid(name));
        }
        assert!(!name_valid(&"a".repeat(49)));
        for name in ["socket", "attempt-v1.sock", "A_1", &"a".repeat(48)] {
            assert!(name_valid(name));
        }
    }
    #[test]
    fn encrypted_reply_requires_exact_role_scope_and_nonzero_confirmation() {
        let scope = [8; 32];
        let valid = application(2, &scope, Some(&[9; 32])).unwrap();
        assert_eq!(*reply_nonce(&valid, &scope).unwrap(), [9; 32]);
        assert!(reply_nonce(&valid, &[7; 32]).is_err());
        assert!(reply_nonce(&valid[..valid.len() - 1], &scope).is_err());
        let mut extra = valid.to_vec();
        extra.push(0);
        assert!(reply_nonce(&extra, &scope).is_err());
        assert!(reply_nonce(&application(3, &scope, Some(&[9; 32])).unwrap(), &scope).is_err());
        let mut zero = valid.to_vec();
        zero[APPLICATION.len() + 33..].fill(0);
        assert!(reply_nonce(&zero, &scope).is_err());
    }
}
