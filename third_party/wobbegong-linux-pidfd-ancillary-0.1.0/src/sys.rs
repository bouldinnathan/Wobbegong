#![allow(unsafe_code)]

use crate::{
    AncillaryError, KernelSenderCredentials, KernelSenderPidfd, PeerPidfd, ReceivedSenderPacket,
    ReturnFlags,
};
use std::io;
use std::mem::{align_of, size_of};
use std::num::NonZeroI32;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
static OBSERVED_EINTR_RETRIES: AtomicUsize = AtomicUsize::new(0);

// Linux UAPI include/uapi/asm-generic/socket.h defines SCM_PIDFD as 4.
// libc 0.2.183 intentionally has architecture-specific option constants but
// does not yet name this cmsg type.
const SCM_PIDFD: libc::c_int = 4;
const SCM_MAX_FD: usize = 253;

const fn cmsg_align_const(length: usize) -> usize {
    (length + align_of::<usize>() - 1) & !(align_of::<usize>() - 1)
}

// SAFETY: These libc helpers perform only checked-width alignment arithmetic
// for the compile-time payload sizes below. All values are far below u32::MAX.
const HEADER_LEN: usize = unsafe { libc::CMSG_LEN(0) as usize };
// SAFETY: As above, each fixed payload length is representable and the sum is
// bounded to credentials, one pidfd, and Linux SCM_MAX_FD rights.
#[allow(clippy::cast_possible_truncation)]
const CONTROL_CAPACITY: usize = unsafe {
    libc::CMSG_SPACE(size_of::<RawCredentials>() as u32) as usize
        + libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize
        + libc::CMSG_SPACE((SCM_MAX_FD * size_of::<libc::c_int>()) as u32) as usize
};
const MAX_GUARDS: usize = CONTROL_CAPACITY / size_of::<libc::c_int>();

const _: [(); size_of::<libc::cmsghdr>()] = [(); size_of::<RawCmsgHeader>()];
const _: [(); align_of::<libc::cmsghdr>()] = [(); align_of::<RawCmsgHeader>()];
const _: () = assert!(HEADER_LEN == cmsg_align_const(size_of::<RawCmsgHeader>()));
const _: () = assert!(SCM_PIDFD == 4);

#[repr(C)]
#[derive(Clone, Copy)]
struct RawCmsgHeader {
    length: libc::size_t,
    level: libc::c_int,
    kind: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawCredentials {
    pid: libc::pid_t,
    uid: libc::uid_t,
    gid: libc::gid_t,
}

#[repr(C)]
struct AlignedControl {
    align: [libc::cmsghdr; 0],
    bytes: [u8; CONTROL_CAPACITY],
}

impl AlignedControl {
    const fn zeroed() -> Self {
        Self {
            align: [],
            bytes: [0; CONTROL_CAPACITY],
        }
    }
}

struct OwnedGuard {
    descriptor: OwnedFd,
    cloexec: bool,
}

trait DescriptorAdopter {
    type Guard;

    fn adopt(&mut self, raw: libc::c_int) -> Self::Guard;
}

struct OwnedAdopter;

impl DescriptorAdopter for OwnedAdopter {
    type Guard = OwnedGuard;

    fn adopt(&mut self, raw: libc::c_int) -> Self::Guard {
        debug_assert!(raw >= 0);
        // SAFETY: This is called immediately and exactly once for each
        // nonnegative descriptor integer copied by the kernel into a recognized
        // SCM_PIDFD or SCM_RIGHTS payload. Linux installs a distinct descriptor
        // table entry for each such integer. Negative SCM_PIDFD errno payloads
        // never reach this function.
        let descriptor = unsafe { OwnedFd::from_raw_fd(raw) };
        let cloexec = descriptor_is_cloexec(&descriptor);
        OwnedGuard {
            descriptor,
            cloexec,
        }
    }
}

struct GuardStore<G> {
    items: [Option<G>; MAX_GUARDS],
    len: usize,
    overflow: bool,
}

impl<G> Default for GuardStore<G> {
    fn default() -> Self {
        Self {
            items: std::array::from_fn(|_| None),
            len: 0,
            overflow: false,
        }
    }
}

impl<G> GuardStore<G> {
    fn push(&mut self, guard: G) {
        if self.len == self.items.len() {
            self.overflow = true;
            drop(guard);
            return;
        }
        self.items[self.len] = Some(guard);
        self.len += 1;
    }

    fn iter(&self) -> impl Iterator<Item = &G> {
        self.items[..self.len].iter().filter_map(Option::as_ref)
    }

    fn take_single(&mut self) -> Option<G> {
        (self.len == 1).then(|| self.items[0].take()).flatten()
    }
}

struct ParsedControl<G> {
    credentials: Option<RawCredentials>,
    credential_count: usize,
    pidfds: GuardStore<G>,
    pidfd_items: usize,
    rights: GuardStore<G>,
    facts: ParseFacts,
}

#[derive(Default)]
struct ParseFacts(u8);

impl ParseFacts {
    const NEGATIVE_PIDFD: u8 = 1 << 0;
    const RIGHTS_SEEN: u8 = 1 << 1;
    const MALFORMED: u8 = 1 << 2;
    const UNKNOWN: u8 = 1 << 3;

    fn mark(&mut self, fact: u8) {
        self.0 |= fact;
    }

    const fn has(&self, fact: u8) -> bool {
        self.0 & fact != 0
    }
}

impl<G> Default for ParsedControl<G> {
    fn default() -> Self {
        Self {
            credentials: None,
            credential_count: 0,
            pidfds: GuardStore::default(),
            pidfd_items: 0,
            rights: GuardStore::default(),
            facts: ParseFacts::default(),
        }
    }
}

pub(super) fn configure_receiver(socket: OwnedFd) -> Result<OwnedFd, AncillaryError> {
    if !descriptor_is_cloexec(&socket) {
        return Err(AncillaryError::NotCloexec);
    }
    if get_socket_int(&socket, libc::SO_DOMAIN)? != libc::AF_UNIX
        || get_socket_int(&socket, libc::SO_TYPE)? != libc::SOCK_SEQPACKET
    {
        return Err(AncillaryError::InvalidSocket);
    }
    set_and_verify_socket_bool(&socket, libc::SO_PASSCRED)?;
    set_and_verify_socket_bool(&socket, libc::SO_PASSPIDFD)?;
    Ok(socket)
}

pub(super) fn recv_sender_packet(
    socket: &OwnedFd,
    payload: &mut [u8],
) -> Result<ReceivedSenderPacket, AncillaryError> {
    let mut control = AlignedControl::zeroed();
    let (payload_len, flags, control_len, oversized_control) = loop {
        control.bytes.fill(0);
        let mut iovec = libc::iovec {
            iov_base: payload.as_mut_ptr().cast(),
            iov_len: payload.len(),
        };
        // SAFETY: A zeroed msghdr is a valid starting value. Every pointer and
        // length used by recvmsg below is then set to live, writable storage for
        // the duration of the call.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_iov = &raw mut iovec;
        message.msg_iovlen = 1;
        message.msg_control = control.bytes.as_mut_ptr().cast();
        message.msg_controllen = control.bytes.len();

        // SAFETY: socket is owned and live, message points only to the caller's
        // payload and the aligned fixed control buffer, and both outlive the
        // syscall. MSG_CMSG_CLOEXEC requests atomic close-on-exec installation.
        let received =
            unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC) };
        if received < 0 {
            match classify_recv_errno(last_errno()) {
                RecvFailure::Retry => {
                    #[cfg(test)]
                    OBSERVED_EINTR_RETRIES.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                RecvFailure::Return(error) => return Err(error),
            }
        }
        let payload_len = usize::try_from(received).map_err(|_| AncillaryError::Io)?;
        let oversized_control = message.msg_controllen > control.bytes.len();
        let control_len = message.msg_controllen.min(control.bytes.len());
        break (
            payload_len,
            message.msg_flags,
            control_len,
            oversized_control,
        );
    };

    let mut parsed = parse_control(&control.bytes[..control_len], &mut OwnedAdopter);
    if oversized_control {
        parsed.facts.mark(ParseFacts::MALFORMED);
    }
    control.bytes.fill(0);
    finish_packet(parsed, payload_len, flags, payload.len())
}

pub(super) fn peer_pidfd(socket: BorrowedFd<'_>) -> Result<PeerPidfd, AncillaryError> {
    let mut raw: libc::c_int = -1;
    let mut length =
        libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| AncillaryError::Io)?;
    // SAFETY: raw and length are writable values of the exact getsockopt ABI
    // types, and socket remains borrowed for the duration of the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&raw mut raw).cast(),
            &raw mut length,
        )
    };

    // Adopt a returned nonnegative descriptor before inspecting any other
    // result so an anomalous length or status cannot leak it. A negative value
    // is not a descriptor and is never adopted or closed.
    let mut adopter = OwnedAdopter;
    let guard = (raw >= 0).then(|| adopter.adopt(raw));
    if result < 0 {
        drop(guard);
        return Err(classify_socket_errno(last_errno()));
    }
    if usize::try_from(length).ok() != Some(size_of::<libc::c_int>()) {
        return Err(AncillaryError::MalformedControl);
    }
    let guard = guard.ok_or(AncillaryError::PidfdUnavailable)?;
    if !guard.cloexec {
        return Err(AncillaryError::NotCloexec);
    }
    Ok(PeerPidfd {
        descriptor: guard.descriptor,
    })
}

fn finish_packet(
    mut parsed: ParsedControl<OwnedGuard>,
    payload_len: usize,
    flags: libc::c_int,
    payload_capacity: usize,
) -> Result<ReceivedSenderPacket, AncillaryError> {
    if flags & libc::MSG_TRUNC != 0 || payload_len > payload_capacity {
        return Err(AncillaryError::PayloadTruncated);
    }
    if flags & libc::MSG_CTRUNC != 0 {
        return Err(AncillaryError::ControlTruncated);
    }
    if parsed.facts.has(ParseFacts::MALFORMED) || parsed.pidfds.overflow || parsed.rights.overflow {
        return Err(AncillaryError::MalformedControl);
    }
    if parsed.facts.has(ParseFacts::UNKNOWN) {
        return Err(AncillaryError::UnknownControl);
    }
    if parsed.facts.has(ParseFacts::RIGHTS_SEEN) {
        return Err(AncillaryError::RightsForbidden);
    }
    match parsed.credential_count {
        0 => return Err(AncillaryError::MissingCredentials),
        1 => {}
        _ => return Err(AncillaryError::DuplicateCredentials),
    }
    match parsed.pidfd_items {
        0 => return Err(AncillaryError::MissingPidfd),
        1 => {}
        _ => return Err(AncillaryError::DuplicatePidfd),
    }
    if parsed.facts.has(ParseFacts::NEGATIVE_PIDFD) {
        return Err(AncillaryError::PidfdUnavailable);
    }
    if parsed.pidfds.len != 1 {
        return Err(AncillaryError::PidfdUnavailable);
    }
    if parsed
        .pidfds
        .iter()
        .chain(parsed.rights.iter())
        .any(|guard| !guard.cloexec)
    {
        return Err(AncillaryError::NotCloexec);
    }

    let raw_credentials = parsed
        .credentials
        .ok_or(AncillaryError::MissingCredentials)?;
    if raw_credentials.pid <= 0 {
        return Err(AncillaryError::InvalidCredentials);
    }
    // The strictly-positive check precedes construction, so PID 0 and negative
    // namespace-invisibility values never enter the nonzero type.
    let pid = NonZeroI32::new(raw_credentials.pid).ok_or(AncillaryError::InvalidCredentials)?;
    let pidfd = parsed
        .pidfds
        .take_single()
        .ok_or(AncillaryError::PidfdUnavailable)?;
    Ok(ReceivedSenderPacket {
        payload_len,
        credentials: KernelSenderCredentials {
            pid,
            uid: raw_credentials.uid,
            gid: raw_credentials.gid,
        },
        sender_pidfd: KernelSenderPidfd {
            descriptor: pidfd.descriptor,
        },
        return_flags: ReturnFlags(flags),
    })
}

fn parse_control<A: DescriptorAdopter>(control: &[u8], adopter: &mut A) -> ParsedControl<A::Guard> {
    let mut parsed = ParsedControl::default();
    let mut offset = 0usize;
    while offset < control.len() {
        let remaining = control.len() - offset;
        if remaining < size_of::<RawCmsgHeader>() {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        }
        let header = read_raw_cmsg_header(&control[offset..]);
        if header.length < HEADER_LEN {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        }
        let declared_len = header.length;
        let available_len = declared_len.min(remaining);
        if declared_len > remaining {
            parsed.facts.mark(ParseFacts::MALFORMED);
        }
        let Some(payload_start) = offset.checked_add(HEADER_LEN) else {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        };
        let Some(payload_end) = offset.checked_add(available_len) else {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        };
        if payload_start > payload_end {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        }
        parse_message(
            header.level,
            header.kind,
            &control[payload_start..payload_end],
            adopter,
            &mut parsed,
        );

        let Some(declared_end) = offset.checked_add(declared_len) else {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        };
        if declared_end > control.len() {
            break;
        }
        let Some(aligned_len) = checked_cmsg_align(declared_len) else {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        };
        let Some(next) = offset.checked_add(aligned_len) else {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        };
        if next > control.len() {
            if declared_end == control.len() {
                offset = control.len();
                continue;
            }
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        }
        if next == offset {
            parsed.facts.mark(ParseFacts::MALFORMED);
            break;
        }
        offset = next;
    }
    parsed
}

fn parse_message<A: DescriptorAdopter>(
    level: libc::c_int,
    kind: libc::c_int,
    payload: &[u8],
    adopter: &mut A,
    parsed: &mut ParsedControl<A::Guard>,
) {
    if level != libc::SOL_SOCKET {
        parsed.facts.mark(ParseFacts::UNKNOWN);
        return;
    }
    match kind {
        libc::SCM_CREDENTIALS => {
            parsed.credential_count = parsed.credential_count.saturating_add(1);
            if payload.len() != size_of::<RawCredentials>() {
                parsed.facts.mark(ParseFacts::MALFORMED);
            }
            if payload.len() >= size_of::<RawCredentials>() && parsed.credentials.is_none() {
                parsed.credentials = Some(read_raw_credentials(payload));
            }
        }
        SCM_PIDFD => {
            if payload.len() != size_of::<libc::c_int>() {
                parsed.facts.mark(ParseFacts::MALFORMED);
            }
            // SCM_PIDFD has exactly one descriptor-or-negated-errno payload.
            // Even when a malformed cmsg_len exposes padding or following
            // bytes, only this first complete integer is known to carry a
            // kernel-installed descriptor and may be adopted.
            if payload.len() >= size_of::<libc::c_int>() {
                let raw = read_c_int(payload);
                parsed.pidfd_items = parsed.pidfd_items.saturating_add(1);
                if raw >= 0 {
                    parsed.pidfds.push(adopter.adopt(raw));
                } else {
                    parsed.facts.mark(ParseFacts::NEGATIVE_PIDFD);
                }
            }
        }
        libc::SCM_RIGHTS => {
            parsed.facts.mark(ParseFacts::RIGHTS_SEEN);
            if !payload.len().is_multiple_of(size_of::<libc::c_int>()) {
                parsed.facts.mark(ParseFacts::MALFORMED);
            }
            for chunk in payload.chunks_exact(size_of::<libc::c_int>()) {
                let raw = read_c_int(chunk);
                if raw >= 0 {
                    parsed.rights.push(adopter.adopt(raw));
                } else {
                    parsed.facts.mark(ParseFacts::MALFORMED);
                }
            }
        }
        _ => parsed.facts.mark(ParseFacts::UNKNOWN),
    }
}

fn read_c_int(bytes: &[u8]) -> libc::c_int {
    let bytes: [u8; size_of::<libc::c_int>()] = bytes[..size_of::<libc::c_int>()]
        .try_into()
        .expect("caller checked c_int width");
    libc::c_int::from_ne_bytes(bytes)
}

fn read_size_t(bytes: &[u8]) -> libc::size_t {
    let bytes: [u8; size_of::<libc::size_t>()] = bytes[..size_of::<libc::size_t>()]
        .try_into()
        .expect("caller checked size_t width");
    libc::size_t::from_ne_bytes(bytes)
}

fn read_pid_t(bytes: &[u8]) -> libc::pid_t {
    let bytes: [u8; size_of::<libc::pid_t>()] = bytes[..size_of::<libc::pid_t>()]
        .try_into()
        .expect("caller checked pid_t width");
    libc::pid_t::from_ne_bytes(bytes)
}

fn read_uid_t(bytes: &[u8]) -> libc::uid_t {
    let bytes: [u8; size_of::<libc::uid_t>()] = bytes[..size_of::<libc::uid_t>()]
        .try_into()
        .expect("caller checked uid_t width");
    libc::uid_t::from_ne_bytes(bytes)
}

fn read_gid_t(bytes: &[u8]) -> libc::gid_t {
    let bytes: [u8; size_of::<libc::gid_t>()] = bytes[..size_of::<libc::gid_t>()]
        .try_into()
        .expect("caller checked gid_t width");
    libc::gid_t::from_ne_bytes(bytes)
}

fn read_raw_cmsg_header(bytes: &[u8]) -> RawCmsgHeader {
    debug_assert!(bytes.len() >= size_of::<RawCmsgHeader>());
    let length = std::mem::offset_of!(RawCmsgHeader, length);
    let level = std::mem::offset_of!(RawCmsgHeader, level);
    let kind = std::mem::offset_of!(RawCmsgHeader, kind);
    RawCmsgHeader {
        length: read_size_t(&bytes[length..]),
        level: read_c_int(&bytes[level..]),
        kind: read_c_int(&bytes[kind..]),
    }
}

fn read_raw_credentials(bytes: &[u8]) -> RawCredentials {
    debug_assert!(bytes.len() >= size_of::<RawCredentials>());
    let pid = std::mem::offset_of!(RawCredentials, pid);
    let uid = std::mem::offset_of!(RawCredentials, uid);
    let gid = std::mem::offset_of!(RawCredentials, gid);
    RawCredentials {
        pid: read_pid_t(&bytes[pid..]),
        uid: read_uid_t(&bytes[uid..]),
        gid: read_gid_t(&bytes[gid..]),
    }
}

fn checked_cmsg_align(length: usize) -> Option<usize> {
    length
        .checked_add(align_of::<usize>() - 1)
        .map(|value| value & !(align_of::<usize>() - 1))
}

fn set_and_verify_socket_bool(socket: &OwnedFd, option: libc::c_int) -> Result<(), AncillaryError> {
    let enabled: libc::c_int = 1;
    let length =
        libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| AncillaryError::Io)?;
    // SAFETY: enabled is a live c_int with the exact length expected for these
    // SOL_SOCKET boolean options; socket remains owned during the call.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw const enabled).cast(),
            length,
        )
    };
    if result < 0 {
        return Err(classify_socket_errno(last_errno()));
    }
    if get_socket_int(socket, option)? != 1 {
        return Err(AncillaryError::UnsupportedKernel);
    }
    Ok(())
}

fn get_socket_int(socket: &OwnedFd, option: libc::c_int) -> Result<libc::c_int, AncillaryError> {
    let mut value: libc::c_int = 0;
    let mut length =
        libc::socklen_t::try_from(size_of::<libc::c_int>()).map_err(|_| AncillaryError::Io)?;
    // SAFETY: value and length are writable values of the exact getsockopt ABI
    // types, and socket remains owned during the call.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            option,
            (&raw mut value).cast(),
            &raw mut length,
        )
    };
    if result < 0 {
        return Err(classify_socket_errno(last_errno()));
    }
    if usize::try_from(length).ok() != Some(size_of::<libc::c_int>()) {
        return Err(AncillaryError::Io);
    }
    Ok(value)
}

fn descriptor_is_cloexec(descriptor: &OwnedFd) -> bool {
    // SAFETY: F_GETFD reads flags from a live owned descriptor and requires no
    // variadic argument.
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
    flags >= 0 && flags & libc::FD_CLOEXEC != 0
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RecvFailure {
    Retry,
    Return(AncillaryError),
}

const fn classify_recv_errno(errno: libc::c_int) -> RecvFailure {
    match errno {
        libc::EINTR => RecvFailure::Retry,
        libc::EAGAIN => RecvFailure::Return(AncillaryError::WouldBlock),
        libc::ENOPROTOOPT | libc::EINVAL => RecvFailure::Return(AncillaryError::UnsupportedKernel),
        _ => RecvFailure::Return(AncillaryError::Io),
    }
}

const fn classify_socket_errno(errno: libc::c_int) -> AncillaryError {
    match errno {
        libc::ENOPROTOOPT | libc::EINVAL => AncillaryError::UnsupportedKernel,
        _ => AncillaryError::Io,
    }
}

fn last_errno() -> libc::c_int {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::mem::MaybeUninit;
    use std::os::fd::{AsFd, IntoRawFd};
    use std::rc::Rc;
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
    struct DescriptorEvents {
        adopted: usize,
        dropped: usize,
        transferred: usize,
    }

    #[derive(Default)]
    struct ModelLedger {
        events: BTreeMap<libc::c_int, DescriptorEvents>,
    }

    #[derive(Clone, Default)]
    struct ModelAdopter {
        ledger: Rc<RefCell<ModelLedger>>,
    }

    struct ModelGuard {
        raw: libc::c_int,
        ledger: Rc<RefCell<ModelLedger>>,
    }

    impl ModelGuard {
        fn record_transfer(&self) {
            self.ledger
                .borrow_mut()
                .events
                .entry(self.raw)
                .or_default()
                .transferred += 1;
        }
    }

    impl Drop for ModelGuard {
        fn drop(&mut self) {
            self.ledger
                .borrow_mut()
                .events
                .entry(self.raw)
                .or_default()
                .dropped += 1;
        }
    }

    impl ModelAdopter {
        fn events(&self) -> BTreeMap<libc::c_int, DescriptorEvents> {
            self.ledger.borrow().events.clone()
        }

        fn assert_exactly_once(&self, expected: &[libc::c_int], transferred: &[libc::c_int]) {
            let mut expected_events = BTreeMap::new();
            for raw in expected {
                let events = expected_events
                    .entry(*raw)
                    .or_insert(DescriptorEvents::default());
                events.adopted += 1;
                events.dropped += 1;
            }
            for raw in transferred {
                expected_events.entry(*raw).or_default().transferred += 1;
            }
            assert_eq!(self.events(), expected_events);
        }
    }

    impl DescriptorAdopter for ModelAdopter {
        type Guard = ModelGuard;

        fn adopt(&mut self, raw: libc::c_int) -> Self::Guard {
            self.ledger
                .borrow_mut()
                .events
                .entry(raw)
                .or_default()
                .adopted += 1;
            ModelGuard {
                raw,
                ledger: Rc::clone(&self.ledger),
            }
        }
    }

    fn raw_header_bytes(header: RawCmsgHeader) -> Vec<u8> {
        let mut bytes = vec![0_u8; size_of::<RawCmsgHeader>()];
        let length = std::mem::offset_of!(RawCmsgHeader, length);
        let level = std::mem::offset_of!(RawCmsgHeader, level);
        let kind = std::mem::offset_of!(RawCmsgHeader, kind);
        bytes[length..length + size_of::<libc::size_t>()]
            .copy_from_slice(&header.length.to_ne_bytes());
        bytes[level..level + size_of::<libc::c_int>()].copy_from_slice(&header.level.to_ne_bytes());
        bytes[kind..kind + size_of::<libc::c_int>()].copy_from_slice(&header.kind.to_ne_bytes());
        bytes
    }

    fn raw_credentials_bytes(credentials: RawCredentials) -> Vec<u8> {
        let mut bytes = vec![0_u8; size_of::<RawCredentials>()];
        let pid = std::mem::offset_of!(RawCredentials, pid);
        let uid = std::mem::offset_of!(RawCredentials, uid);
        let gid = std::mem::offset_of!(RawCredentials, gid);
        bytes[pid..pid + size_of::<libc::pid_t>()].copy_from_slice(&credentials.pid.to_ne_bytes());
        bytes[uid..uid + size_of::<libc::uid_t>()].copy_from_slice(&credentials.uid.to_ne_bytes());
        bytes[gid..gid + size_of::<libc::gid_t>()].copy_from_slice(&credentials.gid.to_ne_bytes());
        bytes
    }

    fn cmsg(level: libc::c_int, kind: libc::c_int, payload: &[u8]) -> Vec<u8> {
        let length = HEADER_LEN + payload.len();
        let mut bytes = vec![0; cmsg_align_const(length)];
        let header = RawCmsgHeader {
            length,
            level,
            kind,
        };
        bytes[..size_of::<RawCmsgHeader>()].copy_from_slice(&raw_header_bytes(header));
        bytes[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
        bytes
    }

    fn credentials(pid: libc::pid_t) -> Vec<u8> {
        cmsg(
            libc::SOL_SOCKET,
            libc::SCM_CREDENTIALS,
            &raw_credentials_bytes(RawCredentials {
                pid,
                uid: 1000,
                gid: 1000,
            }),
        )
    }

    fn pidfd(raw: libc::c_int) -> Vec<u8> {
        cmsg(libc::SOL_SOCKET, SCM_PIDFD, &raw.to_ne_bytes())
    }

    fn rights(raw: &[libc::c_int]) -> Vec<u8> {
        let payload: Vec<u8> = raw.iter().flat_map(|fd| fd.to_ne_bytes()).collect();
        cmsg(libc::SOL_SOCKET, libc::SCM_RIGHTS, &payload)
    }

    fn concatenate(messages: &[Vec<u8>]) -> Vec<u8> {
        messages.iter().flatten().copied().collect()
    }

    fn open_raw() -> libc::c_int {
        File::open("/dev/null")
            .expect("open /dev/null")
            .into_raw_fd()
    }

    fn fd_is_open(raw: libc::c_int) -> bool {
        // SAFETY: F_GETFD only queries the integer descriptor and requires no
        // variadic argument. EBADF is the expected closed result.
        unsafe { libc::fcntl(raw, libc::F_GETFD) >= 0 }
    }

    fn clear_cloexec(raw: libc::c_int) {
        // SAFETY: F_SETFD writes flags for a descriptor owned by this test. It
        // remains owned by the control parser immediately afterward.
        assert_eq!(unsafe { libc::fcntl(raw, libc::F_SETFD, 0) }, 0);
    }

    fn fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .expect("read fd directory")
            .count()
    }

    fn receive_control(
        control: &[u8],
        flags: libc::c_int,
    ) -> Result<ReceivedSenderPacket, AncillaryError> {
        finish_packet(parse_control(control, &mut OwnedAdopter), 1, flags, 1)
    }

    fn assert_closed(raw: libc::c_int) {
        assert!(!fd_is_open(raw), "descriptor {raw} remained open");
    }

    #[test]
    fn valid_messages_are_accepted_in_both_orders() {
        for reverse in [false, true] {
            let raw = open_raw();
            let required = [credentials(42), pidfd(raw)];
            let control = if reverse {
                concatenate(&[required[1].clone(), required[0].clone()])
            } else {
                concatenate(&required)
            };
            let packet = receive_control(&control, 0).expect("valid control");
            assert_eq!(packet.credentials().pid().get(), 42);
            assert_eq!(packet.payload_len(), 1);
            assert!(fd_is_open(raw));
            drop(packet);
            assert_closed(raw);
        }
    }

    #[test]
    fn missing_and_duplicate_items_refuse_and_close() {
        let missing_credentials_fd = open_raw();
        assert_eq!(
            receive_control(&pidfd(missing_credentials_fd), 0).unwrap_err(),
            AncillaryError::MissingCredentials
        );
        assert_closed(missing_credentials_fd);

        let missing_pidfd = credentials(42);
        assert_eq!(
            receive_control(&missing_pidfd, 0).unwrap_err(),
            AncillaryError::MissingPidfd
        );

        let duplicate_a = open_raw();
        let duplicate_b = open_raw();
        let duplicate = concatenate(&[credentials(42), pidfd(duplicate_a), pidfd(duplicate_b)]);
        assert_eq!(
            receive_control(&duplicate, 0).unwrap_err(),
            AncillaryError::DuplicatePidfd
        );
        assert_closed(duplicate_a);
        assert_closed(duplicate_b);

        let duplicate_credentials_fd = open_raw();
        let duplicate_credentials = concatenate(&[
            credentials(42),
            credentials(42),
            pidfd(duplicate_credentials_fd),
        ]);
        assert_eq!(
            receive_control(&duplicate_credentials, 0).unwrap_err(),
            AncillaryError::DuplicateCredentials
        );
        assert_closed(duplicate_credentials_fd);
    }

    #[test]
    fn every_control_refusal_restores_the_exact_fd_census() {
        let baseline = fd_count();
        let raw = open_raw();
        assert_eq!(
            receive_control(&pidfd(raw), 0).unwrap_err(),
            AncillaryError::MissingCredentials
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        assert_eq!(
            receive_control(&credentials(42), 0).unwrap_err(),
            AncillaryError::MissingPidfd
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let raw = open_raw();
        let duplicate_credentials = concatenate(&[credentials(42), credentials(42), pidfd(raw)]);
        assert_eq!(
            receive_control(&duplicate_credentials, 0).unwrap_err(),
            AncillaryError::DuplicateCredentials
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let first = open_raw();
        let second = open_raw();
        let duplicate_pidfd = concatenate(&[credentials(42), pidfd(first), pidfd(second)]);
        assert_eq!(
            receive_control(&duplicate_pidfd, 0).unwrap_err(),
            AncillaryError::DuplicatePidfd
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        assert_eq!(
            receive_control(&concatenate(&[credentials(42), pidfd(-libc::EMFILE)]), 0).unwrap_err(),
            AncillaryError::PidfdUnavailable
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let raw = open_raw();
        assert_eq!(
            receive_control(&concatenate(&[credentials(0), pidfd(raw)]), 0).unwrap_err(),
            AncillaryError::InvalidCredentials
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let raw = open_raw();
        clear_cloexec(raw);
        assert_eq!(
            receive_control(&concatenate(&[credentials(42), pidfd(raw)]), 0).unwrap_err(),
            AncillaryError::NotCloexec
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let pid = open_raw();
        let right = open_raw();
        assert_eq!(
            receive_control(
                &concatenate(&[credentials(42), pidfd(pid), rights(&[right])]),
                0,
            )
            .unwrap_err(),
            AncillaryError::RightsForbidden
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let raw = open_raw();
        let unknown = cmsg(libc::SOL_SOCKET, 0x5a5a, &[0; 4]);
        assert_eq!(
            receive_control(&concatenate(&[credentials(42), pidfd(raw), unknown]), 0).unwrap_err(),
            AncillaryError::UnknownControl
        );
        assert_eq!(fd_count(), baseline);

        let baseline = fd_count();
        let raw = open_raw();
        let mut malformed = concatenate(&[credentials(42), pidfd(raw)]);
        malformed.push(0);
        assert_eq!(
            receive_control(&malformed, 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
        assert_eq!(fd_count(), baseline);

        for (flags, expected) in [
            (libc::MSG_TRUNC, AncillaryError::PayloadTruncated),
            (libc::MSG_CTRUNC, AncillaryError::ControlTruncated),
        ] {
            let baseline = fd_count();
            let raw = open_raw();
            assert_eq!(
                receive_control(&concatenate(&[credentials(42), pidfd(raw)]), flags).unwrap_err(),
                expected
            );
            assert_eq!(fd_count(), baseline);
        }

        let baseline = fd_count();
        let short_pidfd = cmsg(libc::SOL_SOCKET, SCM_PIDFD, &[0; 3]);
        assert_eq!(
            receive_control(&concatenate(&[credentials(42), short_pidfd]), 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn misaligned_start_storage_is_parsed_without_typed_dereference() {
        let baseline = fd_count();
        let raw = open_raw();
        let control = concatenate(&[credentials(42), pidfd(raw)]);
        let mut storage = vec![0_u8; control.len() + 1];
        storage[1..].copy_from_slice(&control);
        assert_ne!(
            storage[1..]
                .as_ptr()
                .align_offset(align_of::<RawCmsgHeader>()),
            0
        );
        let packet = receive_control(&storage[1..], 0).expect("misaligned byte storage");
        drop(packet);
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn checked_arithmetic_overflow_refuses_after_descriptor_drain() {
        assert!(checked_cmsg_align(usize::MAX).is_none());
        assert!(usize::MAX.checked_add(HEADER_LEN).is_none());

        let baseline = fd_count();
        let raw = open_raw();
        let mut overflowing = pidfd(raw);
        let length = std::mem::offset_of!(RawCmsgHeader, length);
        overflowing[length..length + size_of::<usize>()].copy_from_slice(&usize::MAX.to_ne_bytes());
        let control = concatenate(&[credentials(42), overflowing]);
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn negative_pidfd_is_never_adopted() {
        for raw in [-libc::EMFILE, -libc::ENFILE] {
            let control = concatenate(&[credentials(42), pidfd(raw)]);
            let mut adopter = ModelAdopter::default();
            let parsed = parse_control(&control, &mut adopter);
            assert!(parsed.facts.has(ParseFacts::NEGATIVE_PIDFD));
            assert_eq!(parsed.pidfd_items, 1);
            drop(parsed);
            adopter.assert_exactly_once(&[], &[]);
        }
        assert_eq!(
            receive_control(&concatenate(&[credentials(42), pidfd(-libc::EMFILE)]), 0).unwrap_err(),
            AncillaryError::PidfdUnavailable
        );
    }

    #[test]
    fn descriptor_zero_reaches_the_adopter() {
        let mut adopter = ModelAdopter::default();
        let parsed = parse_control(&pidfd(0), &mut adopter);
        assert_eq!(parsed.pidfd_items, 1);
        drop(parsed);
        adopter.assert_exactly_once(&[0], &[]);
    }

    #[test]
    fn zero_and_negative_credential_pid_refuse_before_nonzero() {
        for pid in [0, -1] {
            let raw = open_raw();
            let control = concatenate(&[credentials(pid), pidfd(raw)]);
            assert_eq!(
                receive_control(&control, 0).unwrap_err(),
                AncillaryError::InvalidCredentials
            );
            assert_closed(raw);
        }
    }

    #[test]
    fn rights_are_drained_before_refusal() {
        let baseline = fd_count();
        let pid = open_raw();
        let right_a = open_raw();
        let right_b = open_raw();
        let control = concatenate(&[
            rights(&[right_a]),
            credentials(42),
            rights(&[right_b]),
            pidfd(pid),
        ]);
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::RightsForbidden
        );
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn maximum_rights_are_drained_exactly_once() {
        let baseline = fd_count();
        let pid = open_raw();
        let all_rights: Vec<_> = (0..SCM_MAX_FD).map(|_| open_raw()).collect();
        let control = concatenate(&[credentials(42), pidfd(pid), rights(&all_rights)]);
        assert_eq!(control.len(), CONTROL_CAPACITY);
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::RightsForbidden
        );
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn truncation_flags_are_checked_after_descriptor_drain() {
        for (flags, expected) in [
            (libc::MSG_TRUNC, AncillaryError::PayloadTruncated),
            (libc::MSG_CTRUNC, AncillaryError::ControlTruncated),
        ] {
            let baseline = fd_count();
            let pid = open_raw();
            let right = open_raw();
            let control = concatenate(&[credentials(42), pidfd(pid), rights(&[right])]);
            assert_eq!(receive_control(&control, flags).unwrap_err(), expected);
            assert_eq!(fd_count(), baseline);
        }
    }

    #[test]
    fn oversized_and_trailing_control_refuse_after_safe_drain() {
        let raw = open_raw();
        let mut control = pidfd(raw);
        let oversized = control.len() + 128;
        control[..size_of::<usize>()].copy_from_slice(&oversized.to_ne_bytes());
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
        assert_closed(raw);

        let trailing_raw = open_raw();
        let mut trailing = concatenate(&[credentials(42), pidfd(trailing_raw)]);
        trailing.push(0);
        assert_eq!(
            receive_control(&trailing, 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
        assert_closed(trailing_raw);
    }

    #[test]
    fn unknown_and_misaligned_messages_refuse() {
        let raw = open_raw();
        let unknown = cmsg(libc::SOL_SOCKET, 0x5a5a, &[1, 2, 3, 4]);
        let control = concatenate(&[credentials(42), pidfd(raw), unknown]);
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::UnknownControl
        );
        assert_closed(raw);

        let mut malformed = vec![0; size_of::<RawCmsgHeader>()];
        let header = RawCmsgHeader {
            length: HEADER_LEN - 1,
            level: libc::SOL_SOCKET,
            kind: SCM_PIDFD,
        };
        malformed.copy_from_slice(&raw_header_bytes(header));
        assert_eq!(
            receive_control(&malformed, 0).unwrap_err(),
            AncillaryError::MalformedControl
        );
    }

    #[test]
    fn absent_cloexec_refuses_and_closes() {
        let raw = open_raw();
        clear_cloexec(raw);
        let control = concatenate(&[credentials(42), pidfd(raw)]);
        assert_eq!(
            receive_control(&control, 0).unwrap_err(),
            AncillaryError::NotCloexec
        );
        assert_closed(raw);
    }

    #[test]
    fn retry_and_old_kernel_errors_are_fixed_categories() {
        let baseline = fd_count();
        assert_eq!(classify_recv_errno(libc::EINTR), RecvFailure::Retry);
        assert_eq!(
            classify_recv_errno(libc::EAGAIN),
            RecvFailure::Return(AncillaryError::WouldBlock)
        );
        for errno in [libc::ENOPROTOOPT, libc::EINVAL] {
            assert_eq!(
                classify_recv_errno(errno),
                RecvFailure::Return(AncillaryError::UnsupportedKernel)
            );
            assert_eq!(
                classify_socket_errno(errno),
                AncillaryError::UnsupportedKernel
            );
        }
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn arbitrary_parser_fuzz_balances_every_adopted_guard() {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        for length in 0..=CONTROL_CAPACITY {
            let mut bytes = vec![0_u8; length];
            for byte in &mut bytes {
                state ^= state << 7;
                state ^= state >> 9;
                state ^= state << 8;
                *byte = state.to_le_bytes()[0];
            }
            let mut adopter = ModelAdopter::default();
            let parsed = parse_control(&bytes, &mut adopter);
            drop(parsed);
            for (raw, events) in adopter.events() {
                assert!(raw >= 0);
                assert_eq!(events.adopted, events.dropped);
                assert_eq!(events.transferred, 0);
            }
        }
    }

    #[test]
    fn structured_mixed_control_fuzz_has_exact_ownership_oracle() {
        let mut state = 0xa076_1d64_78bd_642f_u64;
        for iteration in 0..512_i32 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let base = 10_000 + iteration * 8;
            let pidfd_payload = if state & 1 == 0 {
                pidfd(base)
            } else {
                let mut payload = base.to_ne_bytes().to_vec();
                payload.extend_from_slice(&(base + 7).to_ne_bytes());
                cmsg(libc::SOL_SOCKET, SCM_PIDFD, &payload)
            };
            let expected = [base, base + 1, base + 2];
            let mut messages = vec![
                credentials(if state & 2 == 0 { 42 } else { 0 }),
                pidfd_payload,
                rights(&[base + 1, -libc::EBADF, base + 2]),
                cmsg(libc::SOL_SOCKET, 0x5a5a, &(base + 3).to_ne_bytes()),
                pidfd(-libc::EMFILE),
            ];
            let message_count = messages.len();
            messages.rotate_left(usize::try_from(state).expect("u64 fits usize") % message_count);
            let mut control = concatenate(&messages);
            if state & 4 != 0 {
                control.push(0xa5);
            }
            let mut adopter = ModelAdopter::default();
            let parsed = parse_control(&control, &mut adopter);
            drop(parsed);
            adopter.assert_exactly_once(&expected, &[]);
        }
    }

    #[test]
    fn successful_model_transfer_is_recorded_once() {
        let mut adopter = ModelAdopter::default();
        let mut parsed = parse_control(&concatenate(&[credentials(42), pidfd(77)]), &mut adopter);
        let guard = parsed.pidfds.take_single().expect("one modeled pidfd");
        guard.record_transfer();
        drop(parsed);
        drop(guard);
        adopter.assert_exactly_once(&[77], &[77]);
    }

    #[test]
    fn structured_control_fuzz_restores_fd_census() {
        let mut state = 0xd1b5_4a32_d192_ed03_u64;
        for _ in 0..256 {
            let baseline = fd_count();
            let raw = open_raw();
            let mut message = pidfd(raw);
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let extra = usize::try_from(state & 31).expect("bounded");
            let declared = message.len().saturating_add(extra);
            message[..size_of::<usize>()].copy_from_slice(&declared.to_ne_bytes());
            let _result = receive_control(&message, 0);
            assert_eq!(fd_count(), baseline);
        }
    }

    #[test]
    fn native_unknown_cmsg_is_refused_by_kernel_or_receiver() {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

        let baseline = fd_count();
        {
            let (receiver, sender) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let mut receiver =
                crate::ConfiguredSeqpacketReceiver::configure(receiver).expect("configure");
            let unknown = cmsg(libc::SOL_SOCKET, 0x5a5a, &[1, 2, 3, 4]);
            let mut control = AlignedControl::zeroed();
            control.bytes[..unknown.len()].copy_from_slice(&unknown);
            let mut payload = [0x41_u8];
            let mut iovec = libc::iovec {
                iov_base: payload.as_mut_ptr().cast(),
                iov_len: payload.len(),
            };
            // SAFETY: The zeroed header is populated with live payload and
            // aligned control storage which both outlive sendmsg below.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &raw mut iovec;
            message.msg_iovlen = 1;
            message.msg_control = control.bytes.as_mut_ptr().cast();
            message.msg_controllen = unknown.len();
            // SAFETY: sender is live and the complete msghdr references only
            // initialized storage for the duration of this native injection.
            let sent = unsafe {
                libc::sendmsg(sender.as_raw_fd(), &raw const message, libc::MSG_NOSIGNAL)
            };
            if sent < 0 {
                let errno = last_errno();
                assert!(matches!(errno, libc::EINVAL | libc::ENOPROTOOPT));
                eprintln!("native-unknown-cmsg: kernel-refused-unsupported-control");
            } else {
                assert_eq!(sent, 1);
                let mut received_payload = [0_u8; 1];
                assert_eq!(
                    receiver
                        .recv_sender_packet(&mut received_payload)
                        .unwrap_err(),
                    AncillaryError::UnknownControl
                );
                eprintln!("native-unknown-cmsg: receiver-refused");
            }
        }
        assert_eq!(fd_count(), baseline);
    }

    #[test]
    fn native_small_control_ctrunc_closes_installed_descriptors() {
        use rustix::io::IoSlice;
        use rustix::net::{
            AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags,
            SocketType, sendmsg, socketpair,
        };

        #[allow(clippy::cast_possible_truncation)]
        // SAFETY: These fixed payload sizes are small, representable cmsg
        // widths. The deliberately short rights capacity is a test-only
        // syscall shim for observing real MSG_CTRUNC behavior.
        const SMALL_CONTROL_CAPACITY: usize = unsafe {
            libc::CMSG_SPACE(size_of::<RawCredentials>() as u32) as usize
                + libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize
                + libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize
        };
        #[repr(C)]
        struct SmallAlignedControl {
            align: [libc::cmsghdr; 0],
            bytes: [u8; SMALL_CONTROL_CAPACITY],
        }

        let baseline = fd_count();
        {
            let (receiver, sender) = socketpair(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC,
                None,
            )
            .expect("socketpair");
            let receiver = configure_receiver(receiver).expect("configure receiver");
            let source = File::open("/dev/null").expect("open rights source");
            let rights = [source.as_fd(); 4];
            let mut send_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
            let mut ancillary = SendAncillaryBuffer::new(&mut send_space);
            assert!(ancillary.push(SendAncillaryMessage::ScmRights(&rights)));
            assert_eq!(
                sendmsg(
                    &sender,
                    &[IoSlice::new(b"ctrunc")],
                    &mut ancillary,
                    SendFlags::NOSIGNAL,
                )
                .expect("send rights"),
                6
            );

            let mut payload = [0_u8; 16];
            let mut control = SmallAlignedControl {
                align: [],
                bytes: [0; SMALL_CONTROL_CAPACITY],
            };
            let mut iovec = libc::iovec {
                iov_base: payload.as_mut_ptr().cast(),
                iov_len: payload.len(),
            };
            // SAFETY: The zeroed header is populated with live payload and
            // aligned writable control storage which outlive recvmsg.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &raw mut iovec;
            message.msg_iovlen = 1;
            message.msg_control = control.bytes.as_mut_ptr().cast();
            message.msg_controllen = control.bytes.len();
            // SAFETY: receiver is live and the complete msghdr references only
            // writable storage for the duration of this native syscall shim.
            let received_count = unsafe {
                libc::recvmsg(
                    receiver.as_raw_fd(),
                    &raw mut message,
                    libc::MSG_CMSG_CLOEXEC,
                )
            };
            assert_eq!(received_count, 6);
            assert_ne!(message.msg_flags & libc::MSG_CTRUNC, 0);
            let control_len = message.msg_controllen.min(control.bytes.len());
            let parsed = parse_control(&control.bytes[..control_len], &mut OwnedAdopter);
            assert_eq!(
                finish_packet(
                    parsed,
                    usize::try_from(received_count).expect("positive receive"),
                    message.msg_flags,
                    payload.len(),
                )
                .unwrap_err(),
                AncillaryError::ControlTruncated
            );
            eprintln!("native-ctrunc: observed-and-cleaned-with-exact-fd-census");
        }
        assert_eq!(fd_count(), baseline);
    }

    extern "C" fn no_op_signal_handler(_signal: libc::c_int) {}

    struct SignalActionRestore {
        signal: libc::c_int,
        old: libc::sigaction,
    }

    impl Drop for SignalActionRestore {
        fn drop(&mut self) {
            // SAFETY: old was returned by a successful sigaction for this
            // signal in the same isolated test process and remains initialized.
            let _ =
                unsafe { libc::sigaction(self.signal, &raw const self.old, std::ptr::null_mut()) };
        }
    }

    #[test]
    #[ignore = "run alone because signal disposition is process-global"]
    fn native_eintr_is_observed_and_retried() {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};

        // SAFETY: A zeroed sigaction is initialized below before installation.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = no_op_signal_handler as usize;
        action.sa_flags = 0;
        // SAFETY: action.sa_mask is live writable storage of the exact ABI type.
        assert_eq!(unsafe { libc::sigemptyset(&raw mut action.sa_mask) }, 0);
        // SAFETY: old is writable sigaction storage populated by sigaction.
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both action pointers are valid for the duration of the call.
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGUSR1, &raw const action, &raw mut old) },
            0
        );
        let _restore = SignalActionRestore {
            signal: libc::SIGUSR1,
            old,
        };
        OBSERVED_EINTR_RETRIES.store(0, Ordering::Relaxed);

        let (receiver, sender) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let mut receiver =
            crate::ConfiguredSeqpacketReceiver::configure(receiver).expect("configure");
        // SAFETY: pthread_self returns the live identity of this test thread.
        let receiving_thread = unsafe { libc::pthread_self() };
        let barrier = Arc::new(Barrier::new(2));
        let signal_barrier = Arc::clone(&barrier);
        let signaler = thread::spawn(move || {
            signal_barrier.wait();
            thread::sleep(Duration::from_millis(50));
            // SAFETY: receiving_thread stays live and joined until this thread
            // has delivered SIGUSR1; the installed handler has no side effects.
            assert_eq!(
                unsafe { libc::pthread_kill(receiving_thread, libc::SIGUSR1) },
                0
            );
            thread::sleep(Duration::from_millis(50));
            assert_eq!(rustix::io::write(&sender, b"after-eintr"), Ok(11));
        });
        barrier.wait();
        let mut payload = [0_u8; 32];
        let packet = receiver
            .recv_sender_packet(&mut payload)
            .expect("receive after actual EINTR");
        signaler.join().expect("signaler thread");
        assert_eq!(&payload[..packet.payload_len()], b"after-eintr");
        assert_eq!(OBSERVED_EINTR_RETRIES.load(Ordering::Relaxed), 1);
        eprintln!("native-eintr: observed-and-retried");
    }

    struct RestoreStdin;

    impl Drop for RestoreStdin {
        fn drop(&mut self) {
            // SAFETY: Duplicating the live stdout descriptor onto descriptor
            // zero restores a valid process-global stdin slot for the harness.
            let _ = unsafe { libc::dup2(libc::STDOUT_FILENO, libc::STDIN_FILENO) };
        }
    }

    #[test]
    #[ignore = "run alone to avoid process-global descriptor-zero races"]
    fn actual_descriptor_zero_is_owned_and_closed() {
        // SAFETY: This ignored test is run in an isolated test process. It
        // intentionally frees descriptor zero before opening the test file.
        let _ = unsafe { libc::close(libc::STDIN_FILENO) };
        let _restore = RestoreStdin;
        let raw = open_raw();
        assert_eq!(raw, 0);
        let packet = receive_control(&concatenate(&[credentials(42), pidfd(raw)]), 0)
            .expect("fd zero is valid");
        drop(packet);
        assert_closed(raw);
    }

    #[test]
    #[ignore = "run alone to reserve descriptor zero for the kernel"]
    fn native_kernel_pidfd_at_descriptor_zero_is_owned() {
        use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
        let (receiver, sender) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC,
            None,
        )
        .expect("socketpair");
        let mut receiver =
            crate::ConfiguredSeqpacketReceiver::configure(receiver).expect("configure receiver");
        // SAFETY: This ignored test runs alone and intentionally reserves the
        // lowest descriptor slot for the kernel-installed SCM_PIDFD result.
        let _ = unsafe { libc::close(libc::STDIN_FILENO) };
        let _restore = RestoreStdin;
        assert_eq!(rustix::io::write(&sender, b"zero"), Ok(4));
        let mut payload = [0_u8; 8];
        let packet = receiver
            .recv_sender_packet(&mut payload)
            .expect("receive fd zero pidfd");
        assert_eq!(packet.sender_pidfd().as_fd().as_raw_fd(), 0);
        drop(packet);
        assert_closed(0);
    }
}
