//! Renderer-side encrypted attachment mechanics, not GUI or parent admission.
use crate::{
    AttachmentStorageV1, LinuxProtocolOwnerV1, LinuxRequestClientV1, PeerRequestEventV1,
    ProtocolQueueResultV1, RequestClientCountsV1, TerminalRetirementV1, ViewControlResultV1,
    clock::ProtocolClock, retained::MetadataCharge,
};
use channel::{LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsPublicIdentityV1};
use contract::{
    command::{UntrustedCommandV1, UntrustedReferenceV1, UntrustedRequestV1},
    response::UntrustedViewV1,
};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{FileType, Mode, OFlags, fcntl_getfl, fstat, makedev, open},
    io::{Errno, FdFlags, fcntl_dupfd_cloexec, fcntl_getfd},
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendFlags, SocketType, UCred, recvmsg, sendmsg, sockopt,
    },
    process::{Pid, PidfdFlags, getegid, geteuid, getgid, getpid, getppid, getuid, pidfd_open},
};
use std::{
    boxed::Box,
    cell::Cell,
    fmt,
    io::{IoSlice, IoSliceMut},
    mem::{self, MaybeUninit},
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
    vec::Vec,
};

const DOMAIN: &[u8] = b"org.wobbegong.client.public-bootstrap.v1";
const CERT: usize = 4096;
const MAX_PACKET: usize = DOMAIN.len() + 1 + 16 + 2 + CERT + 2 + CERT;
static CLAIMED: AtomicBool = AtomicBool::new(false);

#[path = "gui_closure_notice.rs"]
mod closure_notice;
pub use closure_notice::{HistoricalClosureNoticeV1, LinuxClosureNoticeInputV1};

#[path = "gui_content_backing.rs"]
mod content_backing;
pub use content_backing::GuiContentBackingV1;

/// Content-free refusal; no keys, certificates, identifiers or native authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuiPeerErrorV1;
impl fmt::Display for GuiPeerErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("encrypted GUI peer unavailable")
    }
}
impl std::error::Error for GuiPeerErrorV1 {}
type Result<T> = std::result::Result<T, GuiPeerErrorV1>;

/// Transport observation only, never permission to unlock or display a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuiPeerProgressV1 {
    /// Public bootstrap or pinned mutual TLS/suite exchange is pending.
    Starting,
    /// Bounded encrypted requests can be queued; native commands still refuse.
    Encrypted,
}

/// Local queue observation, not command acceptance or a native effect.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GuiCommandQueuedV1 {
    /// The owner assigned this attachment-local sequence number.
    Queued {
        /// Never an authorization token; do not log it.
        request_number: u64,
    },
    /// No request number or queue capacity was consumed.
    Backpressure,
}
impl fmt::Debug for GuiCommandQueuedV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiCommandQueuedV1([REDACTED])")
    }
}

struct Parent {
    process: Pid,
    credentials: UCred,
    expected: UCred,
    pidfd: OwnedFd,
}
impl Parent {
    fn capture(socket: BorrowedFd<'_>) -> Result<Self> {
        let parent = getppid().ok_or(GuiPeerErrorV1)?;
        let credentials = UCred {
            pid: getpid(),
            uid: getuid(),
            gid: getgid(),
        };
        let expected = UCred {
            pid: parent,
            uid: credentials.uid,
            gid: credentials.gid,
        };
        if sockopt::socket_domain(socket).map_err(|_| GuiPeerErrorV1)? != AddressFamily::UNIX
            || sockopt::socket_type(socket).map_err(|_| GuiPeerErrorV1)? != SocketType::SEQPACKET
            || !sockopt::socket_passcred(socket).map_err(|_| GuiPeerErrorV1)?
            || !fcntl_getfl(socket)
                .map_err(|_| GuiPeerErrorV1)?
                .contains(OFlags::NONBLOCK)
            || sockopt::socket_peercred(socket).map_err(|_| GuiPeerErrorV1)? != expected
        {
            return Err(GuiPeerErrorV1);
        }
        let parent = Self {
            process: credentials.pid,
            credentials,
            expected,
            pidfd: pidfd_open(parent, PidfdFlags::NONBLOCK).map_err(|_| GuiPeerErrorV1)?,
        };
        parent.check()?;
        Ok(parent)
    }
    fn check(&self) -> Result<()> {
        if getpid() != self.process
            || getppid() != Some(self.expected.pid)
            || getuid() != self.credentials.uid
            || geteuid() != self.credentials.uid
            || getgid() != self.credentials.gid
            || getegid() != self.credentials.gid
            || self.credentials.uid.is_root()
        {
            return Err(GuiPeerErrorV1);
        }
        let mut fds = [rustix::event::PollFd::new(
            &self.pidfd,
            rustix::event::PollFlags::IN,
        )];
        if rustix::event::poll(
            &mut fds,
            Some(&rustix::time::Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            }),
        )
        .map_err(|_| GuiPeerErrorV1)?
            != 0
        {
            return Err(GuiPeerErrorV1);
        }
        Ok(())
    }
}

struct Reply {
    bytes: Vec<u8>,
    identity: LocalTlsIdentityV1,
    peer: TlsPublicIdentityV1,
    pipes: LinuxPipeDescriptorsV1,
}
enum Phase {
    Offer,
    Reply(Box<Reply>),
    Protocol(Box<LinuxProtocolOwnerV1>),
    Ready(Box<LinuxRequestClientV1>),
}

#[cfg(feature = "linux-renderer-startup-evidence")]
#[path = "gui_renderer.rs"]
mod renderer;

/// Own the renderer-side public bootstrap, local transport key and request client.
///
/// Call `from_inherited_bootstrap` exactly once in the authorized, dedicated
/// single-thread peer entrypoint after exec and before toolkit initialization,
/// threads, other descriptor owners or native operations. It requires the fixed
/// no-argument, empty-environment, root-cwd launcher contract and refuses surplus
/// descriptors before key generation. It duplicates the validated stdin socket
/// into CLOEXEC ownership and replaces stdin with read-only `/dev/null`; no
/// stdin alias remains. Outputs must already be `/dev/null`.
/// The separately named trusted-desktop constructor allows only one validated
/// absolute `WAYLAND_DISPLAY` instead of an empty environment; all other entry
/// checks and the shared once-only claim remain. There is no automatic fallback.
///
/// This checks actual parent credentials, pidfd and ongoing parentage, NOT the
/// parent's installed code, loader, same-UID isolation, display/session or human
/// authorization. Those are independent caller/launcher prerequisites. Non-root
/// real/effective-ID checks do not attest ambient capabilities or supplementary
/// groups; privilege policy remains a prerequisite. A hostile same-user launcher,
/// leaked descriptors, trusted OS compromise or caller-made
/// plaintext copies are outside this component's guarantees. No parent signaling
/// or reaping is performed. A failed entry attempt is terminal for this process.
///
/// All commands/control/views use existing pinned mutual TLS lanes. Public
/// bootstrap carries certificates only; private keys are generated here after
/// the checked offer. One original five-second BOOTTIME allowance spans offer,
/// reply, TLS/suite and request-owner construction; checks continue afterward.
/// Polling/callbacks are cooperative, not preemptible erasure. Any error/unwind
/// closes this peer; no mutable protocol/request owner or key exporter escapes.
/// This is not an actual renderer or a production-enable path.
pub struct LinuxGuiPeerV1 {
    parent: Option<Parent>,
    bootstrap: Option<OwnedFd>,
    clock: Option<ProtocolClock>,
    storage: Option<AttachmentStorageV1>,
    phase: Option<Phase>,
    attachment: [u8; 16],
    next_request: Option<u64>,
    source: Option<Rc<PeerSource>>,
    #[cfg(feature = "linux-renderer-startup-evidence")]
    renderer_startup: bool,
    #[cfg(feature = "linux-renderer-startup-evidence")]
    renderer_reported: bool,
}
impl fmt::Debug for LinuxGuiPeerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxGuiPeerV1([REDACTED])")
    }
}

struct PeerSource {
    current: Cell<bool>,
    _memory: MetadataCharge,
}

/// Opaque comparison with one live GUI peer owner, including after an owner move.
///
/// This grants no view, display, native or output authority. A current checked
/// view is still required for every projection; this handle renews no deadline.
/// It exposes no attachment bytes, request numbers, identifiers or payload.
pub struct GuiPeerSourceBindingV1 {
    source: Rc<PeerSource>,
}
impl GuiPeerSourceBindingV1 {
    pub(crate) const METADATA_BYTES: usize =
        mem::size_of::<PeerSource>() + 2 * mem::size_of::<usize>() + 64;

    /// Check the exact owner under its existing parent, client and clock fences.
    /// A healthy foreign peer returns false and remains usable.
    /// # Errors
    /// Not-ready, closed or uncertain peer state closes that peer as usual.
    pub fn is_current_for(&self, peer: &mut LinuxGuiPeerV1) -> Result<bool> {
        peer.run(|owner| {
            owner.client()?.counts().map_err(|_| GuiPeerErrorV1)?;
            Ok(owner
                .source
                .as_ref()
                .is_some_and(|source| Rc::ptr_eq(&self.source, source) && source.current.get()))
        })
    }
}
impl fmt::Debug for GuiPeerSourceBindingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GuiPeerSourceBindingV1([REDACTED])")
    }
}
struct Operation<'a> {
    owner: &'a mut LinuxGuiPeerV1,
    armed: bool,
}
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.close();
        }
    }
}

impl LinuxGuiPeerV1 {
    /// Claim the fixed inherited peer entrypoint and caller-owned bounded storage.
    /// No PID, public/private key, path, display selector or permission is input.
    /// # Errors
    /// Wrong launch context, reused entry, descriptors, parent or clock refuses.
    /// Failure is terminal; the trusted entrypoint must exit, not retry/downgrade.
    pub fn from_inherited_bootstrap(storage: AttachmentStorageV1) -> Result<Self> {
        Self::claim_inherited(storage, || {
            if std::env::vars_os().next().is_some() {
                return Err(GuiPeerErrorV1);
            }
            Ok(())
        })
    }

    /// Claim the explicit trusted-desktop entry profile before GTK initialization.
    ///
    /// Requires ONLY one valid absolute `WAYLAND_DISPLAY`; all original argv, cwd,
    /// stdio, surplus-fd, parent, once-only and clock checks remain. The returned
    /// selector is not compositor authority, user presence or permission to show
    /// private content. The v1 encrypted four-FIFO protocol is unchanged.
    /// # Errors
    /// Any entry/environment/parent failure is terminal: exit, never downgrade.
    pub fn from_inherited_trusted_desktop_bootstrap(
        storage: AttachmentStorageV1,
    ) -> Result<(Self, crate::TrustedDesktopWaylandV1)> {
        let mut desktop = None;
        let peer = Self::claim_inherited(storage, || {
            desktop = Some(
                crate::TrustedDesktopWaylandV1::from_renderer_environment()
                    .map_err(|_| GuiPeerErrorV1)?,
            );
            Ok(())
        })?;
        Ok((peer, desktop.ok_or(GuiPeerErrorV1)?))
    }

    fn claim_inherited(
        storage: AttachmentStorageV1,
        environment: impl FnOnce() -> Result<()>,
    ) -> Result<Self> {
        if CLAIMED.swap(true, Ordering::SeqCst) {
            return Err(GuiPeerErrorV1);
        }
        environment()?;
        entry_context()?;
        let stdin = std::io::stdin();
        let parent = Parent::capture(stdin.as_fd())?;
        let bootstrap = fcntl_dupfd_cloexec(stdin.as_fd(), 3).map_err(|_| GuiPeerErrorV1)?;
        let null = open(
            c"/dev/null",
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| GuiPeerErrorV1)?;
        require_null(&null)?;
        rustix::stdio::dup2_stdin(&null).map_err(|_| GuiPeerErrorV1)?;
        parent.check()?;
        let mut owner = Self {
            parent: Some(parent),
            bootstrap: Some(bootstrap),
            clock: Some(ProtocolClock::new().map_err(|_| GuiPeerErrorV1)?),
            storage: Some(storage),
            phase: Some(Phase::Offer),
            attachment: [0; 16],
            next_request: Some(1),
            source: None,
            #[cfg(feature = "linux-renderer-startup-evidence")]
            renderer_startup: false,
            #[cfg(feature = "linux-renderer-startup-evidence")]
            renderer_reported: false,
        };
        owner.check()?;
        Ok(owner)
    }
    fn check(&mut self) -> Result<()> {
        if self.phase.is_none()
            || self
                .storage
                .as_ref()
                .is_some_and(AttachmentStorageV1::is_closed)
        {
            return Err(GuiPeerErrorV1);
        }
        self.parent.as_ref().ok_or(GuiPeerErrorV1)?.check()?;
        self.clock
            .as_mut()
            .ok_or(GuiPeerErrorV1)?
            .check()
            .map_err(|_| GuiPeerErrorV1)
    }
    fn run<R>(&mut self, work: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        operation.owner.check()?;
        let result = work(operation.owner)?;
        operation.owner.check()?;
        operation.armed = false;
        Ok(result)
    }
    fn client(&mut self) -> Result<&mut LinuxRequestClientV1> {
        match self.phase.as_mut() {
            Some(Phase::Ready(client)) => Ok(client),
            _ => Err(GuiPeerErrorV1),
        }
    }
    /// Advance nonblocking bootstrap, TLS and encrypted client work.
    /// # Errors
    /// Any parent, clock, framing, descriptor or protocol uncertainty closes.
    pub fn poll_once(&mut self) -> Result<GuiPeerProgressV1> {
        self.run(Self::advance)
    }
    fn advance(&mut self) -> Result<GuiPeerProgressV1> {
        let phase = self.phase.take().ok_or(GuiPeerErrorV1)?;
        self.phase = Some(match phase {
            Phase::Offer => {
                let socket = self.bootstrap.as_ref().ok_or(GuiPeerErrorV1)?;
                let expected = self.parent.as_ref().ok_or(GuiPeerErrorV1)?.expected;
                if let Some((bytes, pipes)) = receive_offer(socket.as_fd(), expected)? {
                    let (attachment, peer) = parse_offer(&bytes)?;
                    self.attachment = attachment;
                    self.parent.as_ref().ok_or(GuiPeerErrorV1)?.check()?;
                    self.clock
                        .as_mut()
                        .ok_or(GuiPeerErrorV1)?
                        .check()
                        .map_err(|_| GuiPeerErrorV1)?;
                    let identity = LocalTlsIdentityV1::gui().map_err(|_| GuiPeerErrorV1)?;
                    Phase::Reply(Box::new(Reply {
                        bytes: public_reply(attachment, identity.public_identity())?,
                        identity,
                        peer,
                        pipes,
                    }))
                } else {
                    Phase::Offer
                }
            }
            Phase::Reply(reply) => {
                if send_reply(
                    self.bootstrap.as_ref().ok_or(GuiPeerErrorV1)?.as_fd(),
                    &reply.bytes,
                )? {
                    self.bootstrap = None;
                    let material = reply
                        .identity
                        .bind_peer(reply.peer)
                        .map_err(|_| GuiPeerErrorV1)?;
                    #[cfg(feature = "linux-renderer-startup-evidence")]
                    let protocol = if self.renderer_startup {
                        LinuxProtocolOwnerV1::gui_with_renderer_startup(
                            material,
                            self.attachment,
                            reply.pipes,
                        )
                    } else {
                        LinuxProtocolOwnerV1::gui(material, self.attachment, reply.pipes)
                    };
                    #[cfg(not(feature = "linux-renderer-startup-evidence"))]
                    let protocol =
                        LinuxProtocolOwnerV1::gui(material, self.attachment, reply.pipes);
                    Phase::Protocol(Box::new(protocol.map_err(|_| GuiPeerErrorV1)?))
                } else {
                    Phase::Reply(reply)
                }
            }
            Phase::Protocol(mut protocol) => {
                protocol.poll_once().map_err(|_| GuiPeerErrorV1)?;
                if protocol.is_ready().map_err(|_| GuiPeerErrorV1)? {
                    let client = LinuxRequestClientV1::new(
                        *protocol,
                        self.storage.take().ok_or(GuiPeerErrorV1)?,
                    )
                    .map_err(|_| GuiPeerErrorV1)?;
                    self.clock
                        .as_mut()
                        .ok_or(GuiPeerErrorV1)?
                        .completed()
                        .map_err(|_| GuiPeerErrorV1)?;
                    Phase::Ready(Box::new(client))
                } else {
                    Phase::Protocol(protocol)
                }
            }
            Phase::Ready(mut client) => {
                client.poll_once().map_err(|_| GuiPeerErrorV1)?;
                Phase::Ready(client)
            }
        });
        Ok(if matches!(self.phase, Some(Phase::Ready(_))) {
            GuiPeerProgressV1::Encrypted
        } else {
            GuiPeerProgressV1::Starting
        })
    }
    /// Queue untrusted intent with owner-assigned attachment and next number.
    /// # Errors
    /// Not ready, exhausted sequence, invalid command or owner loss closes.
    pub fn queue_command(&mut self, command: UntrustedCommandV1<'_>) -> Result<GuiCommandQueuedV1> {
        self.run(|owner| {
            let number = owner.next_request.ok_or(GuiPeerErrorV1)?;
            let attachment = owner.attachment;
            let request = UntrustedRequestV1::new(&attachment, number, command)
                .map_err(|_| GuiPeerErrorV1)?;
            match owner
                .client()?
                .queue_command(&request)
                .map_err(|_| GuiPeerErrorV1)?
            {
                ProtocolQueueResultV1::Queued => {
                    owner.next_request = number.checked_add(1);
                    Ok(GuiCommandQueuedV1::Queued {
                        request_number: number,
                    })
                }
                ProtocolQueueResultV1::Backpressure => Ok(GuiCommandQueuedV1::Backpressure),
                ProtocolQueueResultV1::NotReady => Err(GuiPeerErrorV1),
            }
        })
    }
    /// Consume one correlated peer claim; it is not verified native authority.
    /// # Errors
    /// Parent/lifetime/protocol failure or callback unwind closes local ownership.
    pub fn with_next_event<R>(
        &mut self,
        callback: impl FnOnce(PeerRequestEventV1) -> R,
    ) -> Result<Option<R>> {
        self.run(|owner| {
            owner
                .client()?
                .with_next_event(callback)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Queue consumption of an already-issued view, not a caller-selected payload.
    /// # Errors
    /// Closed, not-ready or uncertain control/owner state refuses.
    pub fn consume_view(&mut self, number: u64) -> Result<ViewControlResultV1> {
        self.run(|owner| {
            owner
                .client()?
                .consume_view(number)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Release an already-issued view using its retained internal reference.
    /// # Errors
    /// Closed, not-ready or uncertain control/owner state refuses.
    pub fn release_view(&mut self, number: u64) -> Result<ViewControlResultV1> {
        self.run(|owner| {
            owner
                .client()?
                .release_view(number)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Request retirement of a borrowed resource reference through the checked client.
    /// A queued control is not its correlated receipt, native deletion or authority.
    /// Backpressure consumes neither a control number nor receipt capacity.
    /// # Errors
    /// Closed, not-ready, invalid reference or uncertain owner state closes the peer.
    pub fn release_resource(
        &mut self,
        resource: &UntrustedReferenceV1<'_>,
    ) -> Result<ProtocolQueueResultV1> {
        self.run(|owner| {
            owner
                .client()?
                .release_resource(resource)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Borrow the minimal current view after parent, protocol and age checks.
    /// Copies/effects made by the renderer cannot be revoked by this owner.
    /// Stage the callback return until this call succeeds: ordinary expiry drops
    /// that return and retires the local view without renewing its deadline.
    /// # Errors
    /// Uncertainty or unwind closes; an absent/expired view yields None.
    pub fn with_peer_view<R>(
        &mut self,
        number: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.run(|owner| {
            owner
                .client()?
                .with_expiring_peer_view(number, callback)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Consume the latest issued update of an installed lifecycle observation.
    /// The installation number selects retained client bookkeeping, not a source.
    /// # Errors
    /// Closed, not-ready or uncertain parent/control/age state closes the peer.
    pub fn consume_observation(&mut self, installation: u64) -> Result<ViewControlResultV1> {
        self.run(|owner| {
            owner
                .client()?
                .consume_observation(installation)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Borrow a current observation claim through parent, control and age fences.
    /// This does not establish native authority or revoke renderer-made copies.
    /// # Errors
    /// Uncertainty or callback unwind closes; absent/expired updates yield None.
    pub fn with_observation<R>(
        &mut self,
        installation: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.run(|owner| {
            owner
                .client()?
                .with_observation(installation, callback)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Queue Stop using the client's retained observation reference.
    /// Queuing is not stream completion; the correlated End is still required.
    /// # Errors
    /// Closed, not-ready or uncertain parent/control state closes the peer.
    pub fn stop_observation(&mut self, installation: u64) -> Result<ViewControlResultV1> {
        self.run(|owner| {
            owner
                .client()?
                .stop_observation(installation)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Retire a terminal result, never a recipient ACK or native cleanup proof.
    /// # Errors
    /// Closed, not-ready or uncertain owner state refuses.
    pub fn acknowledge_terminal(&mut self, number: u64) -> Result<TerminalRetirementV1> {
        self.run(|owner| {
            owner
                .client()?
                .acknowledge_terminal(number)
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Bounded local counts only; no references, content or native state.
    /// # Errors
    /// Closed, not-ready or uncertain owner state refuses.
    pub fn counts(&mut self) -> Result<RequestClientCountsV1> {
        self.run(|owner| owner.client()?.counts().map_err(|_| GuiPeerErrorV1))
    }
    /// Capture a comparison handle to this exact ready peer, never a permit.
    /// The fixed source allocation is charged once and follows its last owner.
    /// # Errors
    /// Not-ready, allocation, parent, protocol, storage or clock loss closes.
    pub fn source_binding(&mut self) -> Result<GuiPeerSourceBindingV1> {
        self.run(|owner| {
            owner.client()?.counts().map_err(|_| GuiPeerErrorV1)?;
            if owner.source.is_none() {
                let memory = owner
                    .client()?
                    .reserve_gui_source_metadata()
                    .map_err(|_| GuiPeerErrorV1)?;
                owner.source = Some(Rc::new(PeerSource {
                    current: Cell::new(true),
                    _memory: memory,
                }));
            }
            let source = owner.source.as_ref().ok_or(GuiPeerErrorV1)?;
            if !source.current.get() {
                return Err(GuiPeerErrorV1);
            }
            Ok(GuiPeerSourceBindingV1 {
                source: Rc::clone(source),
            })
        })
    }
    /// Reserve the fixed renderer's bounded content copies once on this peer.
    /// The data-free charge must outlive all renderer-owned copies/widgets.
    /// It grants no view, native, display, lifetime or output authority.
    /// # Errors
    /// Not ready, duplicate reservation, capacity or any original peer loss.
    pub fn reserve_content_backing(&mut self) -> Result<GuiContentBackingV1> {
        self.run(|owner| {
            owner
                .client()?
                .reserve_gui_content_backing()
                .map_err(|_| GuiPeerErrorV1)
        })
    }
    /// Close local protocol/views/storage and parent observation without signaling.
    pub fn close(&mut self) {
        if let Some(source) = self.source.take() {
            source.current.set(false);
        }
        self.phase = None;
        self.storage = None;
        self.bootstrap = None;
        self.clock = None;
        self.parent = None;
        self.attachment = [0; 16];
        self.next_request = None;
    }
    /// Local closure only, not renderer erasure or a native cleanup receipt.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.phase.is_none()
    }
}
impl Drop for LinuxGuiPeerV1 {
    fn drop(&mut self) {
        self.close();
    }
}

fn require_null(fd: impl AsFd) -> Result<()> {
    let stat = fstat(fd).map_err(|_| GuiPeerErrorV1)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::CharacterDevice
        || stat.st_rdev != makedev(1, 3)
    {
        return Err(GuiPeerErrorV1);
    }
    Ok(())
}
fn entry_context() -> Result<()> {
    if std::env::args_os().take(2).count() != 1
        || std::env::current_dir().map_err(|_| GuiPeerErrorV1)? != std::path::Path::new("/")
    {
        return Err(GuiPeerErrorV1);
    }
    require_null(std::io::stdout())?;
    require_null(std::io::stderr())?;
    let names: Vec<_> = std::fs::read_dir("/proc/self/fd")
        .map_err(|_| GuiPeerErrorV1)?
        .take(8)
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<_>>()
        .map_err(|_| GuiPeerErrorV1)?;
    if names.len() >= 8 {
        return Err(GuiPeerErrorV1);
    }
    for name in names {
        let number = name
            .to_str()
            .ok_or(GuiPeerErrorV1)?
            .parse::<u32>()
            .map_err(|_| GuiPeerErrorV1)?;
        if number <= 2 {
            continue;
        }
        match std::fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
            _ => return Err(GuiPeerErrorV1),
        }
    }
    Ok(())
}

fn parse_offer(bytes: &[u8]) -> Result<([u8; 16], TlsPublicIdentityV1)> {
    fn cert<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
        let prefix: [u8; 2] = rest
            .get(..2)
            .ok_or(GuiPeerErrorV1)?
            .try_into()
            .map_err(|_| GuiPeerErrorV1)?;
        let len = usize::from(u16::from_be_bytes(prefix));
        if !(1..=CERT).contains(&len) {
            return Err(GuiPeerErrorV1);
        }
        let value = rest.get(2..2 + len).ok_or(GuiPeerErrorV1)?;
        *rest = &rest[2 + len..];
        Ok(value)
    }
    if bytes.len() > MAX_PACKET || !bytes.starts_with(DOMAIN) {
        return Err(GuiPeerErrorV1);
    }
    let mut rest = &bytes[DOMAIN.len()..];
    if rest.first() != Some(&1) {
        return Err(GuiPeerErrorV1);
    }
    let attachment: [u8; 16] = rest
        .get(1..17)
        .ok_or(GuiPeerErrorV1)?
        .try_into()
        .map_err(|_| GuiPeerErrorV1)?;
    if attachment == [0; 16] {
        return Err(GuiPeerErrorV1);
    }
    rest = &rest[17..];
    let root = cert(&mut rest)?;
    let leaf = cert(&mut rest)?;
    if !rest.is_empty() {
        return Err(GuiPeerErrorV1);
    }
    Ok((
        attachment,
        TlsPublicIdentityV1::new(root, leaf).map_err(|_| GuiPeerErrorV1)?,
    ))
}
fn public_reply(attachment: [u8; 16], public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    if attachment == [0; 16] {
        return Err(GuiPeerErrorV1);
    }
    let mut bytes = Vec::with_capacity(MAX_PACKET);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(2);
    bytes.extend_from_slice(&attachment);
    for cert in [public.root_der(), public.leaf_der()] {
        if !(1..=CERT).contains(&cert.len()) {
            return Err(GuiPeerErrorV1);
        }
        bytes.extend_from_slice(
            &u16::try_from(cert.len())
                .map_err(|_| GuiPeerErrorV1)?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(cert);
    }
    Ok(bytes)
}
fn send_reply(socket: BorrowedFd<'_>, bytes: &[u8]) -> Result<bool> {
    let mut ancillary = SendAncillaryBuffer::new(&mut []);
    match sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
    ) {
        Ok(count) if count == bytes.len() => Ok(true),
        Err(Errno::AGAIN) => Ok(false),
        _ => Err(GuiPeerErrorV1),
    }
}
fn receive_offer(
    socket: BorrowedFd<'_>,
    expected: UCred,
) -> Result<Option<(Vec<u8>, LinuxPipeDescriptorsV1)>> {
    let mut bytes = [0; MAX_PACKET];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4), ScmCredentials(1))];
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
    let mut valid = received.bytes != 0
        && !received
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut credentials = false;
    let mut rights = false;
    let mut fds = Vec::with_capacity(4);
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(actual) => {
                valid &= !credentials && actual == expected;
                credentials = true;
            }
            RecvAncillaryMessage::ScmRights(received) => {
                valid &= !rights;
                rights = true;
                for fd in received {
                    if fds.len() < 4 {
                        valid &= fcntl_getfd(&fd).is_ok_and(|v| v.contains(FdFlags::CLOEXEC));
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
    if !valid || !credentials || !rights {
        return Err(GuiPeerErrorV1);
    }
    let [ci, co, di, d_o]: [OwnedFd; 4] = fds.try_into().map_err(|_| GuiPeerErrorV1)?;
    let pipes = LinuxPipeDescriptorsV1::new(ci, co, di, d_o).map_err(|_| GuiPeerErrorV1)?;
    Ok(Some((bytes[..received.bytes].to_vec(), pipes)))
}

#[cfg(test)]
#[path = "gui_peer_tests.rs"]
mod tests;
