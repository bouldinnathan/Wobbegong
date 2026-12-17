//! Owned candidate public bootstrap and encrypted attachment-local protocol.
use crate::{
    AttachmentStorageV1, ClientChildStopV1, LinuxClientChildV1, LinuxCoreSessionV1,
    LinuxProtocolOwnerV1, clock::ProtocolClock,
};
use channel::{LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsPublicIdentityV1};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    io::Errno,
    net::{
        RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
        SendAncillaryMessage, SendFlags, UCred, recvmsg, sendmsg,
    },
    pipe::{PipeFlags, pipe_with},
};
use std::{
    boxed::Box,
    fmt,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    process::ExitStatus,
    vec::Vec,
};

// Candidate local bootstrap only, not a registered application frame. Public
// certificates and the fresh attachment binding are the only payload fields.
const DOMAIN: &[u8] = b"org.wobbegong.client.public-bootstrap.v1";
const CERT: usize = 4096;
const MAX_PACKET: usize = DOMAIN.len() + 1 + 16 + 2 + CERT + 2 + CERT;

/// Content-free attachment refusal, not proof of child cleanup or native effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientAttachmentErrorV1;
impl fmt::Display for ClientAttachmentErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure client attachment unavailable")
    }
}
impl std::error::Error for ClientAttachmentErrorV1 {}
type Result<T> = std::result::Result<T, ClientAttachmentErrorV1>;

#[cfg(feature = "linux-core-profile-evidence")]
#[path = "attachment_profiles.rs"]
mod profiles;
#[cfg(feature = "linux-core-profile-evidence")]
pub use profiles::ClientProfileExitV1;

#[cfg(feature = "linux-renderer-startup-evidence")]
#[path = "attachment_renderer.rs"]
mod renderer;

/// Current driven transport state only; neither variant is a native permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAttachmentProgressV1 {
    /// Public bootstrap or mutual TLS/suite exchange is still incomplete.
    Starting,
    /// Encrypted attachment-local commands can run in the explicitly chosen
    /// mode. This state alone never authorizes native or private operations.
    Encrypted,
}

struct Handshake {
    identity: LocalTlsIdentityV1,
    attachment: [u8; 16],
    pipes: LinuxPipeDescriptorsV1,
}
struct Offer {
    handshake: Box<Handshake>,
    bytes: Vec<u8>,
    peer_pipes: [OwnedFd; 4],
}
enum Phase {
    New,
    Offer(Box<Offer>),
    Reply(Box<Handshake>),
    Protocol(Box<LinuxProtocolOwnerV1>),
    Core(Box<LinuxCoreSessionV1>),
}
#[derive(PartialEq, Eq)]
enum RendererStartup {
    Automatic,
    Pending,
    Completed,
    #[cfg(feature = "linux-renderer-startup-evidence")]
    PeerPending,
    #[cfg(feature = "linux-renderer-startup-evidence")]
    PeerAccepted,
}

/// Own one already-authorized child through bootstrap, TLS, diagnostics and stop.
///
/// This candidate composes existing evidence APIs; it is NOT an admitted GUI
/// launcher. The caller must authorize the child's exact no-argument artifact,
/// loader and public-bootstrap contract, satisfy the child owner's privilege/
/// exclusive-reaper requirements, and use confinement where needed. The child
/// must independently validate its parent and generate its private keys after
/// exec. Same-user credential checks do not defend against compromised kernel,
/// root, loader, authorized peer, ptrace or leaked endpoint aliases.
///
/// No caller certificates, keys, PID, command, URL or returned native permission
/// are accepted. Internally created pipe ends and peer credentials are bound to
/// this child; neither child nor core can be replaced/detached through this API.
/// Public bootstrap carries only fresh public certificates and attachment data;
/// all application/control traffic uses the existing pinned mutual TLS lanes.
///
/// Drive `poll_once`; it performs bounded nonblocking IO, not background work.
/// A single five-second BOOTTIME deadline spans the initial validated clock
/// capture through public exchange, TLS/suite completion and core creation.
/// Opt in with `defer_renderer_startup` before driving bootstrap to retain that
/// SAME deadline until the trusted caller observes renderer setup completion.
/// Initial namespace/timer setup precedes that capture. Synchronous OS/crypto work
/// is checked before/after, not preempted. Failure closes local protocol/storage
/// and requests child stop. Keep the owner until `shutdown` confirms reaping.
/// Drop is bounded best effort, not a cleanup receipt. There is no login1,
/// renderer/display, native profile, fresh-human or production authority here.
pub struct LinuxClientAttachmentV1 {
    closure_notice: crate::CoreClosureNoticeV1,
    child: LinuxClientChildV1,
    phase: Option<Phase>,
    clock: Option<ProtocolClock>,
    storage: Option<AttachmentStorageV1>,
    renderer_startup: RendererStartup,
    #[cfg(feature = "linux-core-profile-evidence")]
    profiles: profiles::ProfileMode,
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    unlock_intents: bool,
}

impl LinuxClientAttachmentV1 {
    /// Reserve one fixed credential host before bootstrap on this exact child.
    /// No host is spawned and no account/native/request authority is created.
    /// The native supervisor must independently require pre-custody ownership.
    /// # Errors
    /// Non-pristine/wrong-mode attachment, desktop/child loss or exhausted backing
    /// closes the attachment. Repeating or failing the reservation cannot retry.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn reserve_authentication_host_backing(
        &mut self,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<crate::CoreAuthenticationHostBackingV1> {
        let result = (|| {
            if !self.unlock_intents {
                return Err(ClientAttachmentErrorV1);
            }
            self.check_launch_desktop(desktop)?;
            let backing = self
                .storage
                .as_mut()
                .ok_or(ClientAttachmentErrorV1)?
                .reserve_authentication_host_backing()
                .map_err(|_| ClientAttachmentErrorV1)?;
            self.check_launch_desktop(desktop)?;
            self.check_authentication_host_backing(&backing)?;
            Ok(backing)
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Require this exact live attachment's original host accounting after startup.
    /// This grants neither host readiness nor native/authentication permission.
    /// # Errors
    /// Foreign/retired backing, child/core/clock/storage loss or incorrect mode.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn check_authentication_host_backing(
        &mut self,
        backing: &crate::CoreAuthenticationHostBackingV1,
    ) -> Result<()> {
        let result = (|| {
            self.check()?;
            if !self.unlock_intents || self.phase.is_none() {
                return Err(ClientAttachmentErrorV1);
            }
            if let Some(storage) = &self.storage {
                backing
                    .check_storage(storage)
                    .map_err(|_| ClientAttachmentErrorV1)?;
            } else if let Some(Phase::Core(core)) = &mut self.phase {
                core.check_authentication_host_backing(backing)
                    .map_err(|_| ClientAttachmentErrorV1)?;
            } else {
                return Err(ClientAttachmentErrorV1);
            }
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Take cleanup ownership before fallible bootstrap work; start its deadline.
    ///
    /// Even clock/setup refusal returns this owner, already closed/stopping, so
    /// callers retain checked child cleanup. No bootstrap bytes are sent here.
    #[must_use]
    pub fn start(child: LinuxClientChildV1, storage: AttachmentStorageV1) -> Self {
        let clock = ProtocolClock::new().ok();
        let mut owner = Self {
            closure_notice: crate::CoreClosureNoticeV1::Unavailable,
            child,
            phase: Some(Phase::New),
            clock,
            storage: Some(storage),
            renderer_startup: RendererStartup::Automatic,
            #[cfg(feature = "linux-core-profile-evidence")]
            profiles: profiles::ProfileMode::Disabled,
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            unlock_intents: false,
        };
        if owner.clock.is_none()
            || owner
                .storage
                .as_ref()
                .is_none_or(AttachmentStorageV1::is_closed)
        {
            owner.request_stop();
        }
        owner
    }

    fn check(&mut self) -> Result<()> {
        fixture_guard!(
            self.clock
                .as_mut()
                .ok_or(ClientAttachmentErrorV1)?
                .check()
                .map_err(|_| ClientAttachmentErrorV1),
            "native-child-clock-refused"
        )?;
        if self
            .child
            .poll_exit()
            .map_err(|_| ClientAttachmentErrorV1)?
            .is_some()
            || self
                .storage
                .as_ref()
                .is_some_and(AttachmentStorageV1::is_closed)
        {
            return fixture_guard!(
                Err(ClientAttachmentErrorV1),
                "native-child-process-storage-refused"
            );
        }
        Ok(())
    }

    /// Check the live child's retained desktop selection before attachment startup.
    ///
    /// Requires a pristine attachment and an explicit trusted-desktop launch, not
    /// an empty-env or confined legacy launch. Rechecks the original clocks,
    /// retained storage and exact child ownership without changing the selection
    /// or sending protocol data. Cannot be used after bootstrap progress transfers
    /// storage into the protocol/core owner; it is not a runtime admission API.
    /// Equality means only that both callers selected the same pathname. It does
    /// not identify a compositor, attest the running renderer, authenticate human
    /// input or authorize private output/custody. No transferable permit is returned.
    /// # Errors
    /// A missing/different selection, progressed/closed/expired attachment, lost
    /// storage or uncertain/dead child requests stop and retains checked cleanup.
    pub fn check_launch_desktop(
        &mut self,
        expected: &crate::TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            if !matches!(self.phase, Some(Phase::New)) {
                #[cfg(feature = "linux-client-attachment-evidence")]
                std::eprintln!("native-client-attachment-launch-desktop-refusal=phase");
                return Err(ClientAttachmentErrorV1);
            }
            self.check().map_err(|_| {
                #[cfg(feature = "linux-client-attachment-evidence")]
                std::eprintln!("native-client-attachment-launch-desktop-refusal=opening-check");
                ClientAttachmentErrorV1
            })?;
            self.child.check_launch_desktop(expected).map_err(|_| {
                #[cfg(feature = "linux-client-attachment-evidence")]
                std::eprintln!("native-client-attachment-launch-desktop-refusal=child-check");
                ClientAttachmentErrorV1
            })?;
            self.check().map_err(|_| {
                #[cfg(feature = "linux-client-attachment-evidence")]
                std::eprintln!("native-client-attachment-launch-desktop-refusal=closing-check");
                ClientAttachmentErrorV1
            })
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Drive one bounded nonblocking step, checking child and original deadlines.
    /// Ordinary startup remains diagnostic-only. Explicit profile-handoff mode
    /// additionally exposes bounded selection work to the trusted endpoint;
    /// this poll alone establishes no native/display/fresh-human authority.
    /// # Errors
    /// Any observed child/credential/frame/clock/storage/protocol uncertainty
    /// closes this attachment and requests stop, without discarding its child.
    pub fn poll_once(&mut self) -> Result<ClientAttachmentProgressV1> {
        let result = self.advance();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Observe only this attachment's live child, without replacing/detaching it.
    ///
    /// Returns expected kernel credentials and a duplicated pidfd for bounded
    /// lifetime observation. The descriptor can outlive this owner but is NOT
    /// admission, reaping or continued-liveness authority. Do not log credentials,
    /// externally reap/signal the child, or substitute a caller PID. Consumers
    /// must recheck the same attachment before acting on a buffered observation.
    /// No bootstrap, protocol, private key or mutable child handle is exposed.
    /// # Errors
    /// Closed/expired/uncertain attachment or child state closes local ownership
    /// and requests stop while retaining checked cleanup in this owner.
    pub fn process_observation(&mut self) -> Result<(UCred, OwnedFd)> {
        let result = (|| {
            if self.phase.is_none() {
                return Err(ClientAttachmentErrorV1);
            }
            self.check()?;
            let credentials = self
                .child
                .peer_credentials()
                .map_err(|_| ClientAttachmentErrorV1)?;
            let fd = rustix::io::fcntl_dupfd_cloexec(
                self.child
                    .process_event_fd()
                    .map_err(|_| ClientAttachmentErrorV1)?,
                3,
            )
            .map_err(|_| ClientAttachmentErrorV1)?;
            self.check()?;
            if self
                .child
                .peer_credentials()
                .map_err(|_| ClientAttachmentErrorV1)?
                != credentials
            {
                return Err(ClientAttachmentErrorV1);
            }
            Ok((credentials, fd))
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Require untouched startup before joining a lifecycle supervisor.
    /// This is not supervision/native authority. Hold exclusive ownership through
    /// the subsequent check/driver; never treat this state check as a permit.
    /// # Errors
    /// Progressed, closed, expired or uncertain state closes this attachment and
    /// requests stop, retaining its child for checked cleanup.
    pub fn require_unstarted(&mut self) -> Result<()> {
        let result = if matches!(self.phase, Some(Phase::New)) {
            self.check()
        } else {
            Err(ClientAttachmentErrorV1)
        };
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Require ordinary diagnostic startup, never silently adopt profile work.
    /// # Errors
    /// Profile handoff mode, progressed/expired or uncertain child state closes
    /// local ownership and requests child stop, retaining checked cleanup.
    pub fn require_diagnostic_startup(&mut self) -> Result<()> {
        #[cfg(feature = "linux-core-profile-evidence")]
        if !matches!(self.profiles, profiles::ProfileMode::Disabled) {
            self.request_stop();
            return Err(ClientAttachmentErrorV1);
        }
        self.require_unstarted()
    }

    /// Retain the original five-second deadline through renderer startup.
    ///
    /// Call exactly once, before any bootstrap progress. This does not start a
    /// new timer, admit a display, or supervise GTK. The owner must continue to
    /// be polled independently of potentially blocking renderer work. Encryption
    /// and diagnostic replies do not complete this opt-in deadline.
    /// # Errors
    /// Duplicate, progressed, closed or expired startup fences this attachment
    /// and requests child stop, retaining ownership for checked cleanup.
    pub fn defer_renderer_startup(&mut self) -> Result<()> {
        let result = (|| {
            if self.renderer_startup != RendererStartup::Automatic
                || !matches!(self.phase, Some(Phase::New))
            {
                return Err(ClientAttachmentErrorV1);
            }
            self.check()?;
            self.renderer_startup = RendererStartup::Pending;
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    /// Record trusted caller-observed renderer setup before the original deadline.
    ///
    /// Requires prior deferral and a live encrypted core; accepted exactly once.
    /// This timing observation is NOT authenticated renderer/display admission,
    /// lifecycle approval, or production authority. No peer packet or diagnostic
    /// completes it automatically. Callers must establish their own appropriate
    /// readiness evidence; test markers are not a production mechanism.
    /// # Errors
    /// Missing deferral, premature/duplicate/late completion or uncertain state
    /// fences this attachment and requests stop while retaining checked cleanup.
    pub fn complete_renderer_startup(&mut self) -> Result<()> {
        let result = (|| {
            if self.renderer_startup != RendererStartup::Pending
                || !matches!(self.phase, Some(Phase::Core(_)))
            {
                return Err(ClientAttachmentErrorV1);
            }
            // Storage has moved into the core. Its real nonblocking poll, not
            // the outer child/clock check alone, must observe revocation and
            // transport failure before we can complete the enclosing clock.
            self.advance()?;
            self.clock
                .as_mut()
                .ok_or(ClientAttachmentErrorV1)?
                .completed()
                .map_err(|_| ClientAttachmentErrorV1)?;
            self.renderer_startup = RendererStartup::Completed;
            self.check()
        })();
        if result.is_err() {
            self.request_stop();
        }
        result
    }

    fn advance(&mut self) -> Result<ClientAttachmentProgressV1> {
        self.check()?;
        let phase = self.phase.take().ok_or(ClientAttachmentErrorV1)?;
        self.phase = Some(match phase {
            Phase::New => {
                let identity = LocalTlsIdentityV1::core().map_err(|_| ClientAttachmentErrorV1)?;
                let mut attachment = [0; 16];
                getrandom::fill(&mut attachment).map_err(|_| ClientAttachmentErrorV1)?;
                if attachment == [0; 16] {
                    return Err(ClientAttachmentErrorV1);
                }
                let (pipes, peer_pipes) = pipe_set()?;
                let bytes = public_packet(attachment, identity.public_identity())?;
                self.check()?;
                Phase::Offer(Box::new(Offer {
                    handshake: Box::new(Handshake {
                        identity,
                        attachment,
                        pipes,
                    }),
                    bytes,
                    peer_pipes,
                }))
            }
            Phase::Offer(offer) => {
                self.check()?;
                let socket = self
                    .child
                    .bootstrap_fd()
                    .map_err(|_| ClientAttachmentErrorV1)?;
                if send_offer(
                    socket,
                    &offer.bytes,
                    &offer.peer_pipes.each_ref().map(AsFd::as_fd),
                )? {
                    // Rights were sent exactly once; dropping these local aliases
                    // precedes any response adoption or TLS progress.
                    Phase::Reply(offer.handshake)
                } else {
                    Phase::Offer(offer)
                }
            }
            Phase::Reply(handshake) => {
                let expected = self
                    .child
                    .peer_credentials()
                    .map_err(|_| ClientAttachmentErrorV1)?;
                let socket = self
                    .child
                    .bootstrap_fd()
                    .map_err(|_| ClientAttachmentErrorV1)?;
                if let Some(bytes) = receive_reply(socket, expected)? {
                    let peer = parse_reply(&bytes, handshake.attachment)?;
                    self.check()?;
                    self.child.retire_bootstrap();
                    let protocol = self.bind_protocol(*handshake, peer)?;
                    Phase::Protocol(Box::new(protocol))
                } else {
                    Phase::Reply(handshake)
                }
            }
            Phase::Protocol(mut protocol) => {
                protocol.poll_once().map_err(|_| ClientAttachmentErrorV1)?;
                self.check()?;
                if protocol.is_ready().map_err(|_| ClientAttachmentErrorV1)? {
                    let core = self.create_core(*protocol)?;
                    self.check()?;
                    // Only this original clock can complete startup; the later
                    // protocol/TLS clocks never reset the enclosing allowance.
                    #[cfg(feature = "linux-renderer-startup-evidence")]
                    let peer_accepted = self.renderer_startup == RendererStartup::PeerAccepted;
                    #[cfg(not(feature = "linux-renderer-startup-evidence"))]
                    let peer_accepted = false;
                    if self.renderer_startup == RendererStartup::Automatic || peer_accepted {
                        self.clock
                            .as_mut()
                            .ok_or(ClientAttachmentErrorV1)?
                            .completed()
                            .map_err(|_| ClientAttachmentErrorV1)?;
                    }
                    Phase::Core(Box::new(core))
                } else {
                    Phase::Protocol(protocol)
                }
            }
            Phase::Core(core) => {
                let core =
                    crate::core_session::poll_attachment_core(core, &mut self.closure_notice)
                        .map_err(|_| ClientAttachmentErrorV1)?;
                Phase::Core(core)
            }
        });
        self.check()?;
        Ok(if matches!(self.phase, Some(Phase::Core(_))) {
            ClientAttachmentProgressV1::Encrypted
        } else {
            ClientAttachmentProgressV1::Starting
        })
    }

    #[cfg_attr(
        not(feature = "linux-renderer-startup-evidence"),
        allow(
            clippy::unused_self,
            reason = "Renderer mode is read only in its explicit feature."
        )
    )]
    fn bind_protocol(
        &self,
        handshake: Handshake,
        peer: TlsPublicIdentityV1,
    ) -> Result<LinuxProtocolOwnerV1> {
        let material = handshake
            .identity
            .bind_peer(peer)
            .map_err(|_| ClientAttachmentErrorV1)?;
        #[cfg(feature = "linux-renderer-startup-evidence")]
        if self.renderer_startup == RendererStartup::PeerPending {
            return LinuxProtocolOwnerV1::core_with_renderer_startup(
                material,
                handshake.attachment,
                handshake.pipes,
            )
            .map_err(|_| ClientAttachmentErrorV1);
        }
        LinuxProtocolOwnerV1::core(material, handshake.attachment, handshake.pipes)
            .map_err(|_| ClientAttachmentErrorV1)
    }

    fn create_core(&mut self, protocol: LinuxProtocolOwnerV1) -> Result<LinuxCoreSessionV1> {
        let storage = self.storage.take().ok_or(ClientAttachmentErrorV1)?;
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            let unlock_intents = self.unlock_intents;
            #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
            let unlock_intents = false;
            self.profiles.core(protocol, storage, unlock_intents)
        }
        #[cfg(not(feature = "linux-core-profile-evidence"))]
        {
            LinuxCoreSessionV1::new(protocol, storage).map_err(|_| ClientAttachmentErrorV1)
        }
    }

    /// Fence local protocol/views/storage, then request direct-child stop.
    /// Retains the exclusive child owner for checked cleanup; never a receipt.
    pub fn request_stop(&mut self) {
        if let Some(Phase::Core(core)) = self.phase.as_mut() {
            core.close();
            self.closure_notice = core.closure_notice().unwrap_or_default();
        }
        self.phase = None;
        #[cfg(feature = "linux-core-profile-evidence")]
        {
            self.profiles = profiles::ProfileMode::Disabled;
        }
        self.storage = None;
        self.clock = None;
        let _ = self.child.request_stop();
    }

    /// Fixed core-observed history after local stop, not child/native cleanup.
    /// Missing or unobserved renderer attempts cannot become definite outcomes.
    #[must_use]
    pub fn closure_notice(&self) -> Option<crate::CoreClosureNoticeV1> {
        self.phase.is_none().then_some(self.closure_notice)
    }

    /// Observe/reap the direct child; observed exit also closes local ownership.
    /// # Errors
    /// Child/reaper uncertainty fences the attachment and remains unconfirmed.
    pub fn poll_exit(&mut self) -> Result<Option<ExitStatus>> {
        let result = self.child.poll_exit().map_err(|_| ClientAttachmentErrorV1);
        if !matches!(result, Ok(None)) {
            self.request_stop();
        }
        result
    }

    /// Close local ownership and attempt bounded checked direct-child reaping.
    /// Retain this owner if cleanup is pending; no descendant/native ACK implied.
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        self.request_stop();
        self.child.shutdown()
    }

    /// Local attachment closure only, not process cleanup or erasure proof.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.phase.is_none()
    }
}
impl Drop for LinuxClientAttachmentV1 {
    fn drop(&mut self) {
        self.request_stop();
    }
}

fn public_packet(attachment: [u8; 16], public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    if attachment == [0; 16] {
        return Err(ClientAttachmentErrorV1);
    }
    let mut bytes = Vec::with_capacity(MAX_PACKET);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(1);
    bytes.extend_from_slice(&attachment);
    for cert in [public.root_der(), public.leaf_der()] {
        if !(1..=CERT).contains(&cert.len()) {
            return Err(ClientAttachmentErrorV1);
        }
        bytes.extend_from_slice(
            &u16::try_from(cert.len())
                .map_err(|_| ClientAttachmentErrorV1)?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(cert);
    }
    Ok(bytes)
}

fn parse_reply(bytes: &[u8], attachment: [u8; 16]) -> Result<TlsPublicIdentityV1> {
    fn cert<'a>(rest: &mut &'a [u8]) -> Result<&'a [u8]> {
        let prefix: [u8; 2] = rest
            .get(..2)
            .ok_or(ClientAttachmentErrorV1)?
            .try_into()
            .map_err(|_| ClientAttachmentErrorV1)?;
        let len = usize::from(u16::from_be_bytes(prefix));
        if !(1..=CERT).contains(&len) {
            return Err(ClientAttachmentErrorV1);
        }
        let value = rest.get(2..2 + len).ok_or(ClientAttachmentErrorV1)?;
        *rest = &rest[2 + len..];
        Ok(value)
    }
    if bytes.len() > MAX_PACKET || !bytes.starts_with(DOMAIN) || attachment == [0; 16] {
        return Err(ClientAttachmentErrorV1);
    }
    let mut rest = &bytes[DOMAIN.len()..];
    if rest.first() != Some(&2) || rest.get(1..17) != Some(attachment.as_slice()) {
        return Err(ClientAttachmentErrorV1);
    }
    rest = &rest[17..];
    let root = cert(&mut rest)?;
    let leaf = cert(&mut rest)?;
    if !rest.is_empty() {
        return Err(ClientAttachmentErrorV1);
    }
    TlsPublicIdentityV1::new(root, leaf).map_err(|_| ClientAttachmentErrorV1)
}

fn pipe_set() -> Result<(LinuxPipeDescriptorsV1, [OwnedFd; 4])> {
    let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
    let (ci, go) = pipe_with(flags).map_err(|_| ClientAttachmentErrorV1)?;
    let (gi, co) = pipe_with(flags).map_err(|_| ClientAttachmentErrorV1)?;
    let (di, gdo) = pipe_with(flags).map_err(|_| ClientAttachmentErrorV1)?;
    let (gdi, d_o) = pipe_with(flags).map_err(|_| ClientAttachmentErrorV1)?;
    Ok((
        LinuxPipeDescriptorsV1::new(ci, co, di, d_o).map_err(|_| ClientAttachmentErrorV1)?,
        [gi, go, gdi, gdo],
    ))
}

fn send_offer(socket: BorrowedFd<'_>, bytes: &[u8], fds: &[BorrowedFd<'_>; 4]) -> Result<bool> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(ClientAttachmentErrorV1);
    }
    match sendmsg(
        socket,
        &[IoSlice::new(bytes)],
        &mut ancillary,
        SendFlags::NOSIGNAL | SendFlags::DONTWAIT,
    ) {
        Ok(count) if count == bytes.len() => Ok(true),
        Err(Errno::AGAIN) => Ok(false),
        // Never retry a partial successful rights transfer or uncertain error.
        _ => Err(ClientAttachmentErrorV1),
    }
}

fn receive_reply(socket: BorrowedFd<'_>, expected: UCred) -> Result<Option<Vec<u8>>> {
    let mut bytes = [0; MAX_PACKET];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4), ScmCredentials(1))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut space);
    let result = match recvmsg(
        socket,
        &mut [IoSliceMut::new(&mut bytes)],
        &mut ancillary,
        RecvFlags::CMSG_CLOEXEC | RecvFlags::DONTWAIT,
    ) {
        Ok(result) => result,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(None),
        Err(_) => return Err(ClientAttachmentErrorV1),
    };
    let mut valid = result.bytes != 0
        && !result
            .flags
            .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC);
    let mut credentials = false;
    for message in ancillary.drain() {
        match message {
            RecvAncillaryMessage::ScmCredentials(actual) => {
                valid &= !credentials && actual == expected;
                credentials = true;
            }
            // The child may return NO fds. Drain/drop all adopted descriptors,
            // including on malformed/truncated input, without exporting any.
            RecvAncillaryMessage::ScmRights(fds) => {
                valid = false;
                for fd in fds {
                    drop(fd);
                }
            }
            _ => valid = false,
        }
    }
    if !valid || !credentials {
        return Err(ClientAttachmentErrorV1);
    }
    Ok(Some(bytes[..result.bytes].to_vec()))
}

#[cfg(test)]
#[path = "attachment_tests.rs"]
mod tests;
