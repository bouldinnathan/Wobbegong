//! Dedicated prompt entry: harden and admit parent/bootstrap before GTK or keys.
use super::super::{
    Binding, NativeAuthenticationBrokerV1, NativePasswordAccountCheckV1, REFUSED, Result,
    bootstrap,
    channel::{
        LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
    },
    checked,
    clock::Clock,
    process::Process,
};
use super::{
    ACK, CHECKED, CONSENTED, Configuration, NativeAbandonmentConsentViewV1, READY, Transport,
    packet, parse_packet, receive_artifact, reject_lane,
};
use rustix::fd::{AsFd, OwnedFd};
use std::{
    fmt,
    rc::Rc,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::TrustedDesktopWaylandV1;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Bootstrap,
    Configuration,
    Active,
    Retiring,
    Finished,
    Refused,
}
/// Strict one-use inherited entry for a dedicated, separately trusted prompt.
///
/// Call on the sole initial main thread before GTK, keys or secret state. Exact
/// no-argument/cwd/stdio/fd rules and one validated `WAYLAND_DISPLAY` are required.
/// This permanently hardens the process and binds the actual parent's credentials
/// and pidfd with parent-death SIGKILL. It is not installed executable authority,
/// desktop/human admission, a sandbox or an unlock path. Refuse means exit, not
/// retry. The parent and toolkit/loaders remain trusted. No path is discovered.
///
/// The caller owns any returned broker through checked cleanup, continuously
/// calls `poll_active`, and cancels that broker/surface on any entry failure.
/// Dropping this object only closes the parent transport; it does not prove
/// cleanup of a transferred worker. The actual executable supplies this driver.
pub struct NativeAuthenticationPromptEntryV1 {
    process: Rc<Process>,
    parent: bootstrap::Parent,
    socket: Option<OwnedFd>,
    desktop: TrustedDesktopWaylandV1,
    clock: Clock,
    binding: Option<Binding>,
    pending_reply: Option<Vec<u8>>,
    assets: Option<[OwnedFd; 2]>,
    transport: Option<Transport>,
    phase: Phase,
    ready: bool,
    abandonment: Option<NativeAbandonmentConsentViewV1>,
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    creation: Option<super::NativeProfileCreationConsentViewV1>,
}
impl fmt::Debug for NativeAuthenticationPromptEntryV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationPromptEntryV1([REDACTED])")
    }
}
impl NativeAuthenticationPromptEntryV1 {
    /// Permanently claim/harden this process and bind the exact inherited parent.
    /// # Errors
    /// Reuse, additional threads/privilege, invalid entry or unavailable OS checks.
    /// Failed entry cannot be reset, including a later repaired environment.
    pub fn from_inherited_bootstrap() -> Result<Self> {
        let process = Rc::new(Process::harden()?);
        let original_deadline = Instant::now()
            .checked_add(Duration::from_secs(120))
            .ok_or(REFUSED)?;
        // Entry's inherited-fd inventory precedes every descriptor we retain.
        let (parent, socket) = bootstrap::claim_prompt()?;
        let clock = Clock::new(original_deadline)?;
        let desktop = checked(TrustedDesktopWaylandV1::from_renderer_environment())?;
        process.check_startup()?;
        Ok(Self {
            process,
            parent,
            socket: Some(socket),
            desktop,
            clock,
            binding: None,
            pending_reply: None,
            assets: None,
            transport: None,
            phase: Phase::Bootstrap,
            ready: false,
            abandonment: None,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            creation: None,
        })
    }
    /// Explicit trusted-desktop selector, never independent display authority.
    #[must_use]
    pub fn desktop(&self) -> &TrustedDesktopWaylandV1 {
        &self.desktop
    }
    fn fence(&mut self) -> Result<()> {
        if self.phase == Phase::Refused {
            return Err(REFUSED);
        }
        self.parent.check()?;
        self.process.check()?;
        self.clock.check()
    }
    fn run<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.fence()?;
        let value = operation(guard.owner)?;
        guard.owner.fence()?;
        guard.armed = false;
        Ok(value)
    }
    fn bootstrap(&mut self) -> Result<()> {
        self.process.check_startup()?;
        let socket = self.socket.as_ref().ok_or(REFUSED)?;
        if self.binding.is_none() {
            let Some((bytes, fds)) =
                bootstrap::receive_prompt(socket.as_fd(), self.parent.expected(), 6)?
            else {
                return Ok(());
            };
            let (binding, public) = parse_packet(&bytes, 1)?;
            self.clock.bind(&binding)?;
            self.fence()?;
            let identity = checked(LocalTlsIdentityV1::authentication_worker())?;
            let bytes = packet(2, &binding, identity.public_identity())?;
            // Retain only process-local private keys; peer provisioning is public.
            let mut fds = fds.into_iter();
            let mut next = || fds.next().ok_or(REFUSED);
            let pipes = checked(LinuxPipeDescriptorsV1::new(
                next()?,
                next()?,
                next()?,
                next()?,
            ))?;
            let assets = [next()?, next()?];
            // Bind after producing the public reply; material owns no peer private key.
            let material = checked(identity.bind_peer(public))?;
            self.transport = Some(checked(Transport::worker(
                material,
                binding.attempt,
                binding.challenge,
                binding.digest,
                pipes,
            ))?);
            self.binding = Some(binding);
            self.assets = Some(assets);
            // No further secret material is needed while waiting to send public reply.
            self.fence()?;
            self.pending_reply = Some(bytes);
        } else {
            return Err(REFUSED);
        }
        Ok(())
    }
    /// Drive encrypted setup; return the exact worker owner at most once.
    /// # Errors
    /// Wrong parent/protocol/context, unsealed or substituted ELF, unexpected input,
    /// deadline/OS loss or spawn failure. No GTK may start before `Some` returns.
    /// After worker spawn there is no fallible post-check that could drop its owner;
    /// the caller must retain it immediately and recheck this entry before UI work.
    pub fn poll_startup(&mut self) -> Result<Option<NativeAuthenticationBrokerV1>> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        let owner = &mut *guard.owner;
        owner.fence()?;
        owner.process.check_startup()?;
        if !matches!(owner.phase, Phase::Bootstrap | Phase::Configuration) {
            return Err(REFUSED);
        }
        if owner.phase == Phase::Bootstrap {
            if owner.pending_reply.is_none() {
                owner.bootstrap()?;
            }
            if let Some(bytes) = &owner.pending_reply
                && bootstrap::send_prompt(
                    owner.socket.as_ref().ok_or(REFUSED)?.as_fd(),
                    bytes,
                    &[],
                )?
            {
                owner.pending_reply = None;
                owner.socket = None;
                owner.phase = Phase::Configuration;
            }
            owner.fence()?;
            guard.armed = false;
            return Ok(None);
        }
        let binding = owner.binding.ok_or(REFUSED)?;
        let transport = owner.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        let mut configuration = None;
        if checked(transport.is_paired())? {
            reject_lane(transport, TlsLaneV1::Control)?;
            if !owner.ready {
                if checked(transport.queue_control(READY))? != TlsQueueResultV1::Queued {
                    return Err(REFUSED);
                }
                owner.ready = true;
            }
            configuration =
                checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                    fence.check_current()?;
                    Configuration::parse(bytes, &binding).map_err(|_| TlsChannelErrorV1)
                }))?;
        }
        owner.fence()?;
        let Some(configuration) = configuration else {
            guard.armed = false;
            return Ok(None);
        };
        let [worker, exec] = owner.assets.take().ok_or(REFUSED)?;
        let worker = receive_artifact(worker, configuration.worker)?;
        owner.fence()?;
        let exec = receive_artifact(exec, configuration.exec)?;
        owner.fence()?;
        owner.clock.ready()?;
        let deadline = owner.clock.pam_deadline()?;
        owner.phase = Phase::Active;
        owner.abandonment = configuration.abandonment;
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        {
            owner.creation = configuration.creation;
        }
        // The inner observation binds this exact outer attempt, not just a reusable
        // caller context hash. Only this entry owns the private hardened process.
        let broker = NativeAuthenticationBrokerV1::spawn_prepared(
            Rc::clone(&owner.process),
            worker,
            exec,
            binding.digest,
            &configuration.request.username,
            (configuration.request.module, configuration.request.helper),
            deadline,
        )?;
        guard.armed = false;
        Ok(Some(broker))
    }
    /// Check parent, original deadline, hardening and unexpected encrypted input.
    /// # Errors
    /// Any lost/stale/terminal state requires cancelling the transferred surface.
    pub fn poll_active(&mut self) -> Result<()> {
        self.run(|owner| {
            if owner.phase != Phase::Active {
                return Err(REFUSED);
            }
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            checked(transport.poll_once())?;
            reject_lane(transport, TlsLaneV1::Control)?;
            reject_lane(transport, TlsLaneV1::Data)
        })
    }
    /// Consume the actual inner worker observation after prompt/worker retirement.
    /// No user boolean, arbitrary token or GUI command can substitute for `check`.
    /// # Errors
    /// Wrong attempt, repeated completion, expired/closed parent or queue failure.
    #[allow(clippy::needless_pass_by_value)] // Intentional one-use observation consumption.
    pub fn complete(&mut self, check: NativePasswordAccountCheckV1) -> Result<()> {
        self.complete_purpose(check, CHECKED)
    }
    /// Borrow the immutable description after startup. This is display data only.
    #[must_use]
    pub fn abandonment_description(&self) -> Option<&NativeAbandonmentConsentViewV1> {
        self.abandonment.as_ref()
    }
    /// Report the trusted surface's separate explicit abandonment action after
    /// the account check and checked worker cleanup. Only the admitted prompt
    /// calls this. Transport cannot detect a physical human or defend against
    /// admitted code that lies about its UI; it never grants native mutation.
    /// # Errors
    /// Account-only purpose, wrong attempt, expiry, repeated action or parent loss.
    pub fn confirm_abandonment(&mut self, check: NativePasswordAccountCheckV1) -> Result<()> {
        self.complete_purpose(check, CONSENTED)
    }
    /// Immutable creation display data; never a consent receipt.
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    #[must_use]
    pub fn creation_description(&self) -> Option<&super::NativeProfileCreationConsentViewV1> {
        self.creation.as_ref()
    }
    /// Report the admitted surface's explicit creation action after account
    /// checking and worker cleanup. Does not itself grant native mutation.
    /// # Errors
    /// Wrong purpose or attempt, expiry, parent loss or repeated completion.
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    pub fn confirm_creation(&mut self, check: NativePasswordAccountCheckV1) -> Result<()> {
        self.complete_purpose(check, super::CREATED_CONSENT)
    }
    #[allow(clippy::needless_pass_by_value)] // One-use observation consumption.
    fn complete_purpose(
        &mut self,
        check: NativePasswordAccountCheckV1,
        terminal: &[u8],
    ) -> Result<()> {
        self.run(|owner| {
            let expected = if owner.abandonment.is_some() {
                CONSENTED
            } else {
                CHECKED
            };
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            let expected = if owner.creation.is_some() {
                super::CREATED_CONSENT
            } else {
                expected
            };
            if owner.phase != Phase::Active
                || terminal != expected
                || !check.matches_context(&owner.binding.ok_or(REFUSED)?.digest)
            {
                return Err(REFUSED);
            }
            owner.clock.retiring()?;
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            checked(transport.poll_once())?;
            reject_lane(transport, TlsLaneV1::Control)?;
            reject_lane(transport, TlsLaneV1::Data)?;
            if checked(transport.queue_control(terminal))? != TlsQueueResultV1::Queued {
                return Err(REFUSED);
            }
            owner.phase = Phase::Retiring;
            Ok(())
        })
    }
    /// Drive the one terminal ACK. True permits only a content-free zero exit.
    /// # Errors
    /// Wrong phase/record, expired original retirement budget or parent/transport loss.
    pub fn poll_completion(&mut self) -> Result<bool> {
        self.run(|owner| {
            if owner.phase != Phase::Retiring {
                return Err(REFUSED);
            }
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            checked(transport.poll_once())?;
            reject_lane(transport, TlsLaneV1::Data)?;
            let done = checked(
                transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                    fence.check_current()?;
                    if bytes != ACK {
                        return Err(TlsChannelErrorV1);
                    }
                    Ok(())
                }),
            )?
            .is_some();
            if done {
                owner.transport = None;
                owner.phase = Phase::Finished;
            }
            Ok(done)
        })
    }
    /// Irreversible parent-channel retirement; caller still owns worker cleanup.
    pub fn cancel(&mut self) {
        self.phase = Phase::Refused;
        self.transport = None;
        self.socket = None;
        self.pending_reply = None;
        self.assets = None;
        self.abandonment = None;
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        {
            self.creation = None;
        }
    }
}
struct Guard<'a> {
    owner: &'a mut NativeAuthenticationPromptEntryV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeAuthenticationPromptEntryV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
