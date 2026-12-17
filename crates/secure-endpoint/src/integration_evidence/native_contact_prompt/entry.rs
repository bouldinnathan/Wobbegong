//! Dedicated inherited comparison entry; harden before GTK, keys or configuration.
use super::{
    REFUSED, Result, Transport, bootstrap,
    channel::{
        LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
    },
    checked,
    clock::Clock,
    process::Process,
    protocol::{
        Binding, Configuration, MATCHED, NativeContactPromptViewV1, READY, RETIRE, check_control,
        control,
    },
    reject_lane,
};
use rustix::fd::{AsFd, OwnedFd};
use std::{
    fmt,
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

/// One-use inherited entry for a separately admitted comparison executable.
///
/// Claim on the sole initial main thread before GTK or keys. Exact no-argument,
/// cwd/stdio/fd and trusted Wayland environment checks bind the actual parent,
/// pidfd and parent-death SIGKILL. Hardening is permanent; failure requires exit.
/// This is not a sandbox, native lease, human-presence sensor or contact permit.
/// The executable and its input/display stack remain trusted. Only its reviewed
/// UI action may call `confirm_matching_codes`; programmatic calls prove no human
/// comparison. Continuously drive the entry while displaying the retained view.
pub struct NativeContactPromptEntryV1 {
    process: Process,
    parent: bootstrap::Parent,
    socket: Option<OwnedFd>,
    desktop: TrustedDesktopWaylandV1,
    clock: Clock,
    binding: Option<Binding>,
    pending_reply: Option<Vec<u8>>,
    configuration: Option<Configuration>,
    transport: Option<Transport>,
    phase: Phase,
    ready: bool,
}
impl fmt::Debug for NativeContactPromptEntryV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeContactPromptEntryV1([redacted])")
    }
}
impl NativeContactPromptEntryV1 {
    /// Permanently harden and claim the sole inherited parent before GTK starts.
    /// # Errors
    /// Repeated/privileged/threaded entry, invalid descriptors/environment or OS failure.
    pub fn from_inherited_bootstrap() -> Result<Self> {
        let process = Process::harden()?;
        let original = Instant::now()
            .checked_add(Duration::from_secs(120))
            .ok_or(REFUSED)?;
        // Inventory inherited descriptors before retaining any new one.
        let (parent, socket) = bootstrap::claim()?;
        let clock = Clock::new(original)?;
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
            configuration: None,
            transport: None,
            phase: Phase::Bootstrap,
            ready: false,
        })
    }
    /// The explicitly trusted desktop selector, not independent display authority.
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
    fn run<T>(&mut self, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.fence()?;
        let value = action(guard.owner)?;
        guard.owner.fence()?;
        guard.armed = false;
        Ok(value)
    }
    fn bootstrap(&mut self) -> Result<()> {
        self.process.check_startup()?;
        if self.binding.is_some() {
            return Err(REFUSED);
        }
        let socket = self.socket.as_ref().ok_or(REFUSED)?;
        let Some((bytes, fds)) = bootstrap::receive(socket.as_fd(), self.parent.expected(), 4)?
        else {
            return Ok(());
        };
        let (binding, public) = bootstrap::parse(&bytes, 1)?;
        self.clock.bind(&binding)?;
        self.fence()?;
        let identity = checked(LocalTlsIdentityV1::contact_confirmation_prompt())?;
        let reply = bootstrap::packet(2, &binding, identity.public_identity())?;
        let mut fds = fds.into_iter();
        let mut next = || fds.next().ok_or(REFUSED);
        let pipes = checked(LinuxPipeDescriptorsV1::new(
            next()?,
            next()?,
            next()?,
            next()?,
        ))?;
        let material = checked(identity.bind_peer(public))?;
        self.transport = Some(checked(Transport::prompt(
            material,
            binding.attempt,
            binding.challenge,
            binding.digest,
            pipes,
        ))?);
        self.binding = Some(binding);
        self.fence()?;
        self.pending_reply = Some(reply);
        Ok(())
    }
    /// Drive original-deadline setup. True permits GTK initialization and display.
    /// # Errors
    /// Wrong parent/context/rights, unexpected records, original expiry or OS failure.
    /// A second call after activation refuses; no new configuration can replace it.
    pub fn poll_startup(&mut self) -> Result<bool> {
        self.run(|owner| {
            owner.process.check_startup()?;
            if !matches!(owner.phase, Phase::Bootstrap | Phase::Configuration) {
                return Err(REFUSED);
            }
            if owner.phase == Phase::Bootstrap {
                if owner.pending_reply.is_none() {
                    owner.bootstrap()?;
                }
                if let Some(bytes) = &owner.pending_reply
                    && bootstrap::send(owner.socket.as_ref().ok_or(REFUSED)?.as_fd(), bytes, &[])?
                {
                    owner.pending_reply = None;
                    owner.socket = None;
                    owner.phase = Phase::Configuration;
                }
                return Ok(false);
            }
            let binding = owner.binding.ok_or(REFUSED)?;
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            checked(transport.poll_once())?;
            if !checked(transport.is_paired())? {
                return Ok(false);
            }
            reject_lane(transport, TlsLaneV1::Control)?;
            if !owner.ready {
                let bytes = control(READY, &binding)?;
                if checked(transport.queue_control(&bytes))? != TlsQueueResultV1::Queued {
                    return Err(REFUSED);
                }
                owner.ready = true;
            }
            let configuration =
                checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                    fence.check_current()?;
                    Configuration::parse(bytes, &binding).map_err(|_| TlsChannelErrorV1)
                }))?;
            let Some(configuration) = configuration else {
                return Ok(false);
            };
            owner.clock.ready()?;
            owner.configuration = Some(configuration);
            owner.phase = Phase::Active;
            Ok(true)
        })
    }
    fn active(&mut self) -> Result<()> {
        if self.phase != Phase::Active {
            return Err(REFUSED);
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        reject_lane(transport, TlsLaneV1::Control)?;
        reject_lane(transport, TlsLaneV1::Data)
    }
    /// Check original parent/process/time and reject unsolicited encrypted input.
    /// # Errors
    /// Any stale or terminal state; the enclosing executable must retire its surface.
    pub fn poll_active(&mut self) -> Result<()> {
        self.run(Self::active)
    }
    /// Obtain only this entry's exact literal display data under active checks.
    /// # Errors
    /// Retired/lost parent or process, unexpected input, wrong phase or original expiry.
    pub fn comparison_view(&mut self) -> Result<NativeContactPromptViewV1> {
        self.run(|owner| {
            owner.active()?;
            Ok(owner.configuration.as_ref().ok_or(REFUSED)?.view())
        })
    }
    /// Record one match action from the separately trusted comparison UI.
    /// No contact is verified here. The admitted executable must perform its
    /// actual mapped-surface/input checks; this transport cannot detect a human.
    /// # Errors
    /// Repeated action, wrong phase, unexpected input or original lifetime/parent loss.
    pub fn confirm_matching_codes(&mut self) -> Result<()> {
        self.run(|owner| {
            owner.active()?;
            owner.clock.retiring()?;
            let bytes = control(MATCHED, &owner.binding.ok_or(REFUSED)?)?;
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            if checked(transport.queue_control(&bytes))? != TlsQueueResultV1::Queued {
                return Err(REFUSED);
            }
            owner.configuration = None;
            owner.phase = Phase::Retiring;
            Ok(())
        })
    }
    /// Await the one bound terminal acknowledgment; true permits a zero exit.
    /// # Errors
    /// Wrong/reflected/replayed record, late original/terminal deadline or parent loss.
    pub fn poll_completion(&mut self) -> Result<bool> {
        self.run(|owner| {
            if owner.phase != Phase::Retiring {
                return Err(REFUSED);
            }
            let binding = owner.binding.ok_or(REFUSED)?;
            let transport = owner.transport.as_mut().ok_or(REFUSED)?;
            checked(transport.poll_once())?;
            reject_lane(transport, TlsLaneV1::Data)?;
            let done = checked(
                transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                    fence.check_current()?;
                    check_control(bytes, RETIRE, &binding).map_err(|_| TlsChannelErrorV1)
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
    /// Permanently close this entry; the executable must exit and retire its surface.
    pub fn cancel(&mut self) {
        self.phase = Phase::Refused;
        self.transport = None;
        self.socket = None;
        self.pending_reply = None;
        self.configuration = None;
    }
}
struct Guard<'a> {
    owner: &'a mut NativeContactPromptEntryV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeContactPromptEntryV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
