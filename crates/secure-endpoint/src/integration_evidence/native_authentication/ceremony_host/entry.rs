//! Dedicated host entry: never opens native custody or accepts replacement code.
use super::super::{
    channel::{LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1},
    process::Process,
    prompt::receive_artifact,
};
use super::{
    Binding, Clock, Configuration, Control, Duration, Instant, LinuxClientExecutableV1,
    NativeAuthenticationPromptProcessV1, Operation, PromptProgress, REFUSED, Reply, Result,
    TlsLaneV1, TlsQueueResultV1, Transport, TrustedDesktopWaylandV1, bootstrap, checked, fmt,
    protocol, reject_lane,
};
use rustix::fd::{AsFd, OwnedFd};

struct Active {
    operation: Operation,
    clock: Option<Clock>,
    child: Option<NativeAuthenticationPromptProcessV1>,
    cancelled: bool,
    reply: Option<Reply>,
    reply_queued: bool,
}
impl Active {
    fn cancel(&mut self) {
        self.cancelled = true;
        if let Some(child) = &mut self.child {
            child.cancel();
        }
    }
    fn progress(&mut self) -> Result<()> {
        if self.reply.is_some() {
            return Ok(());
        }
        if self
            .clock
            .as_mut()
            .is_none_or(|clock| clock.check().is_err())
        {
            self.cancel();
        }
        let Some(child) = &mut self.child else {
            self.finish(0);
            return Ok(());
        };
        if self.cancelled {
            let (exit, late) = child.poll_retirement()?;
            if late {
                return Err(REFUSED);
            }
            if exit.is_some() {
                self.finish(0);
            }
            return Ok(());
        }
        match child.poll_once() {
            Ok(PromptProgress::Reaped) => {
                let result: Result<u64> = (|| {
                    self.clock.as_mut().ok_or(REFUSED)?.check()?;
                    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
                    if let Some(description) = &self.operation.creation {
                        if self.operation.abandonment.is_some() {
                            return Err(REFUSED);
                        }
                        let end = child
                            .take_creation_consent()?
                            .ok_or(REFUSED)?
                            .host_deadline(
                                &self.operation.binding.digest,
                                &self.operation.account,
                                description,
                            )?;
                        self.clock
                            .as_mut()
                            .ok_or(REFUSED)?
                            .narrow_host_receipt(end)?;
                        return Ok(end);
                    }
                    let end = if let Some(description) = &self.operation.abandonment {
                        child
                            .take_abandonment_consent()?
                            .ok_or(REFUSED)?
                            .host_deadline(
                                &self.operation.binding.digest,
                                &self.operation.account,
                                description,
                            )?
                    } else {
                        child.take_check()?.ok_or(REFUSED)?.host_deadline(
                            &self.operation.binding.digest,
                            &self.operation.account,
                        )?
                    };
                    self.clock
                        .as_mut()
                        .ok_or(REFUSED)?
                        .narrow_host_receipt(end)?;
                    Ok(end)
                })();
                match result {
                    Ok(end) => self.finish(end),
                    Err(_) => self.cancel(),
                }
            }
            Ok(_) => (),
            Err(_) => self.cancel(),
        }
        Ok(())
    }
    fn finish(&mut self, end: u64) {
        self.reply = Some(Reply::for_operation(&self.operation, end));
        // Only callers that observed reaping (or never spawned) reach this point.
        self.child = None;
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Strict no-argument inherited credential-host entry, started before core custody.
///
/// Permanently hardens its dedicated single main thread before keys or children.
/// It pins the actual parent and trusted desktop, accepts exactly three sealed
/// public credential executables at startup and never accepts replacement code.
/// Only the existing admitted prompt process can produce a checked account result.
/// The host has no profile, message, password, arbitrary command or native permit.
/// Parent/host/ELF loader/desktop/OS trust and existing descendant-cleanup limitations
/// remain explicit; these process checks are not a hostile-code sandbox.
///
/// Drive continuously, retain on error, and call `poll_cleanup` until the exact
/// owned prompt is reaped. Drop requests termination but proves no cleanup.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationHostEntryV1;
/// let forged = NativeAuthenticationHostEntryV1 { ready: true };
/// ```
pub struct NativeAuthenticationHostEntryV1 {
    process: Process,
    parent: bootstrap::Parent,
    socket: Option<OwnedFd>,
    desktop: TrustedDesktopWaylandV1,
    epoch: Clock,
    binding: Option<Binding>,
    bootstrap_reply: Option<Vec<u8>>,
    assets: Option<[OwnedFd; 3]>,
    artifacts: Option<[LinuxClientExecutableV1; 3]>,
    configuration: Option<Configuration>,
    transport: Option<Transport>,
    configure_requested: bool,
    ready: bool,
    sequence: u64,
    last: Option<(u64, [u8; 32])>,
    early_cancel: Option<(u64, [u8; 32])>,
    active: Option<Active>,
    stopping: bool,
}
impl fmt::Debug for NativeAuthenticationHostEntryV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationHostEntryV1([redacted])")
    }
}
impl NativeAuthenticationHostEntryV1 {
    /// Claim the strict inherited entry once, before threads, TLS keys or children.
    /// # Errors
    /// Invalid process/privilege/descriptor/parent/desktop/clock state, including reuse.
    pub fn from_inherited_bootstrap() -> Result<Self> {
        let process = Process::harden()?;
        let (parent, socket) = bootstrap::claim_prompt()?;
        let epoch = Clock::new(
            Instant::now()
                .checked_add(Duration::from_secs(120))
                .ok_or(REFUSED)?,
        )?;
        let desktop = checked(TrustedDesktopWaylandV1::from_renderer_environment())?;
        process.check_startup()?;
        Ok(Self {
            process,
            parent,
            socket: Some(socket),
            desktop,
            epoch,
            binding: None,
            bootstrap_reply: None,
            assets: None,
            artifacts: None,
            configuration: None,
            transport: None,
            configure_requested: false,
            ready: false,
            sequence: 0,
            last: None,
            early_cancel: None,
            active: None,
            stopping: false,
        })
    }
    fn fence(&mut self) -> Result<()> {
        if self.stopping {
            return Err(REFUSED);
        }
        self.parent.check()?;
        self.process.check_startup()?;
        if self.ready {
            self.epoch.check_host_epoch()?;
        } else {
            self.epoch.check()?;
        }
        // A positive result remains constrained at every actual output turn.
        // Once its clock is lost, close rather than write a stale checked record.
        if let Some(active) = &mut self.active
            && active.reply.is_some_and(|reply| reply.end != 0)
        {
            active.clock.as_mut().ok_or(REFUSED)?.check()?;
        }
        Ok(())
    }
    fn bootstrap(&mut self) -> Result<()> {
        let socket = self.socket.as_ref().ok_or(REFUSED)?;
        if self.binding.is_none() {
            let Some((bytes, fds)) =
                bootstrap::receive_host(socket.as_fd(), self.parent.expected(), 7)?
            else {
                return Ok(());
            };
            let (binding, public) = protocol::parse_packet(&bytes, 1)?;
            self.epoch.bind(&binding)?;
            let identity = checked(LocalTlsIdentityV1::authentication_worker())?;
            let reply = protocol::packet(2, &binding, identity.public_identity())?;
            let mut fds = fds.into_iter();
            let mut next = || fds.next().ok_or(REFUSED);
            let pipes = checked(LinuxPipeDescriptorsV1::new(
                next()?,
                next()?,
                next()?,
                next()?,
            ))?;
            self.assets = Some([next()?, next()?, next()?]);
            self.transport = Some(checked(Transport::worker(
                checked(identity.bind_peer(public))?,
                binding.attempt,
                binding.challenge,
                binding.digest,
                pipes,
            ))?);
            self.binding = Some(binding);
            self.bootstrap_reply = Some(reply);
        }
        if let Some(bytes) = &self.bootstrap_reply
            && bootstrap::send_host(socket.as_fd(), bytes, &[])?
        {
            self.bootstrap_reply = None;
            self.socket = None;
        }
        Ok(())
    }
    fn configure(&mut self) -> Result<()> {
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        reject_lane(transport, TlsLaneV1::Control)?;
        if !self.configure_requested {
            if checked(transport.queue_control(&Control::Configure.encode()))?
                != TlsQueueResultV1::Queued
            {
                return Err(REFUSED);
            }
            self.configure_requested = true;
        }
        let binding = self.binding.ok_or(REFUSED)?;
        let configuration =
            checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                fence.check_current()?;
                Configuration::parse(bytes, &binding).map_err(|_| TlsChannelErrorV1)
            }))?;
        let Some(configuration) = configuration else {
            return Ok(());
        };
        let [prompt, worker, exec] = self.assets.take().ok_or(REFUSED)?;
        let prompt = receive_artifact(prompt, configuration.artifacts[0])?;
        self.fence()?;
        let worker = receive_artifact(worker, configuration.artifacts[1])?;
        self.fence()?;
        let exec = receive_artifact(exec, configuration.artifacts[2])?;
        self.fence()?;
        self.artifacts = Some([prompt, worker, exec]);
        self.configuration = Some(configuration);
        self.epoch.ready()?;
        self.ready = true;
        if checked(
            self.transport
                .as_mut()
                .ok_or(REFUSED)?
                .queue_control(&Control::Ready(0).encode()),
        )? != TlsQueueResultV1::Queued
        {
            return Err(REFUSED);
        }
        Ok(())
    }
    fn control(&mut self, control: Control) -> Result<()> {
        match control {
            Control::Stop => self.cancel(),
            Control::Cancel(sequence, digest) => {
                if let Some(active) = &mut self.active {
                    if (sequence, digest)
                        != (active.operation.sequence, active.operation.binding.digest)
                    {
                        return Err(REFUSED);
                    }
                    active.cancel();
                } else if self.last == Some((sequence, digest)) {
                    // A crossing cancel after the exact ACK has no authority or effect.
                } else if sequence == self.sequence.checked_add(1).ok_or(REFUSED)?
                    && self.early_cancel.is_none()
                {
                    self.early_cancel = Some((sequence, digest));
                } else {
                    return Err(REFUSED);
                }
            }
            Control::Acknowledge(sequence, digest) => {
                let active = self.active.as_ref().ok_or(REFUSED)?;
                let reply = active.reply.ok_or(REFUSED)?;
                if !active.reply_queued
                    || (sequence, digest) != (reply.sequence, reply.digest)
                    || active.child.is_some()
                {
                    return Err(REFUSED);
                }
                self.last = Some((sequence, digest));
                self.active = None;
                if checked(
                    self.transport
                        .as_mut()
                        .ok_or(REFUSED)?
                        .queue_control(&Control::Ready(sequence).encode()),
                )? != TlsQueueResultV1::Queued
                {
                    return Err(REFUSED);
                }
            }
            _ => return Err(REFUSED),
        }
        Ok(())
    }
    fn start(&mut self, operation: Operation) -> Result<()> {
        if self.active.is_some() {
            return Err(REFUSED);
        }
        let clock: Result<Clock> = (|| {
            let mut clock = Clock::new(
                Instant::now()
                    .checked_add(Duration::from_secs(120))
                    .ok_or(REFUSED)?,
            )?;
            clock.bind(&operation.binding)?;
            clock.ready()?;
            Ok(clock)
        })();
        let cancelled = if let Some(cancel) = self.early_cancel.take() {
            if cancel != (operation.sequence, operation.binding.digest) {
                return Err(REFUSED);
            }
            true
        } else {
            false
        };
        self.sequence = operation.sequence;
        self.active = Some(Active {
            operation,
            cancelled: cancelled || clock.is_err(),
            clock: clock.ok(),
            child: None,
            reply: None,
            reply_queued: false,
        });
        if self.active.as_ref().ok_or(REFUSED)?.cancelled {
            return Ok(());
        }
        self.fence()?;
        let result: Result<()> = (|| {
            let artifacts = self.artifacts.as_ref().ok_or(REFUSED)?;
            let prompt = checked(artifacts[0].try_duplicate())?;
            let worker = checked(artifacts[1].try_duplicate())?;
            let exec = checked(artifacts[2].try_duplicate())?;
            let active = self.active.as_mut().ok_or(REFUSED)?;
            let deadline = active.clock.as_mut().ok_or(REFUSED)?.pam_deadline()?;
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if let Some(description) = active.operation.creation.clone() {
                if active.operation.abandonment.is_some() {
                    return Err(REFUSED);
                }
                let child = NativeAuthenticationPromptProcessV1::spawn_creation(
                    prompt,
                    worker,
                    exec,
                    &self.desktop,
                    active.operation.binding.digest,
                    &active.operation.account,
                    self.configuration.ok_or(REFUSED)?.policy,
                    deadline,
                    description,
                )?;
                active.child = Some(child);
                return Ok(());
            }
            let child = NativeAuthenticationPromptProcessV1::spawn_with_description(
                prompt,
                worker,
                exec,
                &self.desktop,
                active.operation.binding.digest,
                &active.operation.account,
                self.configuration.ok_or(REFUSED)?.policy,
                deadline,
                active.operation.abandonment.clone(),
            )?;
            // Ownership is installed before any fallible post-spawn check.
            active.child = Some(child);
            Ok(())
        })();
        // Retain immediately, before any fallible host/parent/native supervision.
        match result {
            Ok(()) => (),
            Err(_) => self.active.as_mut().ok_or(REFUSED)?.cancel(),
        }
        Ok(())
    }
    fn advance(&mut self) -> Result<()> {
        if self.socket.is_some() {
            return self.bootstrap();
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        if !checked(transport.is_paired())? {
            return Ok(());
        }
        if !self.ready {
            return self.configure();
        }
        let control = checked(
            transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                fence.check_current()?;
                Control::parse(bytes).map_err(|_| TlsChannelErrorV1)
            }),
        )?;
        if let Some(control) = control {
            self.control(control)?;
        }
        if self.stopping {
            return Ok(());
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        if self.active.is_some() {
            reject_lane(transport, TlsLaneV1::Data)?;
        } else {
            let next = self.sequence.checked_add(1).ok_or(REFUSED)?;
            let binding = self.binding.ok_or(REFUSED)?;
            let configuration = self.configuration.ok_or(REFUSED)?;
            let operation =
                checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
                    fence.check_current()?;
                    Operation::parse(bytes, next, &binding, &configuration)
                        .map_err(|_| TlsChannelErrorV1)
                }))?;
            if let Some(operation) = operation {
                self.start(operation)?;
            }
        }
        if let Some(active) = &mut self.active {
            active.progress()?;
            if let Some(reply) = active.reply
                && !active.reply_queued
            {
                if reply.end != 0 {
                    active.clock.as_mut().ok_or(REFUSED)?.check()?;
                }
                active.reply_queued = checked(
                    self.transport
                        .as_mut()
                        .ok_or(REFUSED)?
                        .queue_data(&reply.encode()),
                )? == TlsQueueResultV1::Queued;
            }
        }
        Ok(())
    }
    /// Drive one bounded turn. True means a requested stop reaped the owned prompt.
    /// # Errors
    /// Lost parent/process/clock, invalid or replayed input, startup/cleanup failure.
    pub fn poll_once(&mut self) -> Result<bool> {
        if self.stopping {
            return self.poll_cleanup().map(|v| v.0);
        }
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.fence()?;
        guard.owner.advance()?;
        if !guard.owner.stopping {
            guard.owner.fence()?;
        }
        guard.armed = false;
        Ok(false)
    }
    /// Close parent transport and irreversibly cancel any current prompt.
    pub fn cancel(&mut self) {
        self.stopping = true;
        self.transport = None;
        self.socket = None;
        self.assets = None;
        self.bootstrap_reply = None;
        if let Some(active) = &mut self.active {
            active.cancel();
        }
    }
    /// Retain through exact direct-prompt reaping, even after parent/operation loss.
    /// # Errors
    /// Child observation failed; keep ownership and continue cleanup.
    pub fn poll_cleanup(&mut self) -> Result<(bool, bool)> {
        self.cancel();
        if let Some(active) = &mut self.active
            && let Some(child) = &mut active.child
        {
            let (exit, late) = child.poll_retirement()?;
            if exit.is_some() {
                active.child = None;
            }
            return Ok((exit.is_some(), late));
        }
        Ok((true, false))
    }
}
impl Drop for NativeAuthenticationHostEntryV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
struct Guard<'a> {
    owner: &'a mut NativeAuthenticationHostEntryV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
