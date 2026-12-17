//! Own the exact admitted comparison child through terminal exchange and cleanup.
use super::channel::{
    LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
};
use super::{
    NativeContactPromptProgressV1 as Progress, REFUSED, Result, Transport, bootstrap, checked,
    clock::Clock,
    protocol::{Binding, Configuration, MATCHED, READY, RETIRE, check_control, control},
    reject_lane,
};
use crate::integration_evidence::ClientContactComparisonV1;
use rustix::fd::{AsFd, OwnedFd};
use std::{
    fmt,
    process::ExitStatus,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientChildV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};
use wobbegong_secure_identity::InviteDirectionV1;

/// Once-taken observation of an admitted prompt's comparison claim and zero exit.
///
/// Not a `VerifiedContact`, live native lease, trusted wall clock or write permit.
/// The enclosing native owner must retain its exact request and independently
/// validate lifecycle, scope, original clocks and current history/store CAS.
/// Collection must precede the fixed child-retirement ceiling. This observation
/// preserves the original request deadline; taking it never starts another clock.
/// Programmatic fixture activation is not human evidence.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeContactComparisonCheckV1;
/// fn duplicate(value: NativeContactComparisonCheckV1) { let _ = value.clone(); }
/// ```
pub struct NativeContactComparisonCheckV1 {
    configuration: Configuration,
    // Original challenge/configuration/clock transcript commitment; never a permit.
    context: [u8; 32],
    clock: Option<Clock>,
}
impl NativeContactComparisonCheckV1 {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(in crate::integration_evidence) fn persistent_context(
        &mut self,
        comparison: &ClientContactComparisonV1,
        scope: [u8; 32],
        direction: InviteDirectionV1,
    ) -> Result<[u8; 32]> {
        self.check_comparison(comparison, scope, direction)?;
        Ok(self.context)
    }
    /// Check exact immutable comparison/context data and this observation's clock.
    /// It grants no native authority and does not check signed-invite wall time.
    /// A mismatch/error permanently retires the observation.
    /// # Errors
    /// Wrong data/direction/scope, original time/process/namespace loss or reuse after failure.
    pub fn check_comparison(
        &mut self,
        comparison: &ClientContactComparisonV1,
        scope: [u8; 32],
        direction: InviteDirectionV1,
    ) -> Result<()> {
        let result = (|| {
            self.clock.as_mut().ok_or(REFUSED)?.check()?;
            let expected = Configuration::from_comparison(comparison, scope, direction)?;
            if self.configuration != expected {
                return Err(REFUSED);
            }
            if self.context == [0; 32] {
                return Err(REFUSED);
            }
            self.clock.as_mut().ok_or(REFUSED)?.check()
        })();
        if result.is_err() {
            self.clock = None;
        }
        result
    }
}
impl fmt::Debug for NativeContactComparisonCheckV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeContactComparisonCheckV1([redacted])")
    }
}

struct Offer {
    identity: LocalTlsIdentityV1,
    bytes: Vec<u8>,
    pipes: LinuxPipeDescriptorsV1,
    rights: Option<[OwnedFd; 4]>,
}
/// One separately authorized comparison executable on an explicitly trusted desktop.
///
/// Public bootstrap metadata carries no comparison content. Only the encrypted
/// profile carries the fixed comparison and result. This owner checks the exact
/// direct child and original BOOTTIME/time namespace, not user presence or native
/// custody. Its caller must bracket active calls with retained request/lifecycle
/// checks and cancel on loss. Do not use the ordinary chat renderer as the prompt.
/// The executable, loader, OS and desktop are trusted; this is not a sandbox.
/// Preserve this owner through checked cleanup even after refusal. Drop only
/// requests termination and is never reaping evidence.
pub struct NativeContactPromptProcessV1 {
    child: LinuxClientChildV1,
    clock: Option<Clock>,
    binding: Binding,
    retirement_ceiling: Option<u64>,
    configuration: Option<Configuration>,
    offer: Option<Offer>,
    transport: Option<Transport>,
    progress: Progress,
    failed: bool,
    taken: bool,
    drained: bool,
    retirement_started: Option<Instant>,
}
impl fmt::Debug for NativeContactPromptProcessV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeContactPromptProcessV1([redacted])")
    }
}
impl NativeContactPromptProcessV1 {
    // Bound application-owned retained/transient bytes around this fixed protocol.
    // Bootstrap: both packets plus bounded local/peer/copy DER/PKCS8 material.
    // Active: one input body per lane, fixed outbound configuration/control copies.
    // Inline transport buffers are included by size_of<Self>; a separate allowance
    // covers wrapper/Vec/OS-observation scratch and allocation metadata. TLS/crypto
    // library internals, kernel buffers and the separate GUI are independently
    // bounded by their own layers, not charged as retained application payload.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(crate) fn application_backing_bound() -> usize {
        let bootstrap = 2 * bootstrap::MAX + 9 * 4096;
        let active = Transport::RETAINED_APPLICATION_INPUT_BYTES
            + 2 * super::protocol::CONFIGURE_LIMIT
            + 4 * 1024;
        std::mem::size_of::<Self>()
            + std::mem::size_of::<NativeContactComparisonCheckV1>()
            + bootstrap.max(active)
            + 16 * 1024
    }

    /// Spawn an independently admitted sealed executable for this exact comparison.
    /// Caller scope/deadline remain data; native request ownership is a separate join.
    /// # Errors
    /// Invalid data/direction, exhausted original clock, entropy/TLS/bootstrap failure
    /// or child launch refusal. No fallible work follows successful child creation.
    pub fn spawn_authorized(
        prompt: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        comparison: &ClientContactComparisonV1,
        scope: [u8; 32],
        direction: InviteDirectionV1,
        original_deadline: Instant,
    ) -> Result<Self> {
        let mut clock = Clock::new(original_deadline)?;
        let configuration = Configuration::from_comparison(comparison, scope, direction)?;
        clock.check()?;
        let mut binding = clock.binding();
        checked(getrandom::fill(&mut binding.attempt))?;
        checked(getrandom::fill(&mut binding.challenge))?;
        binding.digest = configuration.digest(&binding)?;
        if !binding.valid() {
            return Err(REFUSED);
        }
        let identity = checked(LocalTlsIdentityV1::contact_confirmation_core())?;
        let bytes = bootstrap::packet(1, &binding, identity.public_identity())?;
        let (pipes, rights) = bootstrap::pipes()?;
        clock.check()?;
        let child = checked(LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
            prompt, desktop,
        ))?;
        Ok(Self {
            child,
            clock: Some(clock),
            binding,
            retirement_ceiling: None,
            configuration: Some(configuration),
            offer: Some(Offer {
                identity,
                bytes,
                pipes,
                rights: Some(rights),
            }),
            transport: None,
            progress: Progress::Starting,
            failed: false,
            taken: false,
            drained: false,
            retirement_started: None,
        })
    }
    fn check(&mut self) -> Result<()> {
        if self.failed || self.taken {
            return Err(REFUSED);
        }
        let clock = self.clock.as_mut().ok_or(REFUSED)?;
        if let Some(ceiling) = self.retirement_ceiling {
            clock.check_before(ceiling)
        } else {
            clock.check()
        }
    }
    fn run<T>(&mut self, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check()?;
        let value = action(guard.owner)?;
        guard.owner.check()?;
        guard.armed = false;
        Ok(value)
    }
    fn live(&mut self) -> Result<()> {
        self.check()?;
        if checked(self.child.poll_exit())?.is_some() {
            return Err(REFUSED);
        }
        self.check()
    }
    fn advance_offer(&mut self, mut offer: Offer) -> Result<()> {
        if let Some(rights) = &offer.rights {
            let fds: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
            if bootstrap::send(checked(self.child.bootstrap_fd())?, &offer.bytes, &fds)? {
                offer.rights = None;
            }
            self.live()?;
        }
        if offer.rights.is_none() {
            let credentials = checked(self.child.peer_credentials())?;
            if let Some((bytes, _)) =
                bootstrap::receive(checked(self.child.bootstrap_fd())?, credentials, 0)?
            {
                self.live()?;
                let (binding, public) = bootstrap::parse(&bytes, 2)?;
                if binding != self.binding {
                    return Err(REFUSED);
                }
                self.child.retire_bootstrap();
                self.transport = Some(checked(Transport::core(
                    checked(offer.identity.bind_peer(public))?,
                    binding.attempt,
                    binding.challenge,
                    binding.digest,
                    offer.pipes,
                ))?);
                return self.live();
            }
        }
        self.offer = Some(offer);
        Ok(())
    }
    /// Drive one bounded nonblocking turn, retaining ownership on every error.
    /// # Errors
    /// Early/failed exit, clock or namespace loss, unexpected record or failed I/O.
    pub fn poll_once(&mut self) -> Result<Progress> {
        self.run(Self::advance)
    }
    fn advance(&mut self) -> Result<Progress> {
        if self.progress == Progress::Retiring {
            self.drained = checked(
                self.transport
                    .as_mut()
                    .ok_or(REFUSED)?
                    .poll_output_retirement(),
            )?;
        }
        if let Some(status) = checked(self.child.poll_exit())? {
            if !status.success()
                || !self.drained
                || !matches!(self.progress, Progress::Retiring | Progress::Reaped)
            {
                return Err(REFUSED);
            }
            self.transport = None;
            self.progress = Progress::Reaped;
            return Ok(self.progress);
        }
        if let Some(offer) = self.offer.take() {
            self.advance_offer(offer)?;
            return Ok(self.progress);
        }
        if self.progress == Progress::Retiring {
            return Ok(self.progress);
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        if checked(transport.is_paired())? {
            reject_lane(transport, TlsLaneV1::Data)?;
            let expected = match self.progress {
                Progress::Starting => READY,
                Progress::Comparing => MATCHED,
                _ => return Err(REFUSED),
            };
            let received = checked(transport.with_application(
                TlsLaneV1::Control,
                |bytes, fence| {
                    fence.check_current()?;
                    check_control(bytes, expected, &self.binding).map_err(|_| TlsChannelErrorV1)
                },
            ))?
            .is_some();
            if received {
                self.live()?;
                if self.progress == Progress::Starting {
                    let bytes = self.configuration.as_ref().ok_or(REFUSED)?.encode()?;
                    if checked(self.transport.as_mut().ok_or(REFUSED)?.queue_data(&bytes))?
                        != TlsQueueResultV1::Queued
                    {
                        return Err(REFUSED);
                    }
                    self.clock.as_mut().ok_or(REFUSED)?.ready()?;
                    self.progress = Progress::Comparing;
                } else {
                    self.retirement_ceiling =
                        Some(self.clock.as_mut().ok_or(REFUSED)?.retirement_ceiling()?);
                    let bytes = control(RETIRE, &self.binding)?;
                    let transport = self.transport.as_mut().ok_or(REFUSED)?;
                    if checked(transport.queue_control(&bytes))? != TlsQueueResultV1::Queued {
                        return Err(REFUSED);
                    }
                    checked(transport.begin_output_retirement())?;
                    self.progress = Progress::Retiring;
                }
            }
        }
        Ok(self.progress)
    }
    /// Move out one original-clock observation after exact successful child reaping.
    /// No new deadline or duplicated receipt is created.
    /// # Errors
    /// Stale, refused, previously taken or failed owner. Cleanup remains required.
    pub fn take_check(&mut self) -> Result<Option<NativeContactComparisonCheckV1>> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check()?;
        if guard.owner.progress != Progress::Reaped {
            guard.armed = false;
            return Ok(None);
        }
        let configuration = guard.owner.configuration.take().ok_or(REFUSED)?;
        guard.owner.check()?;
        let clock = guard.owner.clock.take().ok_or(REFUSED)?;
        guard.owner.taken = true;
        guard.armed = false;
        Ok(Some(NativeContactComparisonCheckV1 {
            configuration,
            context: guard.owner.binding.digest,
            clock: Some(clock),
        }))
    }
    /// Permanently refuse and request termination of this exact child.
    pub fn cancel(&mut self) {
        self.retirement_started.get_or_insert_with(Instant::now);
        self.failed = true;
        self.offer = None;
        self.transport = None;
        self.configuration = None;
        let _ = self.child.request_stop();
    }
    /// Nonblocking cleanup witness after refusal, independent of the expired ceremony.
    /// The Boolean reports a two-second cleanup overrun, never operation success.
    /// # Errors
    /// Child observation failed; retain the owner and continue checked cleanup.
    pub fn poll_retirement(&mut self) -> Result<(Option<ExitStatus>, bool)> {
        self.cancel();
        let exit = checked(self.child.poll_exit())?;
        Ok((
            exit,
            self.retirement_started.ok_or(REFUSED)?.elapsed() >= Duration::from_secs(2),
        ))
    }
    /// Checked direct-child kill/reap; this says nothing about native mutation.
    #[must_use]
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        self.cancel();
        self.child.shutdown()
    }
}
struct Guard<'a> {
    owner: &'a mut NativeContactPromptProcessV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeContactPromptProcessV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(test)]
#[path = "process_tests.rs"]
mod tests;
