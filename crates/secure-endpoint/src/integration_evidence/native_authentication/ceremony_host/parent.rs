//! Original-thread owner of one prestarted host; request clocks never renew.
use super::super::{
    channel::{LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1},
    prompt::artifact_digest,
};
use super::{
    Binding, ClientChildStopV1, Clock, Configuration, Control, Duration, Instant,
    LinuxClientChildV1, LinuxClientExecutableV1, NativeAbandonmentConsentViewV1,
    NativeAuthenticationHostOutcomeV1, NativeAuthenticationHostProgressV1,
    NativePromptAbandonmentConsentV1, NativePromptAccountCheckV1, Operation, REFUSED, Reply,
    Result, TlsLaneV1, TlsQueueResultV1, Transport, TrustedDesktopWaylandV1, bootstrap, checked,
    fmt, protocol, reject_lane,
};
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
use super::{NativeProfileCreationConsentViewV1, NativePromptCreationConsentV1};
use rustix::fd::{AsFd, OwnedFd};
use zeroize::Zeroizing;

// Constructible only by this parent's completed creation-purpose reply path.
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub(in crate::integration_evidence::native_authentication) struct HostCreationReceipt {
    account: HostReceipt,
    description: NativeProfileCreationConsentViewV1,
}
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
impl HostCreationReceipt {
    pub(in crate::integration_evidence::native_authentication) fn into_parts(
        self,
    ) -> (HostReceipt, NativeProfileCreationConsentViewV1) {
        (self.account, self.description)
    }
}

// Only this fixed parent's completed protocol path constructs this handoff.
// Sibling authentication code cannot manufacture it from context/clock inputs.
pub(in crate::integration_evidence::native_authentication) struct HostReceipt {
    scope: Zeroizing<[u8; 32]>,
    account: Zeroizing<String>,
    freshness: Clock,
}
impl HostReceipt {
    pub(in crate::integration_evidence::native_authentication) fn into_parts(
        self,
    ) -> (Zeroizing<[u8; 32]>, Zeroizing<String>, Clock) {
        (self.scope, self.account, self.freshness)
    }
}
// Only this parent's exact abandonment reply path may construct this wrapper.
pub(in crate::integration_evidence::native_authentication) struct HostAbandonmentReceipt {
    account: HostReceipt,
    description: NativeAbandonmentConsentViewV1,
}
impl HostAbandonmentReceipt {
    pub(in crate::integration_evidence::native_authentication) fn into_parts(
        self,
    ) -> (HostReceipt, NativeAbandonmentConsentViewV1) {
        (self.account, self.description)
    }
}

struct Offer {
    identity: LocalTlsIdentityV1,
    bytes: Vec<u8>,
    pipes: LinuxPipeDescriptorsV1,
    rights: Option<[OwnedFd; 4]>,
    artifacts: [LinuxClientExecutableV1; 3],
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum RequestPhase {
    Unqueued,
    AwaitReply,
    Acknowledging,
    AwaitReady,
    Ready,
}
struct Pending {
    operation: Operation,
    clock: Clock,
    phase: RequestPhase,
    cancelled: bool,
    cancel_queued: bool,
    reply: Option<Reply>,
}

/// One independently admitted credential host, spawned before messaging custody.
///
/// The fixed host owns no messaging keys or profile. It launches only the three
/// original admitted credential executables and one attempt at a time. No password
/// reaches this owner or the host; account/context/result records use encrypted IPC.
/// Each request still requires external retained operation/account/desktop admission
/// and persistent attempt debit. This API supplies neither nor user consent.
///
/// All four executable owners and their loaders must be independently authorized.
/// Digests bind those exact public bytes, not release authority. The trusted desktop,
/// host, prompt, OS and input stack are not isolated from malicious admitted code.
/// Start and finish pairing before opening native custody. Keep driving on the
/// original thread and cancel requests on source/intent loss. Idle host lifetime
/// preserves its process/time-namespace epoch; it grants no authentication lifetime.
/// Each fresh request has the earlier supplied deadline and unchanged 120-second
/// ceiling; a receipt is also capped at thirty seconds from request start.
/// No ordinary launcher or native consumer is installed by this constructor.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationHostV1;
/// fn duplicate(v: &NativeAuthenticationHostV1) -> NativeAuthenticationHostV1 { v.clone() }
/// ```
pub struct NativeAuthenticationHostV1 {
    child: LinuxClientChildV1,
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    desktop: TrustedDesktopWaylandV1,
    epoch: Clock,
    binding: Binding,
    configuration: Configuration,
    offer: Option<Offer>,
    transport: Option<Transport>,
    configured: bool,
    ready: bool,
    sequence: u64,
    pending: Option<Pending>,
    failed: bool,
    stopping: Option<Instant>,
}
impl fmt::Debug for NativeAuthenticationHostV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationHostV1([redacted])")
    }
}
impl NativeAuthenticationHostV1 {
    // Only fixed creation composition can borrow this exact owned process for
    // same-source membership. No caller PID or replacement child is accepted.
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    pub(in crate::integration_evidence) fn creation_child(
        &mut self,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<&mut LinuxClientChildV1> {
        self.fence()?;
        if &self.desktop != desktop {
            return Err(REFUSED);
        }
        Ok(&mut self.child)
    }
    /// Spawn the exact sealed host before custody, with fixed credential artifacts.
    /// `startup_deadline` only narrows the unchanged five-second pairing allowance.
    /// Reviewed PAM pins are not installed-policy or privileged-deployment approval.
    /// # Errors
    /// Invalid artifacts/pins, original clock, entropy, TLS or child spawn failure.
    /// No fallible operation follows successful child creation before ownership returns.
    pub fn spawn_authorized(
        host: LinuxClientExecutableV1,
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        policy: ([u8; 32], [u8; 32]),
        startup_deadline: Instant,
    ) -> Result<Self> {
        let mut epoch = Clock::new(startup_deadline)?;
        let artifacts = [prompt, worker, exec];
        let configuration = Configuration {
            artifacts: [
                artifact_digest(&artifacts[0])?,
                artifact_digest(&artifacts[1])?,
                artifact_digest(&artifacts[2])?,
            ],
            policy,
        };
        let mut binding = epoch.binding();
        checked(getrandom::fill(&mut binding.attempt))?;
        checked(getrandom::fill(&mut binding.challenge))?;
        binding.digest = configuration.digest(&binding)?;
        if !binding.valid() {
            return Err(REFUSED);
        }
        let identity = checked(LocalTlsIdentityV1::authentication_broker())?;
        let bytes = protocol::packet(1, &binding, identity.public_identity())?;
        let (pipes, rights) = bootstrap::pipes()?;
        epoch.check()?;
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        let retained_desktop = desktop.clone();
        let child = checked(LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
            host, desktop,
        ))?;
        Ok(Self {
            child,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            desktop: retained_desktop,
            epoch,
            binding,
            configuration,
            offer: Some(Offer {
                identity,
                bytes,
                pipes,
                rights: Some(rights),
                artifacts,
            }),
            transport: None,
            configured: false,
            ready: false,
            sequence: 0,
            pending: None,
            failed: false,
            stopping: None,
        })
    }
    /// Bound parent-side application storage, not TLS internals, kernel or host RSS.
    /// The exact native consumer must precharge before allocation/spawn and keep
    /// separately charged request/receipt backing through each returned check's drop.
    #[must_use]
    pub fn application_backing_bound() -> usize {
        std::mem::size_of::<Self>()
            + std::mem::size_of::<NativePromptAbandonmentConsentV1>()
            + 2 * protocol::MAX_PACKET
            + 9 * 4096
            + 8 * protocol::MAX_APPLICATION
            + 32 * 1024
    }
    // Supervised pending requests progress only behind their exact native fence.
    // This observes process/epoch liveness without driving application records.
    #[cfg(any(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-profile-creation-ceremony-evidence"
    ))]
    pub(in crate::integration_evidence) fn check_liveness(&mut self) -> Result<()> {
        self.run(|_| Ok(()))
    }
    fn fence(&mut self) -> Result<()> {
        if self.failed || self.stopping.is_some() {
            return Err(REFUSED);
        }
        if self.ready {
            self.epoch.check_host_epoch()?;
        } else {
            self.epoch.check()?;
        }
        if checked(self.child.poll_exit())?.is_some() {
            return Err(REFUSED);
        }
        if self.ready {
            self.epoch.check_host_epoch()
        } else {
            self.epoch.check()
        }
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
    /// Start one exact fresh check after separate native admission and persistent debit.
    /// No password, replacement artifacts, retry or caller-supplied success is accepted.
    /// # Errors
    /// Host not ready, prior work unconsumed, invalid context/account or expired deadline.
    pub fn begin_request(
        &mut self,
        scope: [u8; 32],
        account: &str,
        deadline: Instant,
    ) -> Result<()> {
        self.begin_purpose(scope, account, deadline, None)
    }
    /// Start the distinct original-operation abandonment ceremony after native
    /// admission and debit. Data supplied here is not operation authorization.
    /// # Errors
    /// Busy/lost host, invalid description, account or original deadline.
    pub fn begin_abandonment_request(
        &mut self,
        scope: [u8; 32],
        account: &str,
        deadline: Instant,
        description: NativeAbandonmentConsentViewV1,
    ) -> Result<()> {
        self.begin_purpose(scope, account, deadline, Some(description))
    }
    fn begin_purpose(
        &mut self,
        scope: [u8; 32],
        account: &str,
        deadline: Instant,
        description: Option<NativeAbandonmentConsentViewV1>,
    ) -> Result<()> {
        self.begin_purposes(
            scope,
            account,
            deadline,
            description,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            None,
        )
    }
    /// Start the distinct creation ceremony after independent admission and
    /// persistent attempt debit. Correlation data does not authorize creation.
    /// # Errors
    /// Busy/lost host, invalid account/context or expired original deadline.
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    pub fn begin_creation_request(
        &mut self,
        scope: [u8; 32],
        account: &str,
        deadline: Instant,
        description: NativeProfileCreationConsentViewV1,
    ) -> Result<()> {
        self.begin_purposes(scope, account, deadline, None, Some(description))
    }
    fn begin_purposes(
        &mut self,
        scope: [u8; 32],
        account: &str,
        deadline: Instant,
        description: Option<NativeAbandonmentConsentViewV1>,
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")] creation: Option<
            NativeProfileCreationConsentViewV1,
        >,
    ) -> Result<()> {
        self.run(|owner| {
            if !owner.ready || owner.pending.is_some() {
                return Err(REFUSED);
            }
            let sequence = owner.sequence.checked_add(1).ok_or(REFUSED)?;
            let clock = Clock::new(deadline)?;
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if creation.is_some() && description.is_some() {
                return Err(REFUSED);
            }
            let operation = if let Some(description) = description {
                Operation::new_abandonment(
                    sequence,
                    clock.binding(),
                    scope,
                    account,
                    &owner.binding,
                    &owner.configuration,
                    description,
                )?
            } else {
                #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
                if let Some(description) = creation {
                    Operation::new_creation(
                        sequence,
                        clock.binding(),
                        scope,
                        account,
                        &owner.binding,
                        &owner.configuration,
                        description,
                    )?
                } else {
                    Operation::new(
                        sequence,
                        clock.binding(),
                        scope,
                        account,
                        &owner.binding,
                        &owner.configuration,
                    )?
                }
                #[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
                {
                    Operation::new(
                        sequence,
                        clock.binding(),
                        scope,
                        account,
                        &owner.binding,
                        &owner.configuration,
                    )?
                }
            };
            owner.pending = Some(Pending {
                operation,
                clock,
                phase: RequestPhase::Unqueued,
                cancelled: false,
                cancel_queued: false,
                reply: None,
            });
            owner.sequence = sequence;
            Ok(())
        })
    }
    /// Irreversibly cancel the current request while retaining host and child cleanup.
    /// A crossing success record cannot restore a cancelled receipt.
    /// # Errors
    /// Lost host, no current request, or failed encrypted cancellation exchange.
    pub fn cancel_request(&mut self) -> Result<()> {
        self.run(|owner| {
            owner.pending.as_mut().ok_or(REFUSED)?.cancelled = true;
            Ok(())
        })
    }
    fn advance_offer(&mut self, mut offer: Offer) -> Result<()> {
        if let Some(rights) = &offer.rights {
            let mut fds: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
            fds.extend(
                offer
                    .artifacts
                    .iter()
                    .map(LinuxClientExecutableV1::executable_fd),
            );
            if bootstrap::send_host(checked(self.child.bootstrap_fd())?, &offer.bytes, &fds)? {
                offer.rights = None;
            }
            self.fence()?;
        }
        if offer.rights.is_none() {
            let peer = checked(self.child.peer_credentials())?;
            if let Some((bytes, _)) =
                bootstrap::receive_host(checked(self.child.bootstrap_fd())?, peer, 0)?
            {
                let (binding, public) = protocol::parse_packet(&bytes, 2)?;
                if binding != self.binding {
                    return Err(REFUSED);
                }
                self.fence()?;
                self.child.retire_bootstrap();
                self.transport = Some(checked(Transport::broker(
                    checked(offer.identity.bind_peer(public))?,
                    binding.attempt,
                    binding.challenge,
                    binding.digest,
                    offer.pipes,
                ))?);
                return Ok(());
            }
        }
        self.offer = Some(offer);
        Ok(())
    }
    fn configure(
        &mut self,
        control: Option<Control>,
    ) -> Result<NativeAuthenticationHostProgressV1> {
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        reject_lane(transport, TlsLaneV1::Data)?;
        match control {
            Some(Control::Configure) if !self.configured => {
                let bytes = self.configuration.encode()?;
                if checked(transport.queue_data(&bytes))? != TlsQueueResultV1::Queued {
                    return Err(REFUSED);
                }
                self.configured = true;
            }
            Some(Control::Ready(0)) if self.configured => {
                self.epoch.ready()?;
                self.ready = true;
            }
            Some(_) => return Err(REFUSED),
            None => (),
        }
        Ok(if self.ready {
            NativeAuthenticationHostProgressV1::Ready
        } else {
            NativeAuthenticationHostProgressV1::Starting
        })
    }
    fn advance(&mut self) -> Result<NativeAuthenticationHostProgressV1> {
        if let Some(offer) = self.offer.take() {
            self.advance_offer(offer)?;
            return Ok(NativeAuthenticationHostProgressV1::Starting);
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        if !checked(transport.is_paired())? {
            return Ok(NativeAuthenticationHostProgressV1::Starting);
        }
        let control = checked(
            transport.with_application(TlsLaneV1::Control, |bytes, fence| {
                fence.check_current()?;
                Control::parse(bytes).map_err(|_| TlsChannelErrorV1)
            }),
        )?;
        if !self.ready {
            return self.configure(control);
        }
        let Some(pending) = &mut self.pending else {
            if control.is_some() {
                return Err(REFUSED);
            }
            reject_lane(transport, TlsLaneV1::Data)?;
            return Ok(NativeAuthenticationHostProgressV1::Ready);
        };
        if !pending.cancelled && pending.clock.check().is_err() {
            pending.cancelled = true;
        }
        if pending.phase == RequestPhase::Unqueued {
            let bytes = pending.operation.encode()?;
            if checked(transport.queue_data(&bytes))? == TlsQueueResultV1::Queued {
                pending.phase = RequestPhase::AwaitReply;
                if !pending.cancelled && pending.clock.ready().is_err() {
                    pending.cancelled = true;
                }
            }
        }
        if pending.cancelled && !pending.cancel_queued {
            let bytes =
                Control::Cancel(pending.operation.sequence, pending.operation.binding.digest)
                    .encode();
            pending.cancel_queued = pending.reply.is_some()
                || checked(transport.queue_control(&bytes))? == TlsQueueResultV1::Queued;
        }
        if let Some(control) = control {
            if control != Control::Ready(pending.operation.sequence)
                || pending.phase != RequestPhase::AwaitReady
            {
                return Err(REFUSED);
            }
            pending.phase = RequestPhase::Ready;
        }
        let reply = checked(transport.with_application(TlsLaneV1::Data, |bytes, fence| {
            fence.check_current()?;
            Reply::parse(bytes, &pending.operation).map_err(|_| TlsChannelErrorV1)
        }))?;
        if let Some(reply) = reply {
            if pending.phase != RequestPhase::AwaitReply || pending.reply.is_some() {
                return Err(REFUSED);
            }
            if reply.end != 0
                && !pending.cancelled
                && pending.clock.narrow_host_receipt(reply.end).is_err()
            {
                pending.cancelled = true;
            }
            pending.reply = Some(reply);
            pending.phase = RequestPhase::Acknowledging;
        }
        if let Some(reply) = pending.reply
            && pending.phase == RequestPhase::Acknowledging
        {
            let bytes = Control::Acknowledge(reply.sequence, reply.digest).encode();
            if checked(transport.queue_control(&bytes))? == TlsQueueResultV1::Queued {
                pending.phase = RequestPhase::AwaitReady;
            }
        }
        Ok(if pending.phase == RequestPhase::Ready {
            NativeAuthenticationHostProgressV1::Finished
        } else {
            NativeAuthenticationHostProgressV1::Pending
        })
    }
    /// One bounded nonblocking host turn; expiry cancels only the current check.
    /// # Errors
    /// Host/namespace/process loss, malformed/replayed records or transport failure.
    pub fn poll_once(&mut self) -> Result<NativeAuthenticationHostProgressV1> {
        self.run(Self::advance)
    }

    /// Take one exact outcome after its result/ACK/ready exchange and actual cleanup.
    /// Taking it never renews the original operation or prompt receipt deadline.
    /// # Errors
    /// Lost host, invalid receipt clock or inconsistent protocol state.
    pub fn take_outcome(&mut self) -> Result<Option<NativeAuthenticationHostOutcomeV1>> {
        self.run(|owner| {
            if owner
                .pending
                .as_ref()
                .is_none_or(|p| p.phase != RequestPhase::Ready)
            {
                return Ok(None);
            }
            let mut pending = owner.pending.take().ok_or(REFUSED)?;
            let reply = pending.reply.ok_or(REFUSED)?;
            if pending.cancelled || reply.end == 0 || pending.clock.check().is_err() {
                return Ok(Some(NativeAuthenticationHostOutcomeV1::Refused));
            }
            let mut clock = pending.clock.consumption(&pending.operation.binding)?;
            // consumption preserves the earlier request-start cap, while the
            // actual inner prompt may have supplied an even earlier ceiling.
            clock.narrow_host_receipt(reply.end.min(clock.binding().deadline))?;
            let receipt = HostReceipt {
                scope: pending.operation.scope,
                account: pending.operation.account,
                freshness: clock,
            };
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if let Some(description) = pending.operation.creation {
                if pending.operation.abandonment.is_some() {
                    return Err(REFUSED);
                }
                return Ok(Some(NativeAuthenticationHostOutcomeV1::CreationConsented(
                    NativePromptCreationConsentV1::from_host(HostCreationReceipt {
                        account: receipt,
                        description,
                    })?,
                )));
            }
            let outcome = if let Some(description) = pending.operation.abandonment {
                NativeAuthenticationHostOutcomeV1::AbandonmentConsented(
                    NativePromptAbandonmentConsentV1::from_host(HostAbandonmentReceipt {
                        account: receipt,
                        description,
                    })?,
                )
            } else {
                NativeAuthenticationHostOutcomeV1::Checked(NativePromptAccountCheckV1::from_host(
                    receipt,
                )?)
            };
            Ok(Some(outcome))
        })
    }
    /// Stop new work and request fixed-host cleanup. Retain through actual reaping.
    /// Best-effort graceful stop cannot establish all-descendant/helper quiescence.
    pub fn begin_cleanup(&mut self) {
        if self.stopping.is_some() {
            return;
        }
        self.stopping = Some(Instant::now());
        self.failed = true;
        self.pending = None;
        self.offer = None;
        let queued = self.transport.as_mut().is_some_and(|transport| {
            transport
                .queue_reserved_control(&Control::Stop.encode())
                .is_ok_and(|v| v == TlsQueueResultV1::Queued)
        });
        if !queued {
            self.transport = None;
            let _ = self.child.request_stop();
        }
    }
    /// Nonblocking direct-host cleanup; Boolean pair is reaped and two-second overrun.
    /// # Errors
    /// Direct child observation failed. Keep the owner and continue cleanup.
    pub fn poll_cleanup(&mut self) -> Result<(bool, bool)> {
        self.begin_cleanup();
        if let Some(transport) = &mut self.transport {
            let _ = transport.poll_once();
        }
        let late = self.stopping.ok_or(REFUSED)?.elapsed() >= Duration::from_secs(2);
        if late {
            self.transport = None;
            let _ = self.child.request_stop();
        }
        Ok((checked(self.child.poll_exit())?.is_some(), late))
    }
    /// Direct-host shutdown only. Retain on `CleanupPending`; Drop is not evidence.
    #[must_use]
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        self.begin_cleanup();
        self.child.shutdown()
    }
}
impl Drop for NativeAuthenticationHostV1 {
    fn drop(&mut self) {
        self.begin_cleanup();
    }
}
struct Guard<'a> {
    owner: &'a mut NativeAuthenticationHostV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.begin_cleanup();
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
