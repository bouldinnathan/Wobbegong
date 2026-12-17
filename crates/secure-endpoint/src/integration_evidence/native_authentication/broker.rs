//! Exact-child supervision; password/account checks are not native admission.
use super::{
    ACK, Binding, CHECKED, READY, REFUSED, Request, Result, bootstrap,
    channel::{
        LinuxAuthenticationPipeOwnerV1 as Transport, LinuxPipeDescriptorsV1, LocalTlsIdentityV1,
        TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
    },
    checked,
    clock::Clock,
    process::Process,
};
use rustix::fd::{AsFd, OwnedFd};
use std::{fmt, rc::Rc, time::Instant};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientChildV1, LinuxClientExecutableV1,
};
use zeroize::Zeroizing;

/// Driven progress only, not a user-presence, unlock or production permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeAuthenticationProgressV1 {
    /// Public bootstrap, mutual TLS and worker hardening readiness are pending.
    Starting,
    /// A separately admitted prompt/broker may supply one credential.
    AwaitingCredential,
    /// One encrypted request was queued; a check is not yet established.
    Checking,
    /// A correlated check was received; exact worker exit/reaping is pending.
    Retiring,
    /// The exact direct child exited successfully and was reaped.
    Reaped,
}
/// Non-cloneable, once-taken observation of fixed PAM checks and direct-child exit.
///
/// This does NOT establish a trusted prompt, consent, fresh human presence,
/// graphical session, descendant/helper quiescence, private-output or operation
/// admission. No native API consumes it as authority. A hostile admitted binary,
/// broker, OS or same-user environment is outside this observation's guarantees.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePasswordAccountCheckV1;
/// let forged = NativePasswordAccountCheckV1 { scope: [1; 32] };
/// ```
pub struct NativePasswordAccountCheckV1 {
    scope: [u8; 32],
}
impl NativePasswordAccountCheckV1 {
    /// Compare the caller's immutable operation-context digest, not its authority.
    #[must_use]
    pub fn matches_context(&self, expected: &[u8; 32]) -> bool {
        &self.scope == expected
    }
}
impl fmt::Debug for NativePasswordAccountCheckV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePasswordAccountCheckV1([REDACTED])")
    }
}
struct Offer {
    identity: LocalTlsIdentityV1,
    bytes: Vec<u8>,
    pipes: LinuxPipeDescriptorsV1,
    rights: Option<[OwnedFd; 4]>,
}

/// Thread-bound owner of one independently authorized credential-worker attempt.
///
/// Run only in a separately admitted dedicated broker, never the chat renderer.
/// The first spawn disables dumpability and irreversibly lowers the core limit
/// while single-threaded, before keys or child execution. A process admits one attempt,
/// including a failed startup. Initialize any trusted UI/graphics threads only
/// after spawn returns; subsequent calls stay on the original main thread.
/// The owning process/thread credentials, privilege and hardening state are
/// rechecked before and after sensitive work; changed state permanently refuses.
/// This is not a sandbox for hostile broker code or a compromised input/OS stack.
/// The worker AND fixed descriptor-confinement helper/loader must be independently
/// authorized; a downloaded or self-computed digest is not release authority.
/// No passwords enter argv/environment/bootstrap/logs; input/output use the
/// distinct authentication TLS profile. The caller must admit the credential
/// surface and bind the supplied context to its earlier live intent. This owner
/// provides neither that prompt/intent admission nor restart-persistent throttling.
///
/// Drive `poll_once` continuously and `cancel` on lock, suspend/session loss or
/// intent invalidation. A BOOTTIME/time-namespace fence retains the original
/// earlier deadline (at most 120 seconds), with five-second startup and two-second
/// result retirement. Polling is cooperative: it cannot preempt a descheduled or
/// blocked parent. Spawn must precede active custody; OS spawn/cleanup is not
/// preemptible. The exclusive-reaper/trusted-OS contract of `LinuxClientChildV1`
/// applies. Errors retire transport and request exact-child termination; retain
/// the owner and call `shutdown` until cleanup is confirmed. Drop is not evidence.
pub struct NativeAuthenticationBrokerV1 {
    child: LinuxClientChildV1,
    process: Rc<Process>,
    clock: Clock,
    binding: Binding,
    request: Request,
    offer: Option<Offer>,
    transport: Option<Transport>,
    phase: NativeAuthenticationProgressV1,
    failed: bool,
    taken: bool,
    ack_drained: bool,
}
impl fmt::Debug for NativeAuthenticationBrokerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationBrokerV1([REDACTED])")
    }
}
impl NativeAuthenticationBrokerV1 {
    /// Launch the exact sealed no-argument worker through its authorized helper.
    ///
    /// `policy_digests` are independently reviewed fixed module/helper digests;
    /// they do not install policy or approve a privileged deployment. `username`
    /// must be the admitted current OS user (the worker rechecks NSS). The context
    /// digest must name the immutable earlier intent, never a success-injection
    /// value. Both random attempt/challenge values are generated internally.
    ///
    /// # Errors
    /// Invalid input, reused/multithreaded/privileged process, failed permanent
    /// hardening, clock/randomness/key generation or spawn failure. Process
    /// hardening is irreversible even when later setup fails; exit that process.
    /// Once spawn returns an owned child, no further fallible setup occurs here.
    pub fn spawn_authorized(
        worker: LinuxClientExecutableV1,
        confinement_helper: LinuxClientExecutableV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
    ) -> Result<Self> {
        // Claim the dedicated process even when later argument/deadline checks
        // fail. No repaired input or new budget can restart this ceremony host.
        let process = Rc::new(Process::harden()?);
        Self::spawn_prepared(
            process,
            worker,
            confinement_helper,
            context_sha256,
            username,
            policy_digests,
            original_deadline,
        )
    }
    // Only the independently admitted entry may share its already hardened
    // main-thread fence. Not a caller-supplied bypass or new attempt token.
    pub(super) fn spawn_prepared(
        process: Rc<Process>,
        worker: LinuxClientExecutableV1,
        confinement_helper: LinuxClientExecutableV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
    ) -> Result<Self> {
        process.check_startup()?;
        if username.len() > 64 {
            return Err(REFUSED);
        }
        let request = Request {
            scope: context_sha256,
            username: username.to_owned(),
            module: policy_digests.0,
            helper: policy_digests.1,
        };
        if !request.valid() {
            return Err(REFUSED);
        }
        let mut clock = Clock::new(original_deadline)?;
        let mut binding = clock.binding();
        checked(getrandom::fill(&mut binding.attempt))?;
        checked(getrandom::fill(&mut binding.challenge))?;
        binding.digest = request.digest(&binding);
        if !binding.valid() {
            return Err(REFUSED);
        }
        let identity = checked(LocalTlsIdentityV1::authentication_broker())?;
        let bytes = bootstrap::packet(1, &binding, identity.public_identity())?;
        let (pipes, rights) = bootstrap::pipes()?;
        process.check_startup()?;
        clock.check()?;
        let child = checked(LinuxClientChildV1::spawn_authorized_confined_local_peer(
            worker,
            confinement_helper,
        ))?;
        Ok(Self {
            child,
            process,
            clock,
            binding,
            request,
            offer: Some(Offer {
                identity,
                bytes,
                pipes,
                rights: Some(rights),
            }),
            transport: None,
            phase: NativeAuthenticationProgressV1::Starting,
            failed: false,
            taken: false,
            ack_drained: false,
        })
    }
    fn run<T>(&mut self, operation: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        if guard.owner.failed || guard.owner.taken {
            return Err(REFUSED);
        }
        guard.owner.process.check()?;
        guard.owner.clock.check()?;
        let result = operation(guard.owner)?;
        guard.owner.process.check()?;
        guard.owner.clock.check()?;
        guard.armed = false;
        Ok(result)
    }
    fn live(&mut self) -> Result<()> {
        self.process.check()?;
        self.clock.check()?;
        if checked(self.child.poll_exit())?.is_some() {
            return Err(REFUSED);
        }
        self.process.check()?;
        self.clock.check()
    }
    /// One bounded nonblocking turn; there is no retry/restart or deadline reset.
    /// # Errors
    /// Any unexpected record, early/bad exit, context/deadline or transport loss.
    pub fn poll_once(&mut self) -> Result<NativeAuthenticationProgressV1> {
        self.run(Self::advance)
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
                self.transport = Some(checked(Transport::broker(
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
    fn advance(&mut self) -> Result<NativeAuthenticationProgressV1> {
        if self.phase == NativeAuthenticationProgressV1::Retiring {
            self.ack_drained = checked(
                self.transport
                    .as_mut()
                    .ok_or(REFUSED)?
                    .poll_output_retirement(),
            )?;
            self.clock.check()?;
        }
        if let Some(status) = checked(self.child.poll_exit())? {
            self.clock.check()?;
            if !status.success()
                || !self.ack_drained
                || !matches!(
                    self.phase,
                    NativeAuthenticationProgressV1::Retiring
                        | NativeAuthenticationProgressV1::Reaped
                )
            {
                return Err(REFUSED);
            }
            self.transport = None;
            self.phase = NativeAuthenticationProgressV1::Reaped;
            return Ok(self.phase);
        }
        if let Some(offer) = self.offer.take() {
            self.advance_offer(offer)?;
            return Ok(self.phase);
        }
        // Input was explicitly sealed before delivering the terminal ACK.
        // Only bounded output drainage and exact-child exit may now progress.
        if self.phase == NativeAuthenticationProgressV1::Retiring {
            return Ok(self.phase);
        }
        let transport = self.transport.as_mut().ok_or(REFUSED)?;
        checked(transport.poll_once())?;
        if checked(transport.is_paired())? {
            reject_data(transport)?;
            let expected = match self.phase {
                NativeAuthenticationProgressV1::Starting => Some(READY),
                NativeAuthenticationProgressV1::Checking => Some(CHECKED),
                _ => None,
            };
            let received = checked(transport.with_application(
                TlsLaneV1::Control,
                |bytes, fence| {
                    fence.check_current()?;
                    if expected != Some(bytes) {
                        return Err(TlsChannelErrorV1);
                    }
                    Ok(())
                },
            ))?
            .is_some();
            if received {
                self.live()?;
                if self.phase == NativeAuthenticationProgressV1::Starting {
                    self.clock.ready()?;
                    self.phase = NativeAuthenticationProgressV1::AwaitingCredential;
                } else {
                    self.clock.retiring()?;
                    if checked(self.transport.as_mut().ok_or(REFUSED)?.queue_control(ACK))?
                        != TlsQueueResultV1::Queued
                    {
                        return Err(REFUSED);
                    }
                    checked(
                        self.transport
                            .as_mut()
                            .ok_or(REFUSED)?
                            .begin_output_retirement(),
                    )?;
                    self.phase = NativeAuthenticationProgressV1::Retiring;
                }
            }
        }
        self.clock.check()?;
        Ok(self.phase)
    }
    /// Consume exactly one credential from a separately admitted prompt/broker.
    /// # Errors
    /// Not ready, invalid input, backpressure or any lifetime/transport uncertainty.
    /// Every outcome drops the supplied zeroizing buffer; no retries are allowed.
    pub fn submit_password(&mut self, password: Zeroizing<Vec<u8>>) -> Result<()> {
        let result = self.run(|owner| {
            owner.live()?;
            if owner.phase != NativeAuthenticationProgressV1::AwaitingCredential {
                return Err(REFUSED);
            }
            let bytes = owner.request.encode(&password)?;
            if checked(owner.transport.as_mut().ok_or(REFUSED)?.queue_data(&bytes))?
                != TlsQueueResultV1::Queued
            {
                return Err(REFUSED);
            }
            owner.phase = NativeAuthenticationProgressV1::Checking;
            owner.live()
        });
        drop(password);
        result
    }
    /// Take the observation once, only after an authenticated result and zero exit.
    /// The observation has no native authorization consumer; its context is not proof.
    /// # Errors
    /// Retired, consumed, expired or failed owner. Call `shutdown` for cleanup.
    pub fn take_check(&mut self) -> Result<Option<NativePasswordAccountCheckV1>> {
        self.run(|owner| {
            if owner.phase != NativeAuthenticationProgressV1::Reaped {
                return Ok(None);
            }
            owner.taken = true;
            Ok(Some(NativePasswordAccountCheckV1 {
                scope: owner.request.scope,
            }))
        })
    }
    /// Permanently cancel; no receipt can subsequently be taken. Drive cleanup.
    pub fn cancel(&mut self) {
        self.failed = true;
        self.offer = None;
        self.transport = None;
        let _ = self.child.request_stop();
    }
    /// Checked direct-child kill/reap only; not PAM-helper/descendant quiescence.
    #[must_use]
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        self.cancel();
        self.child.shutdown()
    }
}
fn reject_data(transport: &mut Transport) -> Result<()> {
    checked(transport.with_application::<()>(TlsLaneV1::Data, |_, _| Err(TlsChannelErrorV1)))?;
    Ok(())
}
struct Guard<'a> {
    owner: &'a mut NativeAuthenticationBrokerV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeAuthenticationBrokerV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
