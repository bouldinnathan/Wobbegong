//! Core-side exact prompt child; no credentials or native-operation admission.
use super::super::{
    Binding, NativeAuthenticationProgressV1 as Progress, REFUSED, Request, Result, bootstrap,
    channel::{
        LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1, TlsLaneV1, TlsQueueResultV1,
    },
    checked,
    clock::Clock,
};
use super::{
    ACK, Configuration, NativeAbandonmentConsentViewV1, READY, Transport, artifact_digest, packet,
    parse_packet, reject_lane,
};
use rustix::fd::{AsFd, OwnedFd};
use std::{fmt, time::Instant};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientChildV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};
use zeroize::Zeroizing;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
#[path = "creation.rs"]
mod creation;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub use creation::NativePromptCreationConsentV1;

/// Once-taken observation of the admitted prompt's check and exact zero exit.
/// Not consent, live intent, lifecycle validity, an unlock or a production permit.
/// Its caller-supplied context still requires an independently retained consumer.
/// In the optional retained-core join, private freshness also keeps the original
/// account, process/time namespace and ceremony bound; context equality alone
/// still says nothing about those checks.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptAccountCheckV1;
/// let forged = NativePromptAccountCheckV1 { scope: [1; 32] };
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptAccountCheckV1;
/// fn duplicate(check: NativePromptAccountCheckV1) { let _ = check.clone(); }
/// ```
pub struct NativePromptAccountCheckV1 {
    scope: Zeroizing<[u8; 32]>,
    #[cfg(any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    account: Zeroizing<String>,
    #[cfg(any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    freshness: Option<Clock>,
}
impl NativePromptAccountCheckV1 {
    // Only the fixed admitted host may relay an actual prompt receipt. Context
    // equality is still not authority; no public or Boolean constructor exists.
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in crate::integration_evidence::native_authentication) fn host_deadline(
        &mut self,
        scope: &[u8; 32],
        account: &str,
    ) -> Result<u64> {
        self.check_for(scope, account)?;
        Ok(self.freshness.as_ref().ok_or(REFUSED)?.binding().deadline)
    }

    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in crate::integration_evidence::native_authentication) fn from_host(
        receipt: super::super::ceremony_host::HostReceipt,
    ) -> Result<Self> {
        let (scope, account, mut freshness) = receipt.into_parts();
        freshness.check()?;
        Ok(Self {
            scope,
            account,
            freshness: Some(freshness),
        })
    }
    /// Context equality only, not freshness or native authority.
    #[must_use]
    pub fn matches_context(&self, expected: &[u8; 32]) -> bool {
        &*self.scope == expected
    }

    // Only the concrete endpoint's retained request may consume this observation.
    // Public context equality remains informational, not a grant or fresh check.
    #[cfg(any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    pub(in crate::integration_evidence) fn check_for(
        &mut self,
        scope: &[u8; 32],
        account: &str,
    ) -> Result<Instant> {
        let result = (|| {
            if !self.matches_context(scope) || self.account.as_str() != account {
                return Err(REFUSED);
            }
            self.freshness.as_mut().ok_or(REFUSED)?.pam_deadline()
        })();
        if result.is_err() {
            self.freshness = None;
        }
        result
    }
}
impl fmt::Debug for NativePromptAccountCheckV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePromptAccountCheckV1([REDACTED])")
    }
}

/// Distinct observation from the admitted abandonment prompt and its exact cleanup.
/// Bound to the original account, operation description and clock. This is not
/// repository mutation authority or proof against a compromised admitted UI/OS.
/// No account-only receipt can be publicly converted to this type.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptAbandonmentConsentV1;
/// let forged = NativePromptAbandonmentConsentV1 { account: todo!(), description: todo!() };
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptAbandonmentConsentV1;
/// fn duplicate(v: NativePromptAbandonmentConsentV1) { let _ = v.clone(); }
/// ```
pub struct NativePromptAbandonmentConsentV1 {
    account: NativePromptAccountCheckV1,
    description: NativeAbandonmentConsentViewV1,
}
impl fmt::Debug for NativePromptAbandonmentConsentV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePromptAbandonmentConsentV1([REDACTED])")
    }
}
impl NativePromptAbandonmentConsentV1 {
    /// Informational context/description equality only; not freshness or authority.
    #[must_use]
    pub fn matches_context(
        &self,
        scope: &[u8; 32],
        description: &NativeAbandonmentConsentViewV1,
    ) -> bool {
        self.account.matches_context(scope) && &self.description == description
    }
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in crate::integration_evidence::native_authentication) fn from_host(
        receipt: super::super::ceremony_host::HostAbandonmentReceipt,
    ) -> Result<Self> {
        let (account, description) = receipt.into_parts();
        Ok(Self {
            account: NativePromptAccountCheckV1::from_host(account)?,
            description,
        })
    }
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in crate::integration_evidence::native_authentication) fn host_deadline(
        &mut self,
        scope: &[u8; 32],
        account: &str,
        description: &NativeAbandonmentConsentViewV1,
    ) -> Result<u64> {
        self.check_for(scope, account, description)?;
        self.account.host_deadline(scope, account)
    }
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(in crate::integration_evidence) fn check_for(
        &mut self,
        scope: &[u8; 32],
        account: &str,
        description: &NativeAbandonmentConsentViewV1,
    ) -> Result<Instant> {
        if !self.matches_context(scope, description) {
            self.account.freshness = None;
            return Err(REFUSED);
        }
        self.account.check_for(scope, account)
    }
}

#[cfg(all(test, feature = "native-linux-core-unlock-context-evidence"))]
mod retained_check_tests {
    use super::*;
    use std::time::Duration;

    // Synthetic shape/clock checks only: this private helper cannot be linked
    // into an application or stand in for actual prompt/PAM execution evidence.
    fn receipt() -> NativePromptAccountCheckV1 {
        let mut clock = Clock::new(Instant::now() + Duration::from_secs(10)).unwrap();
        clock.ready().unwrap();
        let mut binding = clock.binding();
        binding.attempt = [1; 16];
        binding.challenge = [2; 32];
        binding.digest = [3; 32];
        clock.retiring().unwrap();
        NativePromptAccountCheckV1 {
            scope: Zeroizing::new([7; 32]),
            account: Zeroizing::new("fixture".into()),
            freshness: Some(clock.consumption(&binding).unwrap()),
        }
    }

    #[test]
    fn retained_account_check_requires_exact_scope_account_and_live_clock() {
        let mut check = receipt();
        assert!(check.check_for(&[7; 32], "fixture").is_ok());
        assert!(check.check_for(&[7; 32], "fixture").is_ok());
        assert_eq!(
            format!("{check:?}"),
            "NativePromptAccountCheckV1([REDACTED])"
        );
        check.freshness = None;
        assert!(check.matches_context(&[7; 32]));
        assert!(check.check_for(&[7; 32], "fixture").is_err());
    }

    #[test]
    fn retained_account_check_mismatch_is_irreversible_not_repairable_by_retry() {
        for account_mismatch in [false, true] {
            let mut check = receipt();
            assert!(check.check_for(&[7; 32], "fixture").is_ok());
            let result = if account_mismatch {
                check.check_for(&[7; 32], "other")
            } else {
                check.check_for(&[8; 32], "fixture")
            };
            assert!(result.is_err());
            assert!(check.freshness.is_none());
            assert!(check.check_for(&[7; 32], "fixture").is_err());
        }
    }
}
struct Offer {
    identity: LocalTlsIdentityV1,
    bytes: Vec<u8>,
    pipes: LinuxPipeDescriptorsV1,
    rights: Option<[OwnedFd; 4]>,
    worker: LinuxClientExecutableV1,
    exec: LinuxClientExecutableV1,
}

#[cfg(all(test, feature = "native-linux-authentication-host-evidence"))]
mod consent_tests {
    use super::*;
    use std::time::Duration;
    fn receipt(deadline: Instant) -> NativePromptAbandonmentConsentV1 {
        let mut clock = Clock::new(deadline).unwrap();
        clock.ready().unwrap();
        let mut binding = clock.binding();
        binding.attempt = [1; 16];
        binding.challenge = [2; 32];
        binding.digest = [3; 32];
        clock.retiring().unwrap();
        NativePromptAbandonmentConsentV1 {
            account: NativePromptAccountCheckV1 {
                scope: Zeroizing::new([7; 32]),
                account: Zeroizing::new("fixture".into()),
                freshness: Some(clock.consumption(&binding).unwrap()),
            },
            description: NativeAbandonmentConsentViewV1::parse(&[8; 64]).unwrap(),
        }
    }
    #[test]
    fn abandonment_receipt_mismatch_irreversibly_retires_original_context() {
        let view = NativeAbandonmentConsentViewV1::parse(&[8; 64]).unwrap();
        for field in 0..4 {
            let mut check = receipt(Instant::now() + Duration::from_secs(10));
            assert!(check.check_for(&[7; 32], "fixture", &view).is_ok());
            assert_eq!(
                format!("{check:?}"),
                "NativePromptAbandonmentConsentV1([REDACTED])"
            );
            let mut changed = [8; 64];
            changed[if field == 2 { 0 } else { 32 }] ^= 1;
            let other = NativeAbandonmentConsentViewV1::parse(&changed).unwrap();
            assert!(
                match field {
                    0 => check.check_for(&[9; 32], "fixture", &view),
                    1 => check.check_for(&[7; 32], "other", &view),
                    _ => check.check_for(&[7; 32], "fixture", &other),
                }
                .is_err()
            );
            assert!(check.check_for(&[7; 32], "fixture", &view).is_err());
        }
    }
    #[test]
    fn abandonment_receipt_never_renews_the_original_shorter_ceiling() {
        let view = NativeAbandonmentConsentViewV1::parse(&[8; 64]).unwrap();
        let end = Instant::now() + Duration::from_millis(200);
        let mut check = receipt(end);
        let original = check.check_for(&[7; 32], "fixture", &view).unwrap();
        assert!(original <= end);
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
        assert!(check.check_for(&[7; 32], "fixture", &view).is_err());
        assert!(check.account.freshness.is_none());
    }
}
/// Own one separately admitted, no-argument GTK credential process.
///
/// All three public ELF owners and their loaders must be independently trusted.
/// The ordinary chat renderer must never be used as the credential process.
/// Direct selected-desktop exec is not descriptor confinement: the entry refuses
/// excess inherited descriptors before keys, but its trusted loader ran first.
/// Only public setup/ELFs traverse the bootstrap; configuration/result are TLS
/// records and the password never returns to this process. There is no listener.
///
/// Drive on its original thread, before active custody, with an earlier deadline
/// and cancel on native lifecycle/intent loss. This implements neither that join,
/// persistent throttling nor user/desktop admission. Same-user/OS compromise,
/// hostile admitted code and compromised input/display remain outside protection.
/// Preserve this owner through checked `shutdown`; Drop is not cleanup evidence.
pub struct NativeAuthenticationPromptProcessV1 {
    child: LinuxClientChildV1,
    clock: Clock,
    binding: Binding,
    configuration: Configuration,
    offer: Option<Offer>,
    transport: Option<Transport>,
    progress: Progress,
    failed: bool,
    taken: bool,
    drained: bool,
    #[cfg(any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    retirement_started: Option<Instant>,
}
impl fmt::Debug for NativeAuthenticationPromptProcessV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationPromptProcessV1([REDACTED])")
    }
}
impl NativeAuthenticationPromptProcessV1 {
    /// Explicit transport fixture: use fixed dummy description data with actual
    /// admitted prompt/worker execution. This constructs no check or consent.
    /// # Errors
    /// The same original artifact, account, desktop, clock and spawn checks apply.
    #[cfg(feature = "native-linux-authentication-host-tests")]
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_abandonment_fixture(
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
    ) -> Result<Self> {
        Self::spawn_with_description(
            prompt,
            worker,
            exec,
            desktop,
            context_sha256,
            username,
            policy_digests,
            original_deadline,
            Some(NativeAbandonmentConsentViewV1::parse(&[7; 64])?),
        )
    }
    #[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
    pub(in crate::integration_evidence) fn fixture_request_matches(
        &self,
        scope: &[u8; 32],
        username: &str,
    ) -> bool {
        &self.configuration.request.scope == scope
            && self.configuration.request.username == username
    }

    /// Spawn independently authorized sealed code on an explicitly trusted desktop.
    /// Reviewed PAM pins are not installed-policy or privileged-deployment approval.
    /// # Errors
    /// Invalid input/artifacts, clock, entropy, TLS setup or child spawn refusal.
    /// After obtaining a child, return its owner without further fallible setup.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_authorized(
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
    ) -> Result<Self> {
        Self::spawn_with_description(
            prompt,
            worker,
            exec,
            desktop,
            context_sha256,
            username,
            policy_digests,
            original_deadline,
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::integration_evidence::native_authentication) fn spawn_with_description(
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
        abandonment: Option<NativeAbandonmentConsentViewV1>,
    ) -> Result<Self> {
        Self::spawn_purposes(
            prompt,
            worker,
            exec,
            desktop,
            context_sha256,
            username,
            policy_digests,
            original_deadline,
            abandonment,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            None,
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn spawn_purposes(
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
        abandonment: Option<NativeAbandonmentConsentViewV1>,
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")] creation: Option<
            super::NativeProfileCreationConsentViewV1,
        >,
    ) -> Result<Self> {
        let mut clock = Clock::new(original_deadline)?;
        if username.len() > 64 {
            return Err(REFUSED);
        }
        let configuration = Configuration {
            request: Request {
                scope: context_sha256,
                module: policy_digests.0,
                helper: policy_digests.1,
                username: username.to_owned(),
            },
            worker: artifact_digest(&worker)?,
            exec: artifact_digest(&exec)?,
            abandonment,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            creation,
        };
        if !configuration.valid() {
            return Err(REFUSED);
        }
        clock.check()?;
        let mut binding = clock.binding();
        checked(getrandom::fill(&mut binding.attempt))?;
        checked(getrandom::fill(&mut binding.challenge))?;
        binding.digest = configuration.digest(&binding);
        if !binding.valid() {
            return Err(REFUSED);
        }
        let identity = checked(LocalTlsIdentityV1::authentication_broker())?;
        let bytes = packet(1, &binding, identity.public_identity())?;
        let (pipes, rights) = bootstrap::pipes()?;
        clock.check()?;
        let child = checked(LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
            prompt, desktop,
        ))?;
        Ok(Self {
            child,
            clock,
            binding,
            configuration,
            offer: Some(Offer {
                identity,
                bytes,
                pipes,
                rights: Some(rights),
                worker,
                exec,
            }),
            transport: None,
            progress: Progress::Starting,
            failed: false,
            taken: false,
            drained: false,
            #[cfg(any(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-host-evidence"
            ))]
            retirement_started: None,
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
        guard.owner.clock.check()?;
        let result = operation(guard.owner)?;
        guard.owner.clock.check()?;
        guard.armed = false;
        Ok(result)
    }
    fn live(&mut self) -> Result<()> {
        self.clock.check()?;
        if checked(self.child.poll_exit())?.is_some() {
            return Err(REFUSED);
        }
        self.clock.check()
    }
    fn advance_offer(&mut self, mut offer: Offer) -> Result<()> {
        if let Some(rights) = &offer.rights {
            let mut fds: Vec<_> = rights.iter().map(AsFd::as_fd).collect();
            fds.extend([offer.worker.executable_fd(), offer.exec.executable_fd()]);
            if bootstrap::send_prompt(checked(self.child.bootstrap_fd())?, &offer.bytes, &fds)? {
                offer.rights = None;
            }
            self.live()?;
        }
        if offer.rights.is_none() {
            let credentials = checked(self.child.peer_credentials())?;
            if let Some((bytes, _)) =
                bootstrap::receive_prompt(checked(self.child.bootstrap_fd())?, credentials, 0)?
            {
                self.live()?;
                let (binding, public) = parse_packet(&bytes, 2)?;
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
    /// One bounded turn; checking includes the separately owned credential surface.
    /// # Errors
    /// Early/failed exit, stale context/time, unexpected record or transport failure.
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
                Progress::Checking => self.configuration.completion(),
                _ => return Err(REFUSED),
            };
            let received = checked(transport.with_application(
                TlsLaneV1::Control,
                |bytes, fence| {
                    fence.check_current()?;
                    if bytes != expected {
                        return Err(TlsChannelErrorV1);
                    }
                    Ok(())
                },
            ))?
            .is_some();
            if received {
                self.live()?;
                if self.progress == Progress::Starting {
                    let bytes = self.configuration.encode()?;
                    if checked(self.transport.as_mut().ok_or(REFUSED)?.queue_data(&bytes))?
                        != TlsQueueResultV1::Queued
                    {
                        return Err(REFUSED);
                    }
                    self.clock.ready()?;
                    self.progress = Progress::Checking;
                } else {
                    self.clock.retiring()?;
                    let transport = self.transport.as_mut().ok_or(REFUSED)?;
                    if checked(transport.queue_control(ACK))? != TlsQueueResultV1::Queued {
                        return Err(REFUSED);
                    }
                    checked(transport.begin_output_retirement())?;
                    self.progress = Progress::Retiring;
                }
            }
        }
        Ok(self.progress)
    }
    /// Take one observation after the terminal exchange and exact child reaping.
    /// # Errors
    /// Expired, cancelled, reused or failed owner; cleanup remains required.
    pub fn take_check(&mut self) -> Result<Option<NativePromptAccountCheckV1>> {
        self.run(|owner| {
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if owner.configuration.creation.is_some() {
                return Err(REFUSED);
            }
            if owner.configuration.abandonment.is_some() {
                return Err(REFUSED);
            }
            if owner.progress != Progress::Reaped {
                return Ok(None);
            }
            #[cfg(any(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-host-evidence"
            ))]
            let freshness = owner.clock.consumption(&owner.binding)?;
            owner.taken = true;
            Ok(Some(NativePromptAccountCheckV1 {
                scope: Zeroizing::new(owner.configuration.request.scope),
                #[cfg(any(
                    feature = "native-linux-core-unlock-context-evidence",
                    feature = "native-linux-authentication-host-evidence"
                ))]
                account: Zeroizing::new(owner.configuration.request.username.clone()),
                #[cfg(any(
                    feature = "native-linux-core-unlock-context-evidence",
                    feature = "native-linux-authentication-host-evidence"
                ))]
                freshness: Some(freshness),
            }))
        })
    }
    /// Take the distinct original-description consent observation after exact reaping.
    /// # Errors
    /// Account-only purpose, expired, cancelled or consumed owner.
    pub fn take_abandonment_consent(&mut self) -> Result<Option<NativePromptAbandonmentConsentV1>> {
        self.run(|owner| {
            let description = owner
                .configuration
                .abandonment
                .as_ref()
                .ok_or(REFUSED)?
                .clone();
            if owner.progress != Progress::Reaped {
                return Ok(None);
            }
            #[cfg(any(
                feature = "native-linux-core-unlock-context-evidence",
                feature = "native-linux-authentication-host-evidence"
            ))]
            let freshness = owner.clock.consumption(&owner.binding)?;
            owner.taken = true;
            Ok(Some(NativePromptAbandonmentConsentV1 {
                account: NativePromptAccountCheckV1 {
                    scope: Zeroizing::new(owner.configuration.request.scope),
                    #[cfg(any(
                        feature = "native-linux-core-unlock-context-evidence",
                        feature = "native-linux-authentication-host-evidence"
                    ))]
                    account: Zeroizing::new(owner.configuration.request.username.clone()),
                    #[cfg(any(
                        feature = "native-linux-core-unlock-context-evidence",
                        feature = "native-linux-authentication-host-evidence"
                    ))]
                    freshness: Some(freshness),
                },
                description,
            }))
        })
    }
    /// Permanently invalidate and request exact direct-child termination.
    pub fn cancel(&mut self) {
        #[cfg(any(
            feature = "native-linux-core-unlock-context-evidence",
            feature = "native-linux-authentication-host-evidence"
        ))]
        self.retirement_started.get_or_insert_with(Instant::now);
        self.failed = true;
        self.offer = None;
        self.transport = None;
        let _ = self.child.request_stop();
    }
    // Concrete retained native supervision needs a nonblocking cleanup witness
    // after revocation. This cannot run authentication or return its observation.
    #[cfg(any(
        feature = "native-linux-core-unlock-context-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    pub(in crate::integration_evidence) fn poll_retirement(
        &mut self,
    ) -> Result<(Option<std::process::ExitStatus>, bool)> {
        self.cancel();
        let exit = checked(self.child.poll_exit())?;
        // Preserve an earlier internal guard's cancellation, not merely the
        // later enclosing supervisor stop. Cleanup is not an authentication clock.
        let late =
            self.retirement_started.ok_or(REFUSED)?.elapsed() >= std::time::Duration::from_secs(2);
        Ok((exit, late))
    }
    /// Checked direct prompt-child kill/reap, not descendant/helper quiescence.
    #[must_use]
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        self.cancel();
        self.child.shutdown()
    }
}
struct Guard<'a> {
    owner: &'a mut NativeAuthenticationPromptProcessV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}
impl Drop for NativeAuthenticationPromptProcessV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}
