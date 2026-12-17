//! Creation-only prompt observation. No configuration mutation or public mint.
use super::{
    Instant, LinuxClientExecutableV1, NativeAuthenticationPromptProcessV1,
    NativePromptAccountCheckV1, Progress, REFUSED, Result, TrustedDesktopWaylandV1, Zeroizing, fmt,
};
use crate::integration_evidence::NativeProfileCreationConsentViewV1;

/// Once-taken explicit creation consent from the admitted prompt, after exact
/// child retirement. This is not native creation authority: the fixed consumer
/// must still validate the retained configuration, client, account and deadline.
/// Neither an account check nor an abandonment receipt converts to this type.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptCreationConsentV1;
/// let forged = NativePromptCreationConsentV1 { account: todo!(), description: todo!() };
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePromptCreationConsentV1;
/// fn duplicate(v: NativePromptCreationConsentV1) { let _ = v.clone(); }
/// ```
pub struct NativePromptCreationConsentV1 {
    account: NativePromptAccountCheckV1,
    description: NativeProfileCreationConsentViewV1,
}
impl fmt::Debug for NativePromptCreationConsentV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePromptCreationConsentV1([REDACTED])")
    }
}
impl NativePromptCreationConsentV1 {
    pub(in crate::integration_evidence::native_authentication) fn from_host(
        receipt: crate::integration_evidence::native_authentication::ceremony_host::HostCreationReceipt,
    ) -> Result<Self> {
        let (account, description) = receipt.into_parts();
        Ok(Self {
            account: NativePromptAccountCheckV1::from_host(account)?,
            description,
        })
    }
    pub(in crate::integration_evidence::native_authentication) fn host_deadline(
        &mut self,
        scope: &[u8; 32],
        account: &str,
        description: &NativeProfileCreationConsentViewV1,
    ) -> Result<u64> {
        self.check_for(scope, account, description)?;
        self.account.host_deadline(scope, account)
    }
    pub(in crate::integration_evidence) fn check_for(
        &mut self,
        scope: &[u8; 32],
        account: &str,
        description: &NativeProfileCreationConsentViewV1,
    ) -> Result<Instant> {
        if !self.matches_context(scope, description) {
            self.account.freshness = None;
            return Err(REFUSED);
        }
        self.account.check_for(scope, account)
    }
    /// Informational equality only, not freshness or native mutation authority.
    #[must_use]
    pub fn matches_context(
        &self,
        scope: &[u8; 32],
        description: &NativeProfileCreationConsentViewV1,
    ) -> bool {
        self.account.matches_context(scope) && &self.description == description
    }
}
impl NativeAuthenticationPromptProcessV1 {
    /// Spawn the independently authorized prompt with the distinct creation
    /// purpose. The supplied description is untrusted correlation data until
    /// checked against the retained request by the fixed creation consumer.
    /// # Errors
    /// Invalid context, executable, desktop, process or original deadline.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_creation(
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        context_sha256: [u8; 32],
        username: &str,
        policy_digests: ([u8; 32], [u8; 32]),
        original_deadline: Instant,
        description: NativeProfileCreationConsentViewV1,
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
            None,
            Some(description),
        )
    }

    /// Take creation consent only after the purpose-specific terminal exchange
    /// and exact child reaping. Calling a wrong-purpose collector cancels the owner.
    /// # Errors
    /// Wrong purpose, cancellation, expiry, reuse or failed cleanup.
    pub fn take_creation_consent(&mut self) -> Result<Option<NativePromptCreationConsentV1>> {
        self.run(|owner| {
            let description = owner
                .configuration
                .creation
                .as_ref()
                .ok_or(REFUSED)?
                .clone();
            if owner.progress != Progress::Reaped {
                return Ok(None);
            }
            let freshness = owner.clock.consumption(&owner.binding)?;
            owner.taken = true;
            Ok(Some(NativePromptCreationConsentV1 {
                account: NativePromptAccountCheckV1 {
                    scope: Zeroizing::new(owner.configuration.request.scope),
                    account: Zeroizing::new(owner.configuration.request.username.clone()),
                    freshness: Some(freshness),
                },
                description,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integration_evidence::native_authentication::clock::Clock;
    use std::time::Duration;

    fn description(slot: u8, reference: u8) -> NativeProfileCreationConsentViewV1 {
        let mut bytes = b"org.wobbegong.profile-create-consent-description.v1\0".to_vec();
        bytes.push(slot);
        bytes.extend_from_slice(&[reference; 32]);
        NativeProfileCreationConsentViewV1::from_wire(&bytes).unwrap()
    }
    // Synthetic clock/shape checks only. Production receipt constructors remain
    // private and no fixture substitutes for actual prompt, PAM or human evidence.
    fn receipt(deadline: Instant) -> NativePromptCreationConsentV1 {
        let mut clock = Clock::new(deadline).unwrap();
        clock.ready().unwrap();
        let mut binding = clock.binding();
        binding.attempt = [1; 16];
        binding.challenge = [2; 32];
        binding.digest = [3; 32];
        clock.retiring().unwrap();
        NativePromptCreationConsentV1 {
            account: NativePromptAccountCheckV1 {
                scope: Zeroizing::new([7; 32]),
                account: Zeroizing::new("fixture".into()),
                freshness: Some(clock.consumption(&binding).unwrap()),
            },
            description: description(1, 8),
        }
    }
    #[test]
    fn creation_receipt_mismatch_irreversibly_retires_original_context() {
        let view = description(1, 8);
        for field in 0..4 {
            let mut receipt = receipt(Instant::now() + Duration::from_secs(10));
            assert!(receipt.check_for(&[7; 32], "fixture", &view).is_ok());
            assert_eq!(
                format!("{receipt:?}"),
                "NativePromptCreationConsentV1([REDACTED])"
            );
            assert!(
                match field {
                    0 => receipt.check_for(&[9; 32], "fixture", &view),
                    1 => receipt.check_for(&[7; 32], "other", &view),
                    2 => receipt.check_for(&[7; 32], "fixture", &description(2, 8)),
                    _ => receipt.check_for(&[7; 32], "fixture", &description(1, 9)),
                }
                .is_err()
            );
            assert!(receipt.check_for(&[7; 32], "fixture", &view).is_err());
        }
    }
    #[test]
    fn creation_receipt_relay_never_renews_the_original_shorter_ceiling() {
        let view = description(1, 8);
        let end = Instant::now() + Duration::from_millis(200);
        let mut receipt = receipt(end);
        let original_binding = receipt.account.freshness.as_ref().unwrap().binding();
        let original = receipt.check_for(&[7; 32], "fixture", &view).unwrap();
        assert!(original <= end);
        let relayed = receipt.host_deadline(&[7; 32], "fixture", &view).unwrap();
        assert_eq!(
            relayed,
            receipt
                .account
                .freshness
                .as_ref()
                .unwrap()
                .binding()
                .deadline
        );
        // Each Instant projection is conservative but may differ by sampling
        // latency. The retained BOOTTIME ceiling itself must be unchanged.
        assert!(receipt.check_for(&[7; 32], "fixture", &view).unwrap() <= end);
        assert!(receipt.account.freshness.as_ref().unwrap().binding() == original_binding);
        std::thread::sleep(end.saturating_duration_since(Instant::now()));
        assert!(receipt.host_deadline(&[7; 32], "fixture", &view).is_err());
        assert!(receipt.account.freshness.is_none());
    }
}
