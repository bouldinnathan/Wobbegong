//! Fixed immutable display data. Neither parsing nor matching grants consent.
use super::{REFUSED, Result};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroize;

const DESCRIPTION: &[u8] = b"wobbegong.abandonment-consent-description.v1\0";
#[cfg(all(
    feature = "native-linux-contact-ceremony-prompt-evidence",
    any(test, feature = "native-linux-authentication-host-evidence")
))]
const OPERATION: &[u8] = b"wobbegong.abandonment-consent-operation.v1\0";
pub(super) const BYTES: usize = 64;

/// Literal identifiers of one unfinished verification, displayed by the
/// separately admitted trusted prompt. These are data, not client resource
/// references, an account result, consent or permission to change a repository.
/// A parsed copy is meaningful only inside its original authenticated purpose,
/// parent/process, account and lifetime checks. No caller labels are accepted.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeAbandonmentConsentViewV1;
/// let fabricated = NativeAbandonmentConsentViewV1 { peer: [1; 32], operation: [2; 32] };
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct NativeAbandonmentConsentViewV1 {
    peer: [u8; 32],
    operation: [u8; 32],
}
impl NativeAbandonmentConsentViewV1 {
    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        any(test, feature = "native-linux-authentication-host-evidence")
    ))]
    pub(in crate::integration_evidence) fn from_entry(
        entry: &crate::integration_evidence::ContactJournalEntryV1,
    ) -> Result<Self> {
        use wobbegong_secure_repository::ContactConfirmationPhaseV1;
        if entry.phase() != ContactConfirmationPhaseV1::Prepared || entry.result_commit().is_some()
        {
            return Err(REFUSED);
        }
        let claim = entry.claim();
        let binding = entry.binding();
        let anchor = claim.begin_commit().anchor();
        let mut digest = Sha256::new();
        digest.update(OPERATION);
        digest.update(claim.operation().as_bytes());
        digest.update(claim.begin_commit().generation().get().to_be_bytes());
        digest.update(anchor.generation().get().to_be_bytes());
        digest.update(anchor.writer_epoch().as_bytes());
        digest.update(anchor.tip().as_bytes());
        for field in [
            binding.local_identity(),
            binding.local_history(),
            binding.peer_identity(),
            binding.candidate_history(),
            binding.context(),
        ] {
            digest.update(field.as_bytes());
        }
        digest.update([u8::from(binding.expected_history().is_some())]);
        if let Some(expected) = binding.expected_history() {
            digest.update(expected.as_bytes());
        }
        let value = Self {
            peer: binding.peer_identity().as_bytes(),
            operation: digest.finalize().into(),
        };
        value.check()?;
        Ok(value)
    }
    /// The full authenticated historical peer commitment, not a friendly name
    /// or a statement that the peer is currently verified.
    #[must_use]
    pub const fn peer_identity_commitment(&self) -> &[u8; 32] {
        &self.peer
    }
    /// A display fingerprint of the immutable original operation and binding.
    /// It cannot be submitted as a client capability or operation reference.
    #[must_use]
    pub const fn operation_reference(&self) -> &[u8; 32] {
        &self.operation
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.peer == [0; 32] || self.operation == [0; 32] {
            return Err(REFUSED);
        }
        Ok(())
    }
    pub(super) fn encode_into(&self, out: &mut Vec<u8>) -> Result<()> {
        self.check()?;
        out.extend_from_slice(&self.peer);
        out.extend_from_slice(&self.operation);
        Ok(())
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != BYTES {
            return Err(REFUSED);
        }
        let value = Self {
            peer: bytes[..32].try_into().map_err(|_| REFUSED)?,
            operation: bytes[32..].try_into().map_err(|_| REFUSED)?,
        };
        value.check()?;
        Ok(value)
    }
    pub(super) fn digest(&self) -> [u8; 32] {
        let mut digest = Sha256::new();
        digest.update(DESCRIPTION);
        digest.update(self.peer);
        digest.update(self.operation);
        digest.finalize().into()
    }
}
impl Drop for NativeAbandonmentConsentViewV1 {
    fn drop(&mut self) {
        self.peer.zeroize();
        self.operation.zeroize();
    }
}
impl fmt::Debug for NativeAbandonmentConsentViewV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAbandonmentConsentViewV1([redacted])")
    }
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
#[path = "abandonment_tests.rs"]
mod tests;
