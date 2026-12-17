use crate::{AnchorId, AuthenticatedClearingTime, Digest, FederationId, MintKeyId};

/// Required cryptographic and freshness checks.
///
/// There is intentionally no blanket or permissive implementation.  Production
/// integrators must inject an audited implementation and retain algorithm/key
/// identifiers in their epoch configuration.
pub trait VerificationHooks {
    /// A collision-resistant, domain-separated digest.
    fn digest(&self, domain: &'static [u8], message: &[u8]) -> Digest;

    fn verify_note_signature(
        &self,
        mint_key_id: &MintKeyId,
        canonical_note_message: &[u8],
        signature: &[u8],
    ) -> bool;

    fn verify_redemption_key_opening(
        &self,
        commitment: &Digest,
        redemption_public_key: &[u8],
        opening: &[u8],
    ) -> bool;

    fn verify_holder_signature(
        &self,
        redemption_public_key: &[u8],
        canonical_redemption_binding: &[u8],
        signature: &[u8],
    ) -> bool;

    /// Verify that the challenge was issued by the clearing service, is bound to
    /// this federation/expiry, and is still fresh at `now`.
    fn verify_challenge(
        &self,
        federation_id: &FederationId,
        challenge: &[u8],
        request_expiry: u64,
        now: u64,
    ) -> bool;

    /// Verifies fresh federation/consensus time over the complete canonical
    /// semantic redemption transition.
    ///
    /// A conforming implementation must bind both time coordinates, federation,
    /// policy/clearing epochs, the prior transition-chain position, every sorted
    /// note nullifier, aggregate amount, horizon, purpose/output/destination,
    /// challenge, and response-key commitment contained in
    /// `canonical_timed_redemption`. It must authenticate current/final time,
    /// rather than accept a caller timestamp or replayable historical signature.
    /// The returned digest is the reviewed suite's nonzero collision-resistant
    /// commitment to that exact proof and transition and is retained in state.
    fn verify_authenticated_time(
        &self,
        canonical_timed_redemption: &[u8],
        time: &AuthenticatedClearingTime,
    ) -> Option<Digest>;

    fn verify_clearing_quorum_certificate(
        &self,
        canonical_checkpoint: &[u8],
        certificate: &[u8],
    ) -> bool;

    fn verify_anchor_receipt(
        &self,
        anchor_id: &AnchorId,
        canonical_receipt_message: &[u8],
        signature: &[u8],
    ) -> bool;
}
