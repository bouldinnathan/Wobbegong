use std::error::Error;

use crate::model::{
    AuthenticatedTime, BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch,
    BlindedNoteRequest, Digest, FederationId, MemberId, MintEpoch, MintKeyId, MintShareRecord,
    OutputPermit, PublicMetadata, RosterEpoch,
};

/// Mandatory adapter to an independently reviewed threshold partially blind
/// signature construction and the federation's finality verification.
///
/// The crate provides no implementation, test key, permissive fallback, or
/// ordinary opaque blind-signature substitute. Implementations must use the
/// configured suite ID and domain-separated canonical encodings. In
/// particular, `verify_partially_blind_binding` must establish that concealed
/// nonce/redemption-key material is bound to the exact public metadata; merely
/// accepting an opaque blinded message is not conforming.
pub trait ReviewedMintCryptography {
    type Error: Error + Send + Sync + 'static;

    /// Stable reviewed suite identifier pinned by federation policy.
    fn suite_id(&self) -> &str;

    /// Collision-resistant, domain-separated digest from the reviewed suite.
    ///
    /// # Errors
    ///
    /// Returns the suite error when hashing cannot be completed safely.
    fn digest(
        &self,
        domain: &'static [u8],
        canonical_message: &[u8],
    ) -> Result<Digest, Self::Error>;

    /// Computes the construction-defined commitment to every ordered blinded
    /// request position and the delivery response-key commitment.
    ///
    /// # Errors
    ///
    /// Returns the suite error when the commitment cannot be derived.
    fn blinded_batch_commitment(
        &self,
        items: &[BlindedNoteRequest],
        response_key_commitment: Digest,
    ) -> Result<Digest, Self::Error>;

    /// Verifies clearing quorum, same-roster epoch, full-state checkpoint, and
    /// external-anchor finality for the exact output permit.
    ///
    /// # Errors
    ///
    /// Returns the suite error when verification cannot complete. An
    /// authenticated negative result is `Ok(false)`.
    fn verify_anchor_final_output_permit(&self, permit: &OutputPermit)
    -> Result<bool, Self::Error>;

    /// Verifies a fresh authority/quorum time attestation for this exact mint
    /// context.
    ///
    /// A conforming implementation must authenticate `time.unix_seconds` and
    /// `time.authority_epoch`, bind the evidence to every supplied context
    /// field, and enforce the authority policy's freshness/finality rules. A
    /// signature over an arbitrarily replayable historical timestamp is not a
    /// conforming implementation. The orchestrator separately persists a
    /// nondecreasing watermark to survive process restart and concurrent use.
    ///
    /// # Errors
    ///
    /// Returns the suite error when verification cannot complete. Invalid,
    /// stale, nonfinal, or wrong-context evidence is `Ok(false)`.
    fn verify_authenticated_time(
        &self,
        federation_id: FederationId,
        mint_key_id: MintKeyId,
        mint_epoch: MintEpoch,
        roster_epoch: RosterEpoch,
        time: &AuthenticatedTime,
    ) -> Result<bool, Self::Error>;

    /// Verifies the assignment-local beneficiary signature over `binding`.
    ///
    /// # Errors
    ///
    /// Returns the suite error when verification cannot complete. An invalid
    /// signature is `Ok(false)`.
    fn verify_beneficiary_authorization(
        &self,
        authorization: &BeneficiaryAuthorization,
        binding: &BeneficiaryBinding,
    ) -> Result<bool, Self::Error>;

    /// Verifies the reviewed partially blind public-value/well-formedness
    /// relation for one exact batch position.
    ///
    /// # Errors
    ///
    /// Returns the suite error when proof verification cannot complete. A
    /// false relation is `Ok(false)`.
    fn verify_partially_blind_binding(
        &self,
        item: &BlindedNoteRequest,
        expected: &PublicMetadata,
        position: usize,
        batch_len: usize,
        batch_commitment: Digest,
    ) -> Result<bool, Self::Error>;

    /// Produces this configured roster member's share. Implementations may use
    /// randomness internally; durable non-equivocation is handled by the
    /// orchestrator before any share is returned.
    ///
    /// # Errors
    ///
    /// Returns the suite error when a valid member share cannot be produced.
    fn create_member_share(
        &self,
        member_id: MemberId,
        request_digest: Digest,
        permit: &OutputPermit,
        beneficiary_binding: &BeneficiaryBinding,
        batch: &BlindedBatch,
    ) -> Result<Vec<u8>, Self::Error>;

    /// Verifies one member share under that member's pinned roster share key.
    ///
    /// # Errors
    ///
    /// Returns the suite error when verification cannot complete. An invalid
    /// share is `Ok(false)`.
    fn verify_member_share(
        &self,
        member_id: MemberId,
        request_digest: Digest,
        permit: &OutputPermit,
        batch: &BlindedBatch,
        share: &[u8],
    ) -> Result<bool, Self::Error>;

    /// Combines an already validated threshold of distinct same-roster shares.
    ///
    /// # Errors
    ///
    /// Returns the suite error when combination cannot produce a valid output.
    fn combine_member_shares(
        &self,
        request_digest: Digest,
        permit: &OutputPermit,
        batch: &BlindedBatch,
        shares: &[MintShareRecord],
    ) -> Result<Vec<u8>, Self::Error>;
}
