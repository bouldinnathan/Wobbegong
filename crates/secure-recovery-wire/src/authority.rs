//! The separately signed request to grant recovery authority to an enrolled device.

use core::fmt;
use sha2::{Digest, Sha256};
use wobbegong_secure_identity::{
    DeviceId, IdentityRoot, TransitionAction, verify_device_authorization,
};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;

use super::{
    DecodeLimits, Decoder, RecoveryWireError, RecoveryWireErrorCode, decode_schema, encode_bytes,
    encode_key_value_unsigned, encode_map_len, encode_unsigned, prepare_decode, reject_zero,
    require_exact_bytes, require_map,
};

/// Immutable schema for a request to receive recovery authority.
pub const RECOVERY_AUTHORITY_OFFER_SCHEMA_ID_V1: u16 = 33;
/// Separate profile for the account-bound authority ceremony.
pub const RECOVERY_AUTHORITY_PROFILE_ID_V1: u16 = 9;
/// Hard encoded ceiling for a complete signed request.
pub const MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1: usize = 258;
/// Maximum lifetime in the native client's five-minute buckets.
pub const MAX_RECOVERY_AUTHORITY_OFFER_BUCKETS_V1: u64 = 3;

const OFFER_ITEMS: usize = 9;
const OFFER_DOMAIN: &[u8] = b"wobbegong.secure-v1.recovery-authority-offer\0";

/// Public request fields. Only the active device can sign a valid request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RecoveryAuthorityOfferV1 {
    root: IdentityRoot,
    device: DeviceId,
    predecessor_sha256: [u8; 32],
    recipient_x25519: [u8; 32],
    challenge: [u8; 32],
    expiry: u64,
}

impl RecoveryAuthorityOfferV1 {
    /// Prepares the bounded signing statement for an enrolled ordinary device.
    ///
    /// # Errors
    /// Refuses an inactive or recovery-capable device, invalid freshness bounds,
    /// or missing recipient or challenge bytes.
    pub fn for_device(
        history: &CanonicalIdentityHistoryV2,
        device: DeviceId,
        recipient_x25519: [u8; 32],
        challenge: [u8; 32],
        current_bucket: u64,
        expiry: u64,
    ) -> Result<Self, RecoveryWireError> {
        let offer = Self {
            root: history.current_manifest().manifest().identity_root(),
            device,
            predecessor_sha256: Sha256::digest(history.as_bytes()).into(),
            recipient_x25519,
            challenge,
            expiry,
        };
        offer.validate(history, current_bucket)?;
        Ok(offer)
    }

    fn validate(
        &self,
        history: &CanonicalIdentityHistoryV2,
        current_bucket: u64,
    ) -> Result<(), RecoveryWireError> {
        reject_zero(&self.recipient_x25519)?;
        reject_zero(&self.challenge)?;
        if current_bucket == 0
            || self.expiry <= current_bucket
            || self.expiry - current_bucket > MAX_RECOVERY_AUTHORITY_OFFER_BUCKETS_V1
        {
            return Err(RecoveryWireError::new(RecoveryWireErrorCode::RangeInvalid));
        }
        let manifest = history.current_manifest().manifest();
        if self.root != manifest.identity_root()
            || self.predecessor_sha256 != <[u8; 32]>::from(Sha256::digest(history.as_bytes()))
        {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::HistoryMismatch,
            ));
        }
        if !manifest
            .device(self.device)
            .is_some_and(|record| !record.is_revoked() && !record.is_recovery_capable())
            || manifest.devices().any(|(_, record)| {
                let keys = record.credential().keys();
                keys.route_prekey_x25519() == self.recipient_x25519
                    || keys.olm_curve25519() == self.recipient_x25519
            })
        {
            return Err(RecoveryWireError::new(
                RecoveryWireErrorCode::IdentityRejected,
            ));
        }
        Ok(())
    }

    /// The exact domain-separated bytes for the enrolled device's signature.
    #[must_use]
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1);
        bytes.extend_from_slice(OFFER_DOMAIN);
        encode_fields(self, OFFER_ITEMS - 1, &mut bytes);
        bytes
    }

    /// Returns the complete signed offer after checking its account, device and freshness.
    ///
    /// # Errors
    /// Rejects stale history, changed fields and invalid device signatures.
    pub fn authenticate(
        self,
        signature: [u8; 64],
        history: &CanonicalIdentityHistoryV2,
        current_bucket: u64,
    ) -> Result<CanonicalRecoveryAuthorityOfferV1, RecoveryWireError> {
        self.validate(history, current_bucket)?;
        verify_device_authorization(
            history.current_manifest().manifest(),
            self.device,
            &self.signing_bytes(),
            signature,
        )
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::SignatureRejected))?;
        let mut bytes = Vec::with_capacity(MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1);
        encode_fields(&self, OFFER_ITEMS, &mut bytes);
        encode_unsigned(8, &mut bytes);
        encode_bytes(&signature, &mut bytes);
        Ok(CanonicalRecoveryAuthorityOfferV1 { offer: self, bytes })
    }
}

/// Canonical bytes authenticated against a particular account history and bucket.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalRecoveryAuthorityOfferV1 {
    offer: RecoveryAuthorityOfferV1,
    bytes: Vec<u8>,
}

impl fmt::Debug for CanonicalRecoveryAuthorityOfferV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CanonicalRecoveryAuthorityOfferV1([redacted])")
    }
}

impl CanonicalRecoveryAuthorityOfferV1 {
    /// Returns the exact authenticated request bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the account in which the recipient device is already enrolled.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.offer.root
    }

    /// Returns the already-enrolled recipient device.
    #[must_use]
    pub const fn device(&self) -> DeviceId {
        self.offer.device
    }

    /// Returns the separately generated one-use X25519 public key.
    #[must_use]
    pub const fn recipient_x25519(&self) -> [u8; 32] {
        self.offer.recipient_x25519
    }

    /// Returns the fresh challenge that binds the pending authorization.
    #[must_use]
    pub const fn challenge(&self) -> [u8; 32] {
        self.offer.challenge
    }

    /// Returns the exclusive expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> u64 {
        self.offer.expiry
    }
}

fn encode_fields(offer: &RecoveryAuthorityOfferV1, count: usize, bytes: &mut Vec<u8>) {
    encode_map_len(count, bytes);
    encode_key_value_unsigned(0, u64::from(RECOVERY_AUTHORITY_OFFER_SCHEMA_ID_V1), bytes);
    encode_key_value_unsigned(1, u64::from(RECOVERY_AUTHORITY_PROFILE_ID_V1), bytes);
    for (key, value) in [
        (2, offer.root.to_bytes()),
        (3, offer.device.to_bytes()),
        (4, offer.predecessor_sha256),
        (5, offer.recipient_x25519),
        (6, offer.challenge),
    ] {
        encode_unsigned(key, bytes);
        encode_bytes(&value, bytes);
    }
    encode_key_value_unsigned(7, offer.expiry, bytes);
}

/// Decodes and verifies the signed request against a complete authenticated history.
///
/// # Errors
/// Refuses malformed, noncanonical, expired, unauthorized or wrong-account input.
pub fn decode_canonical_recovery_authority_offer_v1(
    bytes: &[u8],
    history: &CanonicalIdentityHistoryV2,
    current_bucket: u64,
    limits: DecodeLimits,
) -> Result<CanonicalRecoveryAuthorityOfferV1, RecoveryWireError> {
    prepare_decode(
        bytes,
        limits,
        MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1,
        OFFER_ITEMS,
    )?;
    let mut decoder = Decoder::new(bytes, limits);
    require_map(&mut decoder, 1, OFFER_ITEMS)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, RECOVERY_AUTHORITY_OFFER_SCHEMA_ID_V1)?;
    decoder.exact_key(1)?;
    if decoder.unsigned()? != u64::from(RECOVERY_AUTHORITY_PROFILE_ID_V1) {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::UnsupportedProfile,
        ));
    }
    decoder.exact_key(2)?;
    let root = IdentityRoot::from_bytes(decoder.fixed_bytes()?)
        .map_err(|_| RecoveryWireError::new(RecoveryWireErrorCode::IdentityRejected))?;
    decoder.exact_key(3)?;
    let device = DeviceId::from_bytes(decoder.fixed_bytes()?);
    decoder.exact_key(4)?;
    let predecessor_sha256 = decoder.fixed_bytes()?;
    decoder.exact_key(5)?;
    let recipient_x25519 = decoder.fixed_bytes()?;
    decoder.exact_key(6)?;
    let challenge = decoder.fixed_bytes()?;
    decoder.exact_key(7)?;
    let expiry = decoder.unsigned()?;
    decoder.exact_key(8)?;
    let signature = decoder.fixed_bytes()?;
    decoder.finish()?;
    let signed = RecoveryAuthorityOfferV1 {
        root,
        device,
        predecessor_sha256,
        recipient_x25519,
        challenge,
        expiry,
    }
    .authenticate(signature, history, current_bucket)?;
    require_exact_bytes(signed.as_bytes(), bytes)?;
    Ok(signed)
}

/// Verifies that the accepted history adds precisely the approved role transition.
///
/// Both histories must already have been authenticated by the device-bound
/// history decoder. The returned author is selected by that verified transition.
///
/// # Errors
/// Refuses a different account, stale or divergent history, or any additional
/// transition or role change.
pub fn verify_recovery_authority_successor_v1(
    offer: &CanonicalRecoveryAuthorityOfferV1,
    predecessor: &CanonicalIdentityHistoryV2,
    successor: &CanonicalIdentityHistoryV2,
    current_bucket: u64,
) -> Result<DeviceId, RecoveryWireError> {
    offer.offer.validate(predecessor, current_bucket)?;
    let (last, prefix) = successor
        .transitions()
        .split_last()
        .ok_or_else(|| RecoveryWireError::new(RecoveryWireErrorCode::HistoryMismatch))?;
    if successor.genesis_manifest() != predecessor.genesis_manifest()
        || prefix != predecessor.transitions()
        || last.action()
            != &(TransitionAction::SetRecoveryCapable {
                device_id: offer.device(),
                capable: true,
            })
    {
        return Err(RecoveryWireError::new(
            RecoveryWireErrorCode::HistoryMismatch,
        ));
    }
    Ok(last.authorizing_device())
}
