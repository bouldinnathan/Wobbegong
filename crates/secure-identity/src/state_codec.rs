//! Canonical bounded identity-state persistence codec.
//!
//! This is an encrypted-repository implementation format, not a registered
//! contact or carrier wire schema. Decoding rechecks canonical structure,
//! credential proofs, role separation, and the genesis root signature. It does
//! not reconstruct a non-genesis transition chain; callers restoring later
//! generations must additionally rely on an authenticated repository binding
//! or replay the retained transitions. A decoded transition still requires
//! `apply_transition` against its exact authenticated predecessor manifest.

use core::fmt;
use std::collections::BTreeMap;

use super::{
    DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys, DeviceRecord, DeviceTransition,
    IdentityError, IdentityRoot, MAX_MANIFEST_DEVICES_V1, ManifestHash, RecoveryAuthority,
    TransitionAction, active_recovery_count, verify_role_separation,
};

const MANIFEST_MAGIC: &[u8; 8] = b"WBGIMF01";
const TRANSITION_MAGIC: &[u8; 8] = b"WBGITR01";
const CREDENTIAL_BYTES: usize = 32 + 5 * 32 + 64;
const DEVICE_RECORD_BYTES: usize = CREDENTIAL_BYTES + 2;

/// Maximum canonical v1 manifest bytes at the compiled 64-device bound.
pub const MAX_CANONICAL_DEVICE_MANIFEST_BYTES: usize =
    8 + 8 + 1 + 32 + 32 + 32 + 32 + 64 + 2 + MAX_MANIFEST_DEVICES_V1 * DEVICE_RECORD_BYTES;
/// Maximum canonical v1 transition bytes (an enrollment is the largest action).
pub const MAX_CANONICAL_DEVICE_TRANSITION_BYTES: usize =
    8 + 32 + 8 + 32 + 32 + 1 + CREDENTIAL_BYTES + 64;

/// Exact authenticated manifest bytes with redacted diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalDeviceManifestV1(Vec<u8>);

impl CanonicalDeviceManifestV1 {
    /// Borrows the exact canonical bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the wrapper without changing the bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

impl fmt::Debug for CanonicalDeviceManifestV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalDeviceManifestV1")
            .field("bytes", &"[redacted]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Exact predecessor-bound transition bytes with redacted diagnostics.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalDeviceTransitionV1(Vec<u8>);

impl CanonicalDeviceTransitionV1 {
    /// Borrows the exact canonical bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for CanonicalDeviceTransitionV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalDeviceTransitionV1")
            .field("bytes", &"[redacted]")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Encodes one authenticated current manifest in its unique repository form.
///
/// # Errors
///
/// Rejects invalid genesis anchors, role reuse, invalid record flags, and
/// manifests outside the v1 device bound.
pub fn encode_device_manifest_v1(
    manifest: &DeviceManifest,
) -> Result<CanonicalDeviceManifestV1, IdentityError> {
    validate_manifest(manifest)?;
    let mut output = Vec::with_capacity(MAX_CANONICAL_DEVICE_MANIFEST_BYTES);
    output.extend_from_slice(MANIFEST_MAGIC);
    output.extend_from_slice(&manifest.generation.to_be_bytes());
    match manifest.predecessor {
        None => output.push(0),
        Some(predecessor) => {
            output.push(1);
            output.extend_from_slice(&predecessor.to_bytes());
        }
    }
    output.extend_from_slice(&manifest.identity_root.to_bytes());
    output.extend_from_slice(&manifest.recovery_authority.to_bytes());
    output.extend_from_slice(&manifest.genesis_device.to_bytes());
    output.extend_from_slice(&manifest.genesis_signature);
    output.extend_from_slice(
        &u16::try_from(manifest.devices.len())
            .map_err(|_| IdentityError::DeviceLimit)?
            .to_be_bytes(),
    );
    for (device_id, record) in &manifest.devices {
        debug_assert_eq!(*device_id, record.credential.device_id);
        encode_credential(&mut output, &record.credential);
        output.push(u8::from(record.recovery_capable));
        output.push(u8::from(record.revoked));
    }
    if output.len() > MAX_CANONICAL_DEVICE_MANIFEST_BYTES {
        return Err(IdentityError::DeviceLimit);
    }
    Ok(CanonicalDeviceManifestV1(output))
}

/// Strictly decodes one canonical repository manifest.
///
/// This checks the genesis root signature, every credential proof, role
/// separation, and structural invariants. For generations after genesis it
/// does not prove the omitted transition chain. A caller must bind the exact
/// bytes and manifest hash to an authenticated repository state or replay the
/// retained transitions before granting authority.
///
/// # Errors
///
/// Rejects malformed, truncated, trailing, noncanonical, unauthenticated, or
/// out-of-bounds state without returning a partial manifest.
pub fn decode_device_manifest_v1(bytes: &[u8]) -> Result<DeviceManifest, IdentityError> {
    if bytes.is_empty() || bytes.len() > MAX_CANONICAL_DEVICE_MANIFEST_BYTES {
        return Err(IdentityError::InvalidManifest);
    }
    let mut decoder = Decoder::new(bytes);
    if decoder.take(MANIFEST_MAGIC.len())? != MANIFEST_MAGIC {
        return Err(IdentityError::InvalidManifest);
    }
    let generation = decoder.u64()?;
    let predecessor = match decoder.u8()? {
        0 => None,
        1 => Some(ManifestHash::from_bytes(decoder.array()?)),
        _ => return Err(IdentityError::InvalidManifest),
    };
    let identity_root = IdentityRoot::from_bytes(decoder.array()?)?;
    let recovery_authority = RecoveryAuthority::from_bytes(decoder.array()?)?;
    let genesis_device = DeviceId::from_bytes(decoder.array()?);
    let genesis_signature = decoder.array()?;
    let count = usize::from(decoder.u16()?);
    if count == 0 || count > MAX_MANIFEST_DEVICES_V1 {
        return Err(IdentityError::DeviceLimit);
    }
    let mut devices = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let credential = decode_credential(&mut decoder)?;
        let recovery_capable = decode_bool(&mut decoder)?;
        let revoked = decode_bool(&mut decoder)?;
        if revoked && recovery_capable {
            return Err(IdentityError::InvalidManifest);
        }
        let device_id = credential.device_id;
        if previous.is_some_and(|value| value >= device_id)
            || devices
                .insert(
                    device_id,
                    DeviceRecord {
                        credential,
                        recovery_capable,
                        revoked,
                    },
                )
                .is_some()
        {
            return Err(IdentityError::InvalidManifest);
        }
        previous = Some(device_id);
    }
    if !decoder.finished() {
        return Err(IdentityError::InvalidManifest);
    }
    let manifest = DeviceManifest {
        generation,
        predecessor,
        identity_root,
        recovery_authority,
        genesis_device,
        genesis_signature,
        devices,
    };
    validate_manifest(&manifest)?;
    let canonical = encode_device_manifest_v1(&manifest)?;
    if canonical.as_bytes() != bytes {
        return Err(IdentityError::InvalidManifest);
    }
    Ok(manifest)
}

/// Encodes a parsed transition without applying it to a manifest.
///
/// # Errors
///
/// Rejects an invalid credential or a transition outside the fixed v1 bound.
pub fn encode_device_transition_v1(
    transition: &DeviceTransition,
) -> Result<CanonicalDeviceTransitionV1, IdentityError> {
    if transition.generation == 0 {
        return Err(IdentityError::UnknownGeneration);
    }
    let mut output = Vec::with_capacity(MAX_CANONICAL_DEVICE_TRANSITION_BYTES);
    output.extend_from_slice(TRANSITION_MAGIC);
    output.extend_from_slice(&transition.identity_root.to_bytes());
    output.extend_from_slice(&transition.generation.to_be_bytes());
    output.extend_from_slice(&transition.predecessor.to_bytes());
    output.extend_from_slice(&transition.authorizing_device.to_bytes());
    match &transition.action {
        TransitionAction::Enroll(credential) => {
            credential.verify_proof()?;
            output.push(1);
            encode_credential(&mut output, credential);
        }
        TransitionAction::Revoke(device_id) => {
            output.push(2);
            output.extend_from_slice(&device_id.to_bytes());
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            output.push(if *capable { 3 } else { 4 });
            output.extend_from_slice(&device_id.to_bytes());
        }
    }
    output.extend_from_slice(&transition.signature);
    if output.len() > MAX_CANONICAL_DEVICE_TRANSITION_BYTES {
        return Err(IdentityError::InvalidManifest);
    }
    Ok(CanonicalDeviceTransitionV1(output))
}

/// Strictly decodes one canonical transition. Callers must subsequently use
/// `apply_transition` with the exact authenticated predecessor.
///
/// # Errors
///
/// Rejects malformed, truncated, trailing, or noncanonical transition bytes.
pub fn decode_device_transition_v1(bytes: &[u8]) -> Result<DeviceTransition, IdentityError> {
    if bytes.is_empty() || bytes.len() > MAX_CANONICAL_DEVICE_TRANSITION_BYTES {
        return Err(IdentityError::InvalidManifest);
    }
    let mut decoder = Decoder::new(bytes);
    if decoder.take(TRANSITION_MAGIC.len())? != TRANSITION_MAGIC {
        return Err(IdentityError::InvalidManifest);
    }
    let identity_root = IdentityRoot::from_bytes(decoder.array()?)?;
    let generation = decoder.u64()?;
    if generation == 0 {
        return Err(IdentityError::UnknownGeneration);
    }
    let predecessor = ManifestHash::from_bytes(decoder.array()?);
    let authorizing_device = DeviceId::from_bytes(decoder.array()?);
    let action = match decoder.u8()? {
        1 => TransitionAction::Enroll(Box::new(decode_credential(&mut decoder)?)),
        2 => TransitionAction::Revoke(DeviceId::from_bytes(decoder.array()?)),
        3 => TransitionAction::SetRecoveryCapable {
            device_id: DeviceId::from_bytes(decoder.array()?),
            capable: true,
        },
        4 => TransitionAction::SetRecoveryCapable {
            device_id: DeviceId::from_bytes(decoder.array()?),
            capable: false,
        },
        _ => return Err(IdentityError::InvalidManifest),
    };
    let signature = decoder.array()?;
    if !decoder.finished() {
        return Err(IdentityError::InvalidManifest);
    }
    let transition = DeviceTransition::from_signed_parts(
        identity_root,
        generation,
        predecessor,
        authorizing_device,
        action,
        signature,
    );
    if encode_device_transition_v1(&transition)?.as_bytes() != bytes {
        return Err(IdentityError::InvalidManifest);
    }
    Ok(transition)
}

fn validate_manifest(manifest: &DeviceManifest) -> Result<(), IdentityError> {
    if manifest.generation == 0
        || manifest.devices.is_empty()
        || manifest.devices.len() > MAX_MANIFEST_DEVICES_V1
        || (manifest.generation == 1) != manifest.predecessor.is_none()
        || (manifest.generation == 1 && manifest.devices.len() != 1)
        || active_recovery_count(manifest) == 0
    {
        return Err(IdentityError::InvalidManifest);
    }
    let mut prior = BTreeMap::new();
    for (device_id, record) in &manifest.devices {
        if *device_id != record.credential.device_id || (record.revoked && record.recovery_capable)
        {
            return Err(IdentityError::InvalidManifest);
        }
        record.credential.verify_proof()?;
        verify_role_separation(
            manifest.identity_root,
            manifest.recovery_authority,
            &prior,
            &record.credential,
        )?;
        prior.insert(*device_id, record.clone());
    }
    manifest.verify_genesis_anchor()
}

fn encode_credential(output: &mut Vec<u8>, credential: &DeviceCredential) {
    output.extend_from_slice(&credential.device_id.to_bytes());
    output.extend_from_slice(&credential.keys.authorization_ed25519);
    output.extend_from_slice(&credential.keys.olm_curve25519);
    output.extend_from_slice(&credential.keys.olm_ed25519);
    output.extend_from_slice(&credential.keys.mls_ed25519);
    output.extend_from_slice(&credential.keys.route_prekey_x25519);
    output.extend_from_slice(&credential.proof_of_possession);
}

fn decode_credential(decoder: &mut Decoder<'_>) -> Result<DeviceCredential, IdentityError> {
    let device_id = DeviceId::from_bytes(decoder.array()?);
    let keys = DevicePublicKeys::from_bytes(
        decoder.array()?,
        decoder.array()?,
        decoder.array()?,
        decoder.array()?,
        decoder.array()?,
    )?;
    DeviceCredential::from_signed_parts(device_id, keys, decoder.array()?)
}

fn decode_bool(decoder: &mut Decoder<'_>) -> Result<bool, IdentityError> {
    match decoder.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(IdentityError::InvalidManifest),
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], IdentityError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(IdentityError::InvalidManifest)?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(IdentityError::InvalidManifest)?;
        self.position = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], IdentityError> {
        self.take(N)?
            .try_into()
            .map_err(|_| IdentityError::InvalidManifest)
    }

    fn u8(&mut self) -> Result<u8, IdentityError> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16, IdentityError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, IdentityError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    const fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn credential(device: u8, authorization_seed: u8) -> DeviceCredential {
        let device_id = DeviceId::from_bytes([device; 32]);
        let keys = DevicePublicKeys::from_bytes(
            signing(authorization_seed).verifying_key().to_bytes(),
            [authorization_seed.wrapping_add(1); 32],
            signing(authorization_seed.wrapping_add(2))
                .verifying_key()
                .to_bytes(),
            signing(authorization_seed.wrapping_add(3))
                .verifying_key()
                .to_bytes(),
            [authorization_seed.wrapping_add(4); 32],
        )
        .unwrap();
        let proof = signing(authorization_seed)
            .sign(&super::super::credential_signing_bytes(device_id, &keys))
            .to_bytes();
        DeviceCredential::from_signed_parts(device_id, keys, proof).unwrap()
    }

    fn manifest() -> (DeviceManifest, SigningKey) {
        let root = signing(1);
        let recovery = signing(2);
        let first = credential(3, 4);
        let recovery_public =
            RecoveryAuthority::from_bytes(recovery.verifying_key().to_bytes()).unwrap();
        let signature = root
            .sign(&super::super::genesis_signing_bytes(
                recovery_public,
                &first,
            ))
            .to_bytes();
        (
            DeviceManifest::from_genesis_parts(
                IdentityRoot::from_bytes(root.verifying_key().to_bytes()).unwrap(),
                recovery_public,
                first,
                signature,
            )
            .unwrap(),
            recovery,
        )
    }

    #[test]
    fn manifest_round_trip_is_exact_and_bounded() {
        let (manifest, _) = manifest();
        let encoded = encode_device_manifest_v1(&manifest).unwrap();
        let decoded = decode_device_manifest_v1(encoded.as_bytes()).unwrap();
        assert_eq!(decoded, manifest);
        assert_eq!(encode_device_manifest_v1(&decoded).unwrap(), encoded);
        assert!(encoded.as_bytes().len() <= MAX_CANONICAL_DEVICE_MANIFEST_BYTES);
    }

    #[test]
    fn transition_round_trip_still_requires_exact_predecessor() {
        let (manifest, recovery) = manifest();
        let action = TransitionAction::Enroll(Box::new(credential(9, 10)));
        let bytes = super::super::transition_signing_bytes(
            manifest.identity_root,
            2,
            manifest.manifest_hash(),
            manifest.genesis_device,
            &action,
        );
        let transition = DeviceTransition::from_signed_parts(
            manifest.identity_root,
            2,
            manifest.manifest_hash(),
            manifest.genesis_device,
            action,
            recovery.sign(&bytes).to_bytes(),
        );
        let encoded = encode_device_transition_v1(&transition).unwrap();
        let decoded = decode_device_transition_v1(encoded.as_bytes()).unwrap();
        let successor = super::super::apply_transition(&manifest, &decoded).unwrap();
        assert_eq!(successor.generation(), 2);
        assert_eq!(encode_device_transition_v1(&decoded).unwrap(), encoded);

        let mut invalid_signature = encoded.as_bytes().to_vec();
        *invalid_signature.last_mut().unwrap() ^= 1;
        let structurally_decoded = decode_device_transition_v1(&invalid_signature).unwrap();
        assert_eq!(
            super::super::apply_transition(&manifest, &structurally_decoded),
            Err(IdentityError::InvalidRecoverySignature)
        );
    }

    #[test]
    fn codecs_reject_truncation_trailing_and_flag_mutation() {
        let (manifest, _) = manifest();
        let encoded = encode_device_manifest_v1(&manifest).unwrap();
        for cut in 0..encoded.as_bytes().len() {
            assert!(decode_device_manifest_v1(&encoded.as_bytes()[..cut]).is_err());
        }
        let mut trailing = encoded.as_bytes().to_vec();
        trailing.push(0);
        assert_eq!(
            decode_device_manifest_v1(&trailing),
            Err(IdentityError::InvalidManifest)
        );
        let mut invalid_flag = encoded.as_bytes().to_vec();
        *invalid_flag.last_mut().unwrap() = 2;
        assert_eq!(
            decode_device_manifest_v1(&invalid_flag),
            Err(IdentityError::InvalidManifest)
        );
    }
}
