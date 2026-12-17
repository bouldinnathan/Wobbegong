//! Fail-closed identity and device-authorization foundations for secure v1.
//!
//! The production identity constructor is deliberately closed. The types in
//! this crate let parsers and repositories validate a role-separated identity
//! history without creating a production key-generation or send path.

use core::fmt;
use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

mod contact_invite;
mod device_bound;
mod state_codec;

pub use contact_invite::{
    ExpiringContactInviteV1, InviteDirectionV1, expiring_contact_invite_statement_v1,
    verify_expiring_contact_v1,
};
pub use device_bound::{
    DeviceBoundManifestV1, DeviceTransitionV3, apply_device_transition_v3,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
};

pub use state_codec::{
    CanonicalDeviceManifestV1, CanonicalDeviceTransitionV1, MAX_CANONICAL_DEVICE_MANIFEST_BYTES,
    MAX_CANONICAL_DEVICE_TRANSITION_BYTES, decode_device_manifest_v1, decode_device_transition_v1,
    encode_device_manifest_v1, encode_device_transition_v1,
};

const DEVICE_ID_BYTES: usize = 32;
const PUBLIC_KEY_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const HASH_BYTES: usize = 32;

/// Minimum random contact-invite material: 128 bits.
pub const MIN_INVITE_MATERIAL_BYTES: usize = 16;
/// A conservative upper bound for v1 invite material.
pub const MAX_INVITE_MATERIAL_BYTES: usize = 64;
/// Maximum authenticated device records retained by the v1 identity-state codec.
pub const MAX_MANIFEST_DEVICES_V1: usize = 64;

const CREDENTIAL_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-credential\0";
const GENESIS_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-genesis\0";
const TRANSITION_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition\0";
const INVITE_DOMAIN: &[u8] = b"wobbegong.secure-v1.contact-invite\0";
const MANIFEST_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-manifest\0";
const SAFETY_CODE_DOMAIN: &[u8] = b"wobbegong.secure-v1.safety-code\0";

/// A bounded, opaque device identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId([u8; DEVICE_ID_BYTES]);

impl DeviceId {
    /// Constructs an identifier decoded from an authenticated object.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DEVICE_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the fixed-width wire representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; DEVICE_ID_BYTES] {
        self.0
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DeviceId([redacted])")
    }
}

/// The public Ed25519 identity root pinned by contacts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityRoot([u8; PUBLIC_KEY_BYTES]);

impl IdentityRoot {
    /// Parses a canonical Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidPublicKey`] for a noncanonical key.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, IdentityError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| IdentityError::InvalidPublicKey)?;
        Ok(Self(bytes))
    }

    /// Returns the public wire representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0
    }

    /// Derives the full 256-bit safety-code value.
    #[must_use]
    pub fn safety_code(self) -> SafetyCode {
        let mut hash = Sha256::new();
        hash.update(SAFETY_CODE_DOMAIN);
        hash.update(self.0);
        SafetyCode(hash.finalize().into())
    }
}

impl fmt::Debug for IdentityRoot {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IdentityRoot([redacted])")
    }
}

/// The separate public Ed25519 recovery authority.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAuthority([u8; PUBLIC_KEY_BYTES]);

impl RecoveryAuthority {
    /// Parses a canonical Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InvalidPublicKey`] for a noncanonical key.
    pub fn from_bytes(bytes: [u8; PUBLIC_KEY_BYTES]) -> Result<Self, IdentityError> {
        VerifyingKey::from_bytes(&bytes).map_err(|_| IdentityError::InvalidPublicKey)?;
        Ok(Self(bytes))
    }

    /// Returns the public wire representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0
    }
}

impl fmt::Debug for RecoveryAuthority {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryAuthority([redacted])")
    }
}

/// A 256-bit safety code which must be compared out of band by the users.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SafetyCode([u8; HASH_BYTES]);

impl SafetyCode {
    /// Constructs a safety code obtained from the verification UI.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HASH_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the complete safety-code bytes for rendering.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; HASH_BYTES] {
        self.0
    }
}

impl fmt::Debug for SafetyCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SafetyCode([redacted])")
    }
}

/// Role-separated public material for one device.
#[derive(Clone, PartialEq, Eq)]
pub struct DevicePublicKeys {
    authorization_ed25519: [u8; PUBLIC_KEY_BYTES],
    olm_curve25519: [u8; PUBLIC_KEY_BYTES],
    olm_ed25519: [u8; PUBLIC_KEY_BYTES],
    mls_ed25519: [u8; PUBLIC_KEY_BYTES],
    route_prekey_x25519: [u8; PUBLIC_KEY_BYTES],
}

impl DevicePublicKeys {
    /// Parses the five independent public roles.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid Ed25519 material, all-zero keys, or role reuse.
    pub fn from_bytes(
        authorization_ed25519: [u8; PUBLIC_KEY_BYTES],
        olm_curve25519: [u8; PUBLIC_KEY_BYTES],
        olm_ed25519: [u8; PUBLIC_KEY_BYTES],
        mls_ed25519: [u8; PUBLIC_KEY_BYTES],
        route_prekey_x25519: [u8; PUBLIC_KEY_BYTES],
    ) -> Result<Self, IdentityError> {
        VerifyingKey::from_bytes(&authorization_ed25519)
            .map_err(|_| IdentityError::InvalidPublicKey)?;
        VerifyingKey::from_bytes(&olm_ed25519).map_err(|_| IdentityError::InvalidPublicKey)?;
        VerifyingKey::from_bytes(&mls_ed25519).map_err(|_| IdentityError::InvalidPublicKey)?;

        let roles = [
            authorization_ed25519,
            olm_curve25519,
            olm_ed25519,
            mls_ed25519,
            route_prekey_x25519,
        ];
        if roles.contains(&[0; PUBLIC_KEY_BYTES])
            || roles
                .iter()
                .enumerate()
                .any(|(index, key)| roles[index + 1..].contains(key))
        {
            return Err(IdentityError::RoleKeyReuse);
        }

        Ok(Self {
            authorization_ed25519,
            olm_curve25519,
            olm_ed25519,
            mls_ed25519,
            route_prekey_x25519,
        })
    }

    /// Returns the device-authorization verification key.
    #[must_use]
    pub const fn authorization_ed25519(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.authorization_ed25519
    }

    /// Returns the Olm Curve25519 identity key.
    #[must_use]
    pub const fn olm_curve25519(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.olm_curve25519
    }

    /// Returns the Olm Ed25519 fingerprint key.
    #[must_use]
    pub const fn olm_ed25519(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.olm_ed25519
    }

    /// Returns the MLS Ed25519 leaf-signature key.
    #[must_use]
    pub const fn mls_ed25519(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.mls_ed25519
    }

    /// Returns the current X25519 route-prekey.
    #[must_use]
    pub const fn route_prekey_x25519(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.route_prekey_x25519
    }
}

impl fmt::Debug for DevicePublicKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("DevicePublicKeys([redacted role keys])")
    }
}

/// A device credential containing a device proof of possession.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceCredential {
    device_id: DeviceId,
    keys: DevicePublicKeys,
    proof_of_possession: [u8; SIGNATURE_BYTES],
}

impl DeviceCredential {
    /// Parses and validates a self-signed device credential.
    ///
    /// # Errors
    ///
    /// Returns an error if its authorization key or proof of possession is invalid.
    pub fn from_signed_parts(
        device_id: DeviceId,
        keys: DevicePublicKeys,
        proof_of_possession: [u8; SIGNATURE_BYTES],
    ) -> Result<Self, IdentityError> {
        let credential = Self {
            device_id,
            keys,
            proof_of_possession,
        };
        credential.verify_proof()?;
        Ok(credential)
    }

    /// Returns the opaque device identifier.
    #[must_use]
    pub const fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Returns the role-separated public keys.
    #[must_use]
    pub const fn keys(&self) -> &DevicePublicKeys {
        &self.keys
    }

    /// Returns the public proof-of-possession signature.
    #[must_use]
    pub const fn proof_of_possession(&self) -> [u8; SIGNATURE_BYTES] {
        self.proof_of_possession
    }

    fn verify_proof(&self) -> Result<(), IdentityError> {
        verify_signature(
            self.keys.authorization_ed25519,
            &credential_signing_bytes(self.device_id, &self.keys),
            self.proof_of_possession,
            IdentityError::InvalidDeviceProof,
        )
    }
}

impl fmt::Debug for DeviceCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceCredential")
            .field("device_id", &self.device_id)
            .field("keys", &self.keys)
            .field("proof_of_possession", &"[redacted]")
            .finish()
    }
}

/// One device's authorization status in the current manifest.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    credential: DeviceCredential,
    recovery_capable: bool,
    revoked: bool,
}

impl DeviceRecord {
    /// Returns the authenticated credential.
    #[must_use]
    pub const fn credential(&self) -> &DeviceCredential {
        &self.credential
    }

    /// Whether this active device holds the separately transferred recovery authority.
    #[must_use]
    pub const fn is_recovery_capable(&self) -> bool {
        self.recovery_capable && !self.revoked
    }

    /// Whether this credential has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }
}

impl fmt::Debug for DeviceRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceRecord")
            .field("credential", &self.credential)
            .field("recovery_capable", &self.recovery_capable)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// The hash of an authenticated device manifest.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ManifestHash([u8; HASH_BYTES]);

impl ManifestHash {
    /// Constructs a hash decoded from a bounded wire object.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; HASH_BYTES]) -> Self {
        Self(bytes)
    }

    /// Returns the hash bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; HASH_BYTES] {
        self.0
    }
}

impl fmt::Debug for ManifestHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ManifestHash([redacted])")
    }
}

/// A predecessor-bound, monotonic device authorization view.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceManifest {
    generation: u64,
    predecessor: Option<ManifestHash>,
    identity_root: IdentityRoot,
    recovery_authority: RecoveryAuthority,
    genesis_device: DeviceId,
    genesis_signature: [u8; SIGNATURE_BYTES],
    devices: BTreeMap<DeviceId, DeviceRecord>,
}

/// Proof that a route and Olm peer key belong to a currently authorized device.
///
/// This value contains only public, authenticated binding data. It does not
/// authorize recovery, deletion, storage access, or carrier submission.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthorizedDeviceBinding {
    identity_root: IdentityRoot,
    manifest_generation: u64,
    manifest_hash: ManifestHash,
    device_id: DeviceId,
}

impl AuthorizedDeviceBinding {
    /// Returns the pairwise-pinned identity root.
    #[must_use]
    pub const fn identity_root(self) -> IdentityRoot {
        self.identity_root
    }

    /// Returns the exact authenticated manifest generation used for the check.
    #[must_use]
    pub const fn manifest_generation(self) -> u64 {
        self.manifest_generation
    }

    /// Returns the exact predecessor-bound manifest hash used for the check.
    #[must_use]
    pub const fn manifest_hash(self) -> ManifestHash {
        self.manifest_hash
    }

    /// Returns the authorized device identifier.
    #[must_use]
    pub const fn device_id(self) -> DeviceId {
        self.device_id
    }
}

impl fmt::Debug for AuthorizedDeviceBinding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizedDeviceBinding")
            .field("identity_root", &self.identity_root)
            .field("manifest_generation", &self.manifest_generation)
            .field("manifest_hash", &self.manifest_hash)
            .field("device_id", &self.device_id)
            .finish()
    }
}

impl DeviceManifest {
    /// Parses and verifies the nonzero genesis manifest (generation one).
    ///
    /// # Errors
    ///
    /// Returns an error for invalid signatures, credentials, or reused role keys.
    pub fn from_genesis_parts(
        identity_root: IdentityRoot,
        recovery_authority: RecoveryAuthority,
        first_device: DeviceCredential,
        genesis_signature: [u8; SIGNATURE_BYTES],
    ) -> Result<Self, IdentityError> {
        first_device.verify_proof()?;
        verify_role_separation(
            identity_root,
            recovery_authority,
            &BTreeMap::new(),
            &first_device,
        )?;
        verify_signature(
            identity_root.0,
            &genesis_signing_bytes(recovery_authority, &first_device),
            genesis_signature,
            IdentityError::InvalidIdentitySignature,
        )?;

        let genesis_device = first_device.device_id;
        let mut devices = BTreeMap::new();
        devices.insert(
            genesis_device,
            DeviceRecord {
                credential: first_device,
                recovery_capable: true,
                revoked: false,
            },
        );

        Ok(Self {
            generation: 1,
            predecessor: None,
            identity_root,
            recovery_authority,
            genesis_device,
            genesis_signature,
            devices,
        })
    }

    /// Returns the monotonic generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the predecessor hash, absent only at genesis generation one.
    #[must_use]
    pub const fn predecessor(&self) -> Option<ManifestHash> {
        self.predecessor
    }

    /// Returns the pinned identity root.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Returns the separate recovery authority.
    #[must_use]
    pub const fn recovery_authority(&self) -> RecoveryAuthority {
        self.recovery_authority
    }

    /// Returns the device anchored by the identity-root genesis signature.
    #[must_use]
    pub const fn genesis_device(&self) -> DeviceId {
        self.genesis_device
    }

    /// Returns the public identity-root signature over the genesis statement.
    #[must_use]
    pub const fn genesis_signature(&self) -> [u8; SIGNATURE_BYTES] {
        self.genesis_signature
    }

    /// Returns one device record, including revoked records.
    #[must_use]
    pub fn device(&self, device_id: DeviceId) -> Option<&DeviceRecord> {
        self.devices.get(&device_id)
    }

    /// Iterates over all authenticated records, including revoked records.
    #[must_use = "iterate over the authenticated device records to inspect them"]
    pub fn devices(&self) -> impl ExactSizeIterator<Item = (&DeviceId, &DeviceRecord)> {
        self.devices.iter()
    }

    /// Computes the deterministic predecessor hash.
    #[must_use]
    pub fn manifest_hash(&self) -> ManifestHash {
        let bytes = manifest_hash_bytes(self);
        ManifestHash(Sha256::digest(bytes).into())
    }

    fn verify_genesis_anchor(&self) -> Result<(), IdentityError> {
        let genesis = self
            .devices
            .get(&self.genesis_device)
            .ok_or(IdentityError::InvalidManifest)?;
        genesis.credential.verify_proof()?;
        verify_signature(
            self.identity_root.0,
            &genesis_signing_bytes(self.recovery_authority, &genesis.credential),
            self.genesis_signature,
            IdentityError::InvalidIdentitySignature,
        )
    }
}

impl fmt::Debug for DeviceManifest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceManifest")
            .field("generation", &self.generation)
            .field("predecessor", &self.predecessor)
            .field("identity_root", &self.identity_root)
            .field("recovery_authority", &self.recovery_authority)
            .field("device_count", &self.devices.len())
            .finish_non_exhaustive()
    }
}

/// The authenticated mutation contained in a device transition.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum TransitionAction {
    /// Enroll an independently self-signed device credential.
    Enroll(Box<DeviceCredential>),
    /// Permanently revoke an existing credential.
    Revoke(DeviceId),
    /// Explicitly transfer or remove recovery capability.
    SetRecoveryCapable { device_id: DeviceId, capable: bool },
}

/// A recovery-authority-signed, predecessor-bound manifest transition.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTransition {
    identity_root: IdentityRoot,
    generation: u64,
    predecessor: ManifestHash,
    authorizing_device: DeviceId,
    action: TransitionAction,
    signature: [u8; SIGNATURE_BYTES],
}

impl DeviceTransition {
    /// Parses a transition. `apply_transition` performs all authentication and policy checks.
    #[must_use]
    pub const fn from_signed_parts(
        identity_root: IdentityRoot,
        generation: u64,
        predecessor: ManifestHash,
        authorizing_device: DeviceId,
        action: TransitionAction,
        signature: [u8; SIGNATURE_BYTES],
    ) -> Self {
        Self {
            identity_root,
            generation,
            predecessor,
            authorizing_device,
            action,
            signature,
        }
    }

    /// Returns the proposed generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the identity root named by this transition.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Returns the required predecessor.
    #[must_use]
    pub const fn predecessor(&self) -> ManifestHash {
        self.predecessor
    }

    /// Returns the authorizing recovery-capable device.
    #[must_use]
    pub const fn authorizing_device(&self) -> DeviceId {
        self.authorizing_device
    }

    /// Returns the transition action.
    #[must_use]
    pub const fn action(&self) -> &TransitionAction {
        &self.action
    }

    /// Returns the recovery-authority signature.
    #[must_use]
    pub const fn signature(&self) -> [u8; SIGNATURE_BYTES] {
        self.signature
    }
}

impl fmt::Debug for DeviceTransition {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceTransition")
            .field("identity_root", &self.identity_root)
            .field("generation", &self.generation)
            .field("predecessor", &self.predecessor)
            .field("authorizing_device", &self.authorizing_device)
            .field("action", &self.action)
            .field("signature", &"[redacted]")
            .finish()
    }
}

/// Secret identity state. Secret fields are private and this type has no `Debug` or `Clone`.
pub struct Identity {
    root_signing: SigningKey,
    recovery_signing: SigningKey,
    manifest: DeviceManifest,
}

impl Identity {
    /// Returns the public identity root.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.manifest.identity_root
    }

    /// Returns the public recovery authority.
    #[must_use]
    pub const fn recovery_authority(&self) -> RecoveryAuthority {
        self.manifest.recovery_authority
    }

    /// Returns the currently held manifest.
    #[must_use]
    pub const fn manifest(&self) -> &DeviceManifest {
        &self.manifest
    }
}

/// A bounded contact invite containing at least 128 bits of random material.
#[derive(Clone, PartialEq, Eq)]
pub struct ContactInvite {
    identity_root: IdentityRoot,
    material: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
}

impl ContactInvite {
    /// Parses a signed invite while enforcing its fixed v1 bounds.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::InviteMaterialBounds`] when outside v1 bounds.
    pub fn from_signed_parts(
        identity_root: IdentityRoot,
        material: Vec<u8>,
        signature: [u8; SIGNATURE_BYTES],
    ) -> Result<Self, IdentityError> {
        if !(MIN_INVITE_MATERIAL_BYTES..=MAX_INVITE_MATERIAL_BYTES).contains(&material.len()) {
            return Err(IdentityError::InviteMaterialBounds);
        }
        Ok(Self {
            identity_root,
            material,
            signature,
        })
    }

    /// Returns the invite's claimed identity root.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Returns the bounded random invite material.
    #[must_use]
    pub fn material(&self) -> &[u8] {
        &self.material
    }

    /// Returns the public signature.
    #[must_use]
    pub const fn signature(&self) -> [u8; SIGNATURE_BYTES] {
        self.signature
    }
}

impl fmt::Debug for ContactInvite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContactInvite")
            .field("identity_root", &self.identity_root)
            .field("material", &"[redacted]")
            .field("signature", &"[redacted]")
            .finish()
    }
}

/// Evidence that an identity-root safety code and a signed random invite both verified.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedContact {
    identity_root: IdentityRoot,
}

impl VerifiedContact {
    /// Returns the verified and pairwise-pinned identity root.
    #[must_use]
    pub const fn identity_root(self) -> IdentityRoot {
        self.identity_root
    }
}

impl fmt::Debug for VerifiedContact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("VerifiedContact([redacted])")
    }
}

/// Bounded, non-secret error codes. Values never contain identifiers or key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    /// Production key generation is not reviewed or enabled.
    ProductionGateClosed,
    /// An Ed25519 public key was not canonical.
    InvalidPublicKey,
    /// One key was reused across roles that must remain separate.
    RoleKeyReuse,
    /// A device proof of possession did not verify.
    InvalidDeviceProof,
    /// The identity-root signature on genesis generation one did not verify.
    InvalidIdentitySignature,
    /// A transition recovery signature did not verify.
    InvalidRecoverySignature,
    /// A transition was presented for another identity.
    IdentityMismatch,
    /// A transition generation was current or older.
    RollbackDetected,
    /// A transition skipped an unknown generation.
    UnknownGeneration,
    /// A transition did not name the current manifest hash.
    ForkDetected,
    /// The authorizing device is absent, revoked, or not recovery-capable.
    UnauthorizedRecoveryDevice,
    /// The target credential is unknown.
    UnknownDevice,
    /// The target credential has already been enrolled.
    DeviceAlreadyExists,
    /// The target credential is already revoked.
    DeviceRevoked,
    /// The supplied Olm peer key did not match the current device credential.
    OlmIdentityKeyMismatch,
    /// The supplied route prekey did not match the current device credential.
    RoutePrekeyMismatch,
    /// A current device's authorization signature did not verify.
    InvalidDeviceAuthorizationSignature,
    /// The requested change would leave no recovery-capable device.
    RecoveryContinuityRequired,
    /// Invite material was shorter than 128 bits or exceeded the v1 bound.
    InviteMaterialBounds,
    /// The compared root or safety code did not match the invite.
    ContactMismatch,
    /// The invite identity-root signature did not verify.
    InvalidInviteSignature,
    /// Invite expiry/current bucket was zero or the invite has expired.
    InvalidInviteLifetime,
    /// The manifest violated an authenticated invariant.
    InvalidManifest,
    /// A generation counter would overflow.
    GenerationExhausted,
    /// The authenticated device manifest exceeded the v1 record bound.
    DeviceLimit,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "secure identity error: {self:?}")
    }
}

impl std::error::Error for IdentityError {}

/// Creates a fresh identity.
///
/// This constructor intentionally fails until secure storage, repository crash
/// atomicity, cross-component vectors, and independent review open the gate.
///
/// # Errors
///
/// Always returns [`IdentityError::ProductionGateClosed`] in this milestone.
pub const fn create_identity() -> Result<Identity, IdentityError> {
    Err(IdentityError::ProductionGateClosed)
}

/// Creates a signed contact invite using already-unlocked secret identity state.
///
/// No public constructor currently produces `Identity`, so this operation does
/// not open the production gate.
///
/// # Errors
///
/// Returns [`IdentityError::InviteMaterialBounds`] for material outside v1 bounds.
pub fn create_contact_invite(
    identity: &Identity,
    material: Vec<u8>,
) -> Result<ContactInvite, IdentityError> {
    if !(MIN_INVITE_MATERIAL_BYTES..=MAX_INVITE_MATERIAL_BYTES).contains(&material.len()) {
        return Err(IdentityError::InviteMaterialBounds);
    }
    let signature = identity
        .root_signing
        .sign(&invite_signing_bytes(identity.identity_root(), &material));
    ContactInvite::from_signed_parts(identity.identity_root(), material, signature.to_bytes())
}

/// Verifies both a signed random invite and the full safety code accepted by the user.
///
/// # Errors
///
/// Returns a bounded mismatch, bounds, key, or signature error on failure.
pub fn verify_contact(
    expected_root: IdentityRoot,
    compared_safety_code: SafetyCode,
    invite: &ContactInvite,
) -> Result<VerifiedContact, IdentityError> {
    if invite.identity_root != expected_root || expected_root.safety_code() != compared_safety_code
    {
        return Err(IdentityError::ContactMismatch);
    }
    verify_signature(
        expected_root.0,
        &invite_signing_bytes(expected_root, &invite.material),
        invite.signature,
        IdentityError::InvalidInviteSignature,
    )?;
    Ok(VerifiedContact {
        identity_root: expected_root,
    })
}

/// Verifies that an Olm peer key and route prekey belong to an active device.
///
/// The entire genesis anchor is rechecked before the current device record is
/// used. Callers should persist the returned generation and manifest hash with
/// ratchet state so a later rollback or same-generation fork fails closed.
///
/// # Errors
///
/// Returns a bounded identity error for an invalid manifest, an unknown or
/// revoked device, or either role-key mismatch.
pub fn authorize_recipient_device(
    manifest: &DeviceManifest,
    device_id: DeviceId,
    olm_identity_key: [u8; PUBLIC_KEY_BYTES],
    route_prekey: [u8; PUBLIC_KEY_BYTES],
) -> Result<AuthorizedDeviceBinding, IdentityError> {
    manifest.verify_genesis_anchor()?;
    let record = require_active_device(manifest, device_id)?;
    let keys = record.credential().keys();
    if keys.olm_curve25519() != olm_identity_key {
        return Err(IdentityError::OlmIdentityKeyMismatch);
    }
    if keys.route_prekey_x25519() != route_prekey {
        return Err(IdentityError::RoutePrekeyMismatch);
    }
    Ok(AuthorizedDeviceBinding {
        identity_root: manifest.identity_root(),
        manifest_generation: manifest.generation(),
        manifest_hash: manifest.manifest_hash(),
        device_id,
    })
}

/// Verifies a domain-separated statement signed by a currently active device.
///
/// The caller owns the statement schema and must include its stable domain and
/// every authorization-relevant field. This function authenticates the
/// current manifest and selected device before checking the signature.
///
/// # Errors
///
/// Returns a bounded identity error for an invalid manifest, unknown or
/// revoked device, invalid authorization key, or signature failure.
pub fn verify_device_authorization(
    manifest: &DeviceManifest,
    device_id: DeviceId,
    statement: &[u8],
    signature: [u8; SIGNATURE_BYTES],
) -> Result<AuthorizedDeviceBinding, IdentityError> {
    manifest.verify_genesis_anchor()?;
    let record = require_active_device(manifest, device_id)?;
    verify_signature(
        record.credential().keys().authorization_ed25519(),
        statement,
        signature,
        IdentityError::InvalidDeviceAuthorizationSignature,
    )?;
    Ok(AuthorizedDeviceBinding {
        identity_root: manifest.identity_root(),
        manifest_generation: manifest.generation(),
        manifest_hash: manifest.manifest_hash(),
        device_id,
    })
}

/// Verifies a domain-separated statement signed by a not-yet-enrolled device.
///
/// The credential's own proof of possession is rechecked first. This does not
/// enroll the device or grant messaging, recovery, deletion, storage, or
/// carrier authority; callers must separately apply an authenticated manifest
/// transition.
///
/// # Errors
///
/// Returns a bounded credential or authorization-signature error.
pub fn verify_pending_device_authorization(
    credential: &DeviceCredential,
    statement: &[u8],
    signature: [u8; SIGNATURE_BYTES],
) -> Result<(), IdentityError> {
    credential.verify_proof()?;
    verify_signature(
        credential.keys.authorization_ed25519,
        statement,
        signature,
        IdentityError::InvalidDeviceAuthorizationSignature,
    )
}

/// Prepares a recovery-authority-signed device enrollment transition.
///
/// # Errors
///
/// Returns an error unless the credential, roles, generation, and authorizer are valid.
pub fn enroll_device(
    identity: &Identity,
    manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    credential: DeviceCredential,
) -> Result<DeviceTransition, IdentityError> {
    credential.verify_proof()?;
    verify_role_separation(
        manifest.identity_root,
        manifest.recovery_authority,
        &manifest.devices,
        &credential,
    )?;
    if manifest.devices.contains_key(&credential.device_id) {
        return Err(IdentityError::DeviceAlreadyExists);
    }
    sign_transition(
        identity,
        manifest,
        authorizing_device,
        TransitionAction::Enroll(Box::new(credential)),
    )
}

/// Prepares a permanent credential-revocation transition.
///
/// # Errors
///
/// Returns an error for an unknown/revoked target, unauthorized signer, or lost recovery continuity.
pub fn revoke_device(
    identity: &Identity,
    manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    target: DeviceId,
) -> Result<DeviceTransition, IdentityError> {
    let target_record = manifest
        .devices
        .get(&target)
        .ok_or(IdentityError::UnknownDevice)?;
    if target_record.revoked {
        return Err(IdentityError::DeviceRevoked);
    }
    if target_record.is_recovery_capable() && active_recovery_count(manifest) == 1 {
        return Err(IdentityError::RecoveryContinuityRequired);
    }
    sign_transition(
        identity,
        manifest,
        authorizing_device,
        TransitionAction::Revoke(target),
    )
}

/// Prepares an explicit recovery-capability transfer/removal transition.
///
/// # Errors
///
/// Returns an error for an invalid target or signer, or if no recovery holder would remain.
pub fn set_recovery_capable(
    identity: &Identity,
    manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    target: DeviceId,
    capable: bool,
) -> Result<DeviceTransition, IdentityError> {
    let target_record = require_active_device(manifest, target)?;
    if !capable && target_record.is_recovery_capable() && active_recovery_count(manifest) == 1 {
        return Err(IdentityError::RecoveryContinuityRequired);
    }
    sign_transition(
        identity,
        manifest,
        authorizing_device,
        TransitionAction::SetRecoveryCapable {
            device_id: target,
            capable,
        },
    )
}

/// Authenticates and applies exactly the next predecessor-bound transition.
///
/// # Errors
///
/// Fails closed on invalid signatures, identity mismatch, fork, rollback,
/// generation gaps, revocation, role reuse, or recovery-policy violation.
pub fn apply_transition(
    manifest: &DeviceManifest,
    transition: &DeviceTransition,
) -> Result<DeviceManifest, IdentityError> {
    manifest.verify_genesis_anchor()?;
    if transition.identity_root != manifest.identity_root {
        return Err(IdentityError::IdentityMismatch);
    }

    let next_generation = manifest
        .generation
        .checked_add(1)
        .ok_or(IdentityError::GenerationExhausted)?;
    if transition.generation <= manifest.generation {
        return Err(IdentityError::RollbackDetected);
    }
    if transition.generation != next_generation {
        return Err(IdentityError::UnknownGeneration);
    }
    if transition.predecessor != manifest.manifest_hash() {
        return Err(IdentityError::ForkDetected);
    }

    require_recovery_device(manifest, transition.authorizing_device)?;
    verify_signature(
        manifest.recovery_authority.0,
        &transition_signing_bytes(
            transition.identity_root,
            transition.generation,
            transition.predecessor,
            transition.authorizing_device,
            &transition.action,
        ),
        transition.signature,
        IdentityError::InvalidRecoverySignature,
    )?;

    apply_transition_action(
        manifest,
        transition.generation,
        transition.predecessor,
        &transition.action,
    )
}

// Shared policy only: both callers must authenticate their own versioned proof
// before reaching this helper. It cannot establish history provenance itself.
fn apply_transition_action(
    manifest: &DeviceManifest,
    generation: u64,
    predecessor: ManifestHash,
    action: &TransitionAction,
) -> Result<DeviceManifest, IdentityError> {
    let mut next = manifest.clone();
    match action {
        TransitionAction::Enroll(credential) => {
            if next.devices.len() >= MAX_MANIFEST_DEVICES_V1 {
                return Err(IdentityError::DeviceLimit);
            }
            credential.verify_proof()?;
            verify_role_separation(
                manifest.identity_root,
                manifest.recovery_authority,
                &manifest.devices,
                credential,
            )?;
            if next.devices.contains_key(&credential.device_id) {
                return Err(IdentityError::DeviceAlreadyExists);
            }
            next.devices.insert(
                credential.device_id,
                DeviceRecord {
                    credential: credential.as_ref().clone(),
                    recovery_capable: false,
                    revoked: false,
                },
            );
        }
        TransitionAction::Revoke(device_id) => {
            let record = next
                .devices
                .get_mut(device_id)
                .ok_or(IdentityError::UnknownDevice)?;
            if record.revoked {
                return Err(IdentityError::DeviceRevoked);
            }
            if record.is_recovery_capable() && active_recovery_count(manifest) == 1 {
                return Err(IdentityError::RecoveryContinuityRequired);
            }
            record.revoked = true;
            record.recovery_capable = false;
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            let record = next
                .devices
                .get_mut(device_id)
                .ok_or(IdentityError::UnknownDevice)?;
            if record.revoked {
                return Err(IdentityError::DeviceRevoked);
            }
            if !capable && record.is_recovery_capable() && active_recovery_count(manifest) == 1 {
                return Err(IdentityError::RecoveryContinuityRequired);
            }
            record.recovery_capable = *capable;
        }
    }
    next.generation = generation;
    next.predecessor = Some(predecessor);
    Ok(next)
}

fn sign_transition(
    identity: &Identity,
    manifest: &DeviceManifest,
    authorizing_device: DeviceId,
    action: TransitionAction,
) -> Result<DeviceTransition, IdentityError> {
    if identity.identity_root() != manifest.identity_root
        || identity.recovery_authority() != manifest.recovery_authority
    {
        return Err(IdentityError::IdentityMismatch);
    }
    require_recovery_device(manifest, authorizing_device)?;
    let generation = manifest
        .generation
        .checked_add(1)
        .ok_or(IdentityError::GenerationExhausted)?;
    let predecessor = manifest.manifest_hash();
    let bytes = transition_signing_bytes(
        manifest.identity_root,
        generation,
        predecessor,
        authorizing_device,
        &action,
    );
    let signature = identity.recovery_signing.sign(&bytes).to_bytes();
    Ok(DeviceTransition {
        identity_root: manifest.identity_root,
        generation,
        predecessor,
        authorizing_device,
        action,
        signature,
    })
}

fn require_active_device(
    manifest: &DeviceManifest,
    device_id: DeviceId,
) -> Result<&DeviceRecord, IdentityError> {
    let record = manifest
        .devices
        .get(&device_id)
        .ok_or(IdentityError::UnknownDevice)?;
    if record.revoked {
        return Err(IdentityError::DeviceRevoked);
    }
    Ok(record)
}

fn require_recovery_device(
    manifest: &DeviceManifest,
    device_id: DeviceId,
) -> Result<(), IdentityError> {
    let Some(record) = manifest.devices.get(&device_id) else {
        return Err(IdentityError::UnauthorizedRecoveryDevice);
    };
    if !record.is_recovery_capable() {
        return Err(IdentityError::UnauthorizedRecoveryDevice);
    }
    Ok(())
}

fn active_recovery_count(manifest: &DeviceManifest) -> usize {
    manifest
        .devices
        .values()
        .filter(|record| record.is_recovery_capable())
        .count()
}

fn verify_role_separation(
    identity_root: IdentityRoot,
    recovery_authority: RecoveryAuthority,
    existing: &BTreeMap<DeviceId, DeviceRecord>,
    credential: &DeviceCredential,
) -> Result<(), IdentityError> {
    let candidate = device_role_keys(&credential.keys);
    if identity_root.0 == recovery_authority.0
        || candidate.contains(&identity_root.0)
        || candidate.contains(&recovery_authority.0)
        || existing.values().any(|record| {
            let current = device_role_keys(&record.credential.keys);
            candidate.iter().any(|key| current.contains(key))
        })
    {
        return Err(IdentityError::RoleKeyReuse);
    }
    Ok(())
}

const fn device_role_keys(keys: &DevicePublicKeys) -> [[u8; PUBLIC_KEY_BYTES]; 5] {
    [
        keys.authorization_ed25519,
        keys.olm_curve25519,
        keys.olm_ed25519,
        keys.mls_ed25519,
        keys.route_prekey_x25519,
    ]
}

fn verify_signature(
    public_key: [u8; PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: [u8; SIGNATURE_BYTES],
    error: IdentityError,
) -> Result<(), IdentityError> {
    let key = VerifyingKey::from_bytes(&public_key).map_err(|_| IdentityError::InvalidPublicKey)?;
    key.verify_strict(message, &Signature::from_bytes(&signature))
        .map_err(|_| error)
}

fn credential_signing_bytes(device_id: DeviceId, keys: &DevicePublicKeys) -> Vec<u8> {
    let mut bytes =
        Vec::with_capacity(CREDENTIAL_DOMAIN.len() + DEVICE_ID_BYTES + 5 * PUBLIC_KEY_BYTES);
    bytes.extend_from_slice(CREDENTIAL_DOMAIN);
    bytes.extend_from_slice(&device_id.0);
    append_device_keys(&mut bytes, keys);
    bytes
}

fn genesis_signing_bytes(
    recovery_authority: RecoveryAuthority,
    first_device: &DeviceCredential,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(GENESIS_DOMAIN);
    bytes.extend_from_slice(&recovery_authority.0);
    append_credential(&mut bytes, first_device);
    bytes.push(1);
    bytes
}

fn invite_signing_bytes(identity_root: IdentityRoot, material: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(INVITE_DOMAIN.len() + PUBLIC_KEY_BYTES + 2 + material.len());
    bytes.extend_from_slice(INVITE_DOMAIN);
    bytes.extend_from_slice(&identity_root.0);
    append_len_prefixed(&mut bytes, material);
    bytes
}

fn transition_signing_bytes(
    identity_root: IdentityRoot,
    generation: u64,
    predecessor: ManifestHash,
    authorizing_device: DeviceId,
    action: &TransitionAction,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(TRANSITION_DOMAIN);
    bytes.extend_from_slice(&identity_root.0);
    bytes.extend_from_slice(&generation.to_be_bytes());
    bytes.extend_from_slice(&predecessor.0);
    bytes.extend_from_slice(&authorizing_device.0);
    append_action(&mut bytes, action);
    bytes
}

fn manifest_hash_bytes(manifest: &DeviceManifest) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(MANIFEST_DOMAIN);
    bytes.extend_from_slice(&manifest.generation.to_be_bytes());
    match manifest.predecessor {
        Some(predecessor) => {
            bytes.push(1);
            bytes.extend_from_slice(&predecessor.0);
        }
        None => bytes.push(0),
    }
    bytes.extend_from_slice(&manifest.identity_root.0);
    bytes.extend_from_slice(&manifest.recovery_authority.0);
    bytes.extend_from_slice(&manifest.genesis_device.0);
    bytes.extend_from_slice(&manifest.genesis_signature);
    let device_count =
        u32::try_from(manifest.devices.len()).expect("bounded device manifest count fits u32");
    bytes.extend_from_slice(&device_count.to_be_bytes());
    for (device_id, record) in &manifest.devices {
        bytes.extend_from_slice(&device_id.0);
        append_credential(&mut bytes, &record.credential);
        bytes.push(u8::from(record.recovery_capable));
        bytes.push(u8::from(record.revoked));
    }
    bytes
}

fn append_action(bytes: &mut Vec<u8>, action: &TransitionAction) {
    match action {
        TransitionAction::Enroll(credential) => {
            bytes.push(1);
            append_credential(bytes, credential);
        }
        TransitionAction::Revoke(device_id) => {
            bytes.push(2);
            bytes.extend_from_slice(&device_id.0);
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            bytes.push(3);
            bytes.extend_from_slice(&device_id.0);
            bytes.push(u8::from(*capable));
        }
    }
}

fn append_credential(bytes: &mut Vec<u8>, credential: &DeviceCredential) {
    bytes.extend_from_slice(&credential.device_id.0);
    append_device_keys(bytes, &credential.keys);
    bytes.extend_from_slice(&credential.proof_of_possession);
}

fn append_device_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
    bytes.extend_from_slice(&keys.authorization_ed25519);
    bytes.extend_from_slice(&keys.olm_curve25519);
    bytes.extend_from_slice(&keys.olm_ed25519);
    bytes.extend_from_slice(&keys.mls_ed25519);
    bytes.extend_from_slice(&keys.route_prekey_x25519);
}

fn append_len_prefixed(bytes: &mut Vec<u8>, value: &[u8]) {
    let len = u16::try_from(value.len()).expect("v1 bounded values fit in u16");
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(value);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signing(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(seed: u8) -> [u8; 32] {
        signing(seed).verifying_key().to_bytes()
    }

    fn credential(device: u8, authorization_seed: u8) -> DeviceCredential {
        let device_id = DeviceId::from_bytes([device; 32]);
        let keys = DevicePublicKeys::from_bytes(
            public(authorization_seed),
            [authorization_seed.wrapping_add(1); 32],
            public(authorization_seed.wrapping_add(2)),
            public(authorization_seed.wrapping_add(3)),
            [authorization_seed.wrapping_add(4); 32],
        )
        .expect("separate fixture role keys");
        let proof = signing(authorization_seed)
            .sign(&credential_signing_bytes(device_id, &keys))
            .to_bytes();
        DeviceCredential::from_signed_parts(device_id, keys, proof).expect("valid credential")
    }

    fn identity() -> Identity {
        let identity_signing = signing(1);
        let recovery_signing = signing(2);
        let first = credential(7, 20);
        let root = IdentityRoot::from_bytes(identity_signing.verifying_key().to_bytes()).unwrap();
        let recovery =
            RecoveryAuthority::from_bytes(recovery_signing.verifying_key().to_bytes()).unwrap();
        let genesis_signature = identity_signing
            .sign(&genesis_signing_bytes(recovery, &first))
            .to_bytes();
        let manifest =
            DeviceManifest::from_genesis_parts(root, recovery, first, genesis_signature).unwrap();
        Identity {
            root_signing: identity_signing,
            recovery_signing,
            manifest,
        }
    }

    #[test]
    fn production_constructor_is_closed() {
        assert!(matches!(
            create_identity(),
            Err(IdentityError::ProductionGateClosed)
        ));
    }

    #[test]
    fn recipient_binding_requires_current_role_keys_and_active_device() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let binding = authorize_recipient_device(identity.manifest(), first, [21; 32], [24; 32])
            .expect("fixture device and both role keys are authenticated");
        assert_eq!(binding.identity_root(), identity.identity_root());
        assert_eq!(binding.manifest_generation(), 1);
        assert_eq!(binding.manifest_hash(), identity.manifest().manifest_hash());
        assert_eq!(binding.device_id(), first);

        assert_eq!(
            authorize_recipient_device(identity.manifest(), first, [31; 32], [24; 32]),
            Err(IdentityError::OlmIdentityKeyMismatch)
        );
        assert_eq!(
            authorize_recipient_device(identity.manifest(), first, [21; 32], [34; 32]),
            Err(IdentityError::RoutePrekeyMismatch)
        );
        assert_eq!(
            authorize_recipient_device(
                identity.manifest(),
                DeviceId::from_bytes([99; 32]),
                [21; 32],
                [24; 32]
            ),
            Err(IdentityError::UnknownDevice)
        );
    }

    #[test]
    fn active_device_authorization_signature_is_rechecked() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let statement = b"wobbegong.test.authorization\0bounded-statement";
        let signature = signing(20).sign(statement).to_bytes();
        let binding = verify_device_authorization(identity.manifest(), first, statement, signature)
            .expect("current device signature verifies");
        assert_eq!(binding.manifest_generation(), 1);

        let mut altered = statement.to_vec();
        altered.push(1);
        assert_eq!(
            verify_device_authorization(identity.manifest(), first, &altered, signature),
            Err(IdentityError::InvalidDeviceAuthorizationSignature)
        );
    }

    #[test]
    fn pending_device_proof_and_offer_signature_are_both_rechecked() {
        let pending = credential(8, 30);
        let statement = b"wobbegong.test.pending-device\0one-use-offer";
        let signature = signing(30).sign(statement).to_bytes();
        verify_pending_device_authorization(&pending, statement, signature)
            .expect("pending credential proof and offer signature verify");

        let mut altered_statement = statement.to_vec();
        altered_statement.push(1);
        assert_eq!(
            verify_pending_device_authorization(&pending, &altered_statement, signature),
            Err(IdentityError::InvalidDeviceAuthorizationSignature)
        );

        let mut invalid_credential = pending;
        invalid_credential.proof_of_possession[0] ^= 1;
        assert_eq!(
            verify_pending_device_authorization(&invalid_credential, statement, signature),
            Err(IdentityError::InvalidDeviceProof)
        );
    }

    #[test]
    fn roles_are_separate_and_wrong_role_cannot_authorize_transition() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let transition =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let mut wrong_signature = transition.clone();
        wrong_signature.signature = identity
            .root_signing
            .sign(&transition_signing_bytes(
                transition.identity_root,
                transition.generation,
                transition.predecessor,
                transition.authorizing_device,
                &transition.action,
            ))
            .to_bytes();
        assert_eq!(
            apply_transition(identity.manifest(), &wrong_signature),
            Err(IdentityError::InvalidRecoverySignature)
        );
    }

    #[test]
    fn fork_rollback_and_skipped_generation_fail_closed() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let transition =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let next = apply_transition(identity.manifest(), &transition).unwrap();

        assert_eq!(
            apply_transition(&next, &transition),
            Err(IdentityError::RollbackDetected)
        );

        let mut skipped = transition.clone();
        skipped.generation = 3;
        assert_eq!(
            apply_transition(identity.manifest(), &skipped),
            Err(IdentityError::UnknownGeneration)
        );

        let mut fork = transition;
        fork.predecessor = ManifestHash::from_bytes([0x55; 32]);
        assert_eq!(
            apply_transition(identity.manifest(), &fork),
            Err(IdentityError::ForkDetected)
        );
    }

    #[test]
    fn revoked_and_non_recovery_devices_cannot_authorize() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let second = DeviceId::from_bytes([8; 32]);
        let enrolled =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let manifest = apply_transition(identity.manifest(), &enrolled).unwrap();

        assert_eq!(
            enroll_device(&identity, &manifest, second, credential(9, 40)),
            Err(IdentityError::UnauthorizedRecoveryDevice)
        );

        let grant = set_recovery_capable(&identity, &manifest, first, second, true).unwrap();
        let manifest = apply_transition(&manifest, &grant).unwrap();
        let revoke = revoke_device(&identity, &manifest, first, second).unwrap();
        let manifest = apply_transition(&manifest, &revoke).unwrap();
        assert_eq!(
            enroll_device(&identity, &manifest, second, credential(9, 40)),
            Err(IdentityError::UnauthorizedRecoveryDevice)
        );
    }

    #[test]
    fn recovery_capability_requires_explicit_transition_and_cannot_drop_last_holder() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let second = DeviceId::from_bytes([8; 32]);
        let enrolled =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let manifest = apply_transition(identity.manifest(), &enrolled).unwrap();
        assert!(!manifest.device(second).unwrap().is_recovery_capable());
        assert_eq!(
            set_recovery_capable(&identity, &manifest, first, first, false),
            Err(IdentityError::RecoveryContinuityRequired)
        );

        let grant = set_recovery_capable(&identity, &manifest, first, second, true).unwrap();
        let manifest = apply_transition(&manifest, &grant).unwrap();
        assert!(manifest.device(second).unwrap().is_recovery_capable());
        let remove = set_recovery_capable(&identity, &manifest, second, first, false).unwrap();
        let manifest = apply_transition(&manifest, &remove).unwrap();
        assert!(!manifest.device(first).unwrap().is_recovery_capable());
        assert!(manifest.device(second).unwrap().is_recovery_capable());
    }

    // Known schema-17 limitation, not desired revocation behavior. Keep these
    // reproductions separate from security acceptance: they pass by showing
    // that a retained account recovery key can claim another device's ID.
    fn former_holder(identity: &Identity, manifest: &DeviceManifest) -> Identity {
        let result = Identity {
            root_signing: signing(99), // Deliberately NOT the account root key.
            recovery_signing: identity.recovery_signing.clone(),
            manifest: manifest.clone(),
        };
        assert_ne!(
            result.root_signing.verifying_key().to_bytes(),
            manifest.identity_root.to_bytes()
        );
        result
    }

    #[test]
    fn known_limitation_demoted_holder_can_claim_surviving_recovery_author() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let second = DeviceId::from_bytes([8; 32]);
        let enroll =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let manifest = apply_transition(identity.manifest(), &enroll).unwrap();
        let grant = set_recovery_capable(&identity, &manifest, first, second, true).unwrap();
        let manifest = apply_transition(&manifest, &grant).unwrap();
        let remove = set_recovery_capable(&identity, &manifest, second, first, false).unwrap();
        let manifest = apply_transition(&manifest, &remove).unwrap();
        assert!(!manifest.device(first).unwrap().is_recovery_capable());
        assert!(manifest.device(second).unwrap().is_recovery_capable());
        let former = former_holder(&identity, &manifest);
        assert_eq!(
            set_recovery_capable(&former, &manifest, first, first, true),
            Err(IdentityError::UnauthorizedRecoveryDevice)
        );
        // No second-device signing key participates in this transition.
        let claimed = set_recovery_capable(&former, &manifest, second, first, true).unwrap();
        assert_eq!(claimed.authorizing_device(), second);
        let accepted = apply_transition(&manifest, &claimed).unwrap();
        assert!(accepted.device(first).unwrap().is_recovery_capable());
        assert_eq!(accepted.recovery_authority(), manifest.recovery_authority());
        // Merely knowing the surviving ID is not enough without recovery key.
        let mut wrong_key = former_holder(&identity, &manifest);
        wrong_key.recovery_signing = signing(98);
        let forged = set_recovery_capable(&wrong_key, &manifest, second, first, true).unwrap();
        assert_eq!(
            apply_transition(&manifest, &forged),
            Err(IdentityError::InvalidRecoverySignature)
        );
    }

    #[test]
    fn known_limitation_revoked_holder_can_enroll_and_grant_via_surviving_author() {
        let identity = identity();
        let first = DeviceId::from_bytes([7; 32]);
        let second = DeviceId::from_bytes([8; 32]);
        let third = DeviceId::from_bytes([9; 32]);
        let enroll =
            enroll_device(&identity, identity.manifest(), first, credential(8, 30)).unwrap();
        let manifest = apply_transition(identity.manifest(), &enroll).unwrap();
        let grant = set_recovery_capable(&identity, &manifest, first, second, true).unwrap();
        let manifest = apply_transition(&manifest, &grant).unwrap();
        let revoke = revoke_device(&identity, &manifest, second, first).unwrap();
        let manifest = apply_transition(&manifest, &revoke).unwrap();
        assert!(manifest.device(first).unwrap().is_revoked());
        let former = former_holder(&identity, &manifest);
        assert_eq!(
            enroll_device(&former, &manifest, first, credential(9, 40)),
            Err(IdentityError::UnauthorizedRecoveryDevice)
        );
        let claimed = enroll_device(&former, &manifest, second, credential(9, 40)).unwrap();
        let accepted = apply_transition(&manifest, &claimed).unwrap();
        assert!(accepted.device(first).unwrap().is_revoked());
        assert!(!accepted.device(third).unwrap().is_recovery_capable());
        let grant = set_recovery_capable(&former, &accepted, second, third, true).unwrap();
        let accepted = apply_transition(&accepted, &grant).unwrap();
        assert!(accepted.device(third).unwrap().is_recovery_capable());
        assert!(accepted.device(first).unwrap().is_revoked());
        assert_eq!(accepted.recovery_authority(), manifest.recovery_authority());
    }

    #[test]
    fn invite_needs_128_bits_signature_and_safety_code() {
        let identity = identity();
        assert_eq!(
            create_contact_invite(&identity, vec![7; 15]),
            Err(IdentityError::InviteMaterialBounds)
        );
        let invite = create_contact_invite(&identity, vec![7; 16]).unwrap();
        let root = identity.identity_root();
        assert_eq!(
            verify_contact(root, root.safety_code(), &invite)
                .unwrap()
                .identity_root(),
            root
        );

        let wrong_code = SafetyCode::from_bytes([9; 32]);
        assert_eq!(
            verify_contact(root, wrong_code, &invite),
            Err(IdentityError::ContactMismatch)
        );

        let mut tampered = invite.clone();
        tampered.material[0] ^= 1;
        assert_eq!(
            verify_contact(root, root.safety_code(), &tampered),
            Err(IdentityError::InvalidInviteSignature)
        );
    }

    #[test]
    fn debug_output_redacts_identifiers_keys_and_invites() {
        let identity = identity();
        let invite = create_contact_invite(&identity, vec![0xAB; 16]).unwrap();
        let output = format!(
            "{:?} {:?} {:?}",
            identity.manifest(),
            invite,
            DeviceId::from_bytes([7; 32])
        );
        assert!(output.contains("[redacted]"));
        assert!(!output.contains("171"));
        assert!(!output.contains("7, 7"));
    }
}
