//! Separate device-bound transition verification. Legacy manifests cannot be
//! promoted to authenticated successors at this boundary.

use core::fmt;

use super::{
    DeviceId, DeviceManifest, IdentityError, IdentityRoot, ManifestHash, TransitionAction,
    append_action, apply_transition_action, require_recovery_device, verify_signature,
};

const RECOVERY_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition-v3.recovery\0";
const AUTHOR_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition-v3.author\0";
const SCHEMA: u16 = 25;
const PROFILE: u16 = 6;

/// A manifest derived only from exact genesis and device-bound transitions.
///
/// This proves the supplied history's verification path, not freshness, contact
/// trust, or migration consent. Callers must retain and enforce their pinned
/// history tip. Replaying a genuine old genesis is not permission to reset an
/// established account, discard legacy history, or enable production.
///
/// There is deliberately no arbitrary manifest/state-decoder conversion.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceBoundManifestV1 {
    manifest: DeviceManifest,
}

impl DeviceBoundManifestV1 {
    /// Verifies an exact generation-one bootstrap without accepting successors.
    ///
    /// The existing root signature authenticates genesis only. It does not
    /// authorize switching an established identity to this history profile.
    ///
    /// # Errors
    ///
    /// Rejects non-genesis state, zero identifiers, altered status/record sets,
    /// invalid credentials, role reuse, and invalid root signatures.
    pub fn from_genesis(manifest: &DeviceManifest) -> Result<Self, IdentityError> {
        if manifest.generation != 1
            || manifest.predecessor.is_some()
            || manifest.devices.len() != 1
            || manifest.identity_root.0 == [0; 32]
            || manifest.recovery_authority.0 == [0; 32]
            || manifest.genesis_device.0 == [0; 32]
        {
            return Err(IdentityError::InvalidManifest);
        }
        let genesis = manifest
            .devices
            .get(&manifest.genesis_device)
            .ok_or(IdentityError::InvalidManifest)?;
        if genesis.revoked || !genesis.recovery_capable {
            return Err(IdentityError::InvalidManifest);
        }
        let reconstructed = DeviceManifest::from_genesis_parts(
            manifest.identity_root,
            manifest.recovery_authority,
            genesis.credential.clone(),
            manifest.genesis_signature,
        )?;
        if &reconstructed != manifest {
            return Err(IdentityError::InvalidManifest);
        }
        Ok(Self {
            manifest: reconstructed,
        })
    }

    /// Borrows public state, without granting a conversion back from bare state.
    #[must_use]
    pub const fn manifest(&self) -> &DeviceManifest {
        &self.manifest
    }
}

impl fmt::Debug for DeviceBoundManifestV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceBoundManifestV1")
            .field("generation", &self.manifest.generation)
            .field("device_count", &self.manifest.devices.len())
            .field("public_state", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// An unverified schema-25/profile-6 transition carrying two distinct proofs.
///
/// Construction and signing-byte projection alone confer no authority. Apply
/// against a [`DeviceBoundManifestV1`] to check both signatures and policy.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTransitionV3 {
    identity_root: IdentityRoot,
    generation: u64,
    predecessor: ManifestHash,
    authorizing_device: DeviceId,
    action: TransitionAction,
    recovery_signature: [u8; 64],
    author_signature: [u8; 64],
}

impl DeviceTransitionV3 {
    /// Collects untrusted signed parts; this does not verify or apply them.
    #[must_use]
    pub const fn from_signed_parts(
        identity_root: IdentityRoot,
        generation: u64,
        predecessor: ManifestHash,
        authorizing_device: DeviceId,
        action: TransitionAction,
        recovery_signature: [u8; 64],
        author_signature: [u8; 64],
    ) -> Self {
        Self {
            identity_root,
            generation,
            predecessor,
            authorizing_device,
            action,
            recovery_signature,
            author_signature,
        }
    }

    /// Returns the claimed identity root.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.identity_root
    }

    /// Returns the proposed successor generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the required predecessor-state hash.
    #[must_use]
    pub const fn predecessor(&self) -> ManifestHash {
        self.predecessor
    }

    /// Returns the claimed currently recovery-capable author.
    #[must_use]
    pub const fn authorizing_device(&self) -> DeviceId {
        self.authorizing_device
    }

    /// Returns the proposed membership action.
    #[must_use]
    pub const fn action(&self) -> &TransitionAction {
        &self.action
    }

    /// Returns the public recovery proof.
    #[must_use]
    pub const fn recovery_signature(&self) -> [u8; 64] {
        self.recovery_signature
    }

    /// Returns the public author proof, which also commits to the recovery proof.
    #[must_use]
    pub const fn author_signature(&self) -> [u8; 64] {
        self.author_signature
    }
}

impl fmt::Debug for DeviceTransitionV3 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceTransitionV3")
            .field("generation", &self.generation)
            .field("signed_parts", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Projects the fixed, domain-separated recovery-signature statement.
///
/// Includes schema/profile context and all unsigned transition fields. Neither
/// signature is included. This bounded public-data helper neither validates
/// the transition nor grants access to any private key or signing authority.
#[must_use]
pub fn device_transition_recovery_signing_bytes_v3(transition: &DeviceTransitionV3) -> Vec<u8> {
    signing_bytes(RECOVERY_DOMAIN, transition)
}

/// Projects the author statement, committing to the recovery signature as well.
///
/// Sign recovery first, then this statement using the current author's separate
/// device-authorization key. This projection does not authenticate either proof.
#[must_use]
pub fn device_transition_author_signing_bytes_v3(transition: &DeviceTransitionV3) -> Vec<u8> {
    let mut bytes = signing_bytes(AUTHOR_DOMAIN, transition);
    bytes.extend_from_slice(&transition.recovery_signature);
    bytes
}

fn signing_bytes(domain: &[u8], transition: &DeviceTransitionV3) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(512);
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&SCHEMA.to_be_bytes());
    bytes.extend_from_slice(&PROFILE.to_be_bytes());
    bytes.extend_from_slice(&transition.identity_root.0);
    bytes.extend_from_slice(&transition.generation.to_be_bytes());
    bytes.extend_from_slice(&transition.predecessor.0);
    bytes.extend_from_slice(&transition.authorizing_device.0);
    append_action(&mut bytes, &transition.action);
    bytes
}

/// Authenticates both proofs and applies exactly one next-generation action.
///
/// The author key comes exclusively from the already-verified predecessor,
/// never from a newly proposed enrollment. Retaining the account recovery key
/// cannot substitute for a currently authorized device's proof. Success returns
/// a new strong predecessor; rejection leaves the input unchanged.
///
/// # Errors
///
/// Fails closed on zero identifiers, identity mismatch, rollback/gaps/forks,
/// inactive or demoted authors, either invalid proof, and membership policy.
pub fn apply_device_transition_v3(
    predecessor: &DeviceBoundManifestV1,
    transition: &DeviceTransitionV3,
) -> Result<DeviceBoundManifestV1, IdentityError> {
    let manifest = &predecessor.manifest;
    let affected = match &transition.action {
        TransitionAction::Enroll(credential) => credential.device_id(),
        TransitionAction::Revoke(device)
        | TransitionAction::SetRecoveryCapable {
            device_id: device, ..
        } => *device,
    };
    if transition.authorizing_device.0 == [0; 32]
        || transition.predecessor.0 == [0; 32]
        || affected.0 == [0; 32]
    {
        return Err(IdentityError::InvalidManifest);
    }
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
    let author = manifest
        .devices
        .get(&transition.authorizing_device)
        .ok_or(IdentityError::UnauthorizedRecoveryDevice)?;
    verify_signature(
        manifest.recovery_authority.0,
        &device_transition_recovery_signing_bytes_v3(transition),
        transition.recovery_signature,
        IdentityError::InvalidRecoverySignature,
    )?;
    verify_signature(
        author.credential.keys.authorization_ed25519,
        &device_transition_author_signing_bytes_v3(transition),
        transition.author_signature,
        IdentityError::InvalidDeviceAuthorizationSignature,
    )?;
    let manifest = apply_transition_action(
        manifest,
        transition.generation,
        transition.predecessor,
        &transition.action,
    )?;
    Ok(DeviceBoundManifestV1 { manifest })
}
