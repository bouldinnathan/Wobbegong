//! Strict bounded deterministic-CBOR identity-history objects for Secure Text v1.
//!
//! This crate authenticates decoded identity objects through
//! `wobbegong-secure-identity`; it does not create keys, open a product identity,
//! persist state, perform recovery, or enable a production messaging path.

use core::fmt;
use std::error::Error;
use std::fmt::{Display, Formatter};

use wobbegong_secure_identity::{
    DeviceCredential, DeviceId, DeviceManifest, DevicePublicKeys, DeviceTransition, IdentityRoot,
    ManifestHash, RecoveryAuthority, TransitionAction, apply_transition,
};

pub mod device_bound;

/// Registered schema ID for the role-separated device credential.
pub const DEVICE_ROLE_CREDENTIAL_SCHEMA_ID_V1: u16 = 15;
/// Registered schema ID for identity genesis.
pub const IDENTITY_GENESIS_SCHEMA_ID_V1: u16 = 16;
/// Registered schema ID for the full predecessor-bound device transition.
pub const DEVICE_TRANSITION_SCHEMA_ID_V2: u16 = 17;
/// Registered schema ID for the bounded genesis-to-current identity history.
pub const IDENTITY_HISTORY_SCHEMA_ID_V1: u16 = 18;
/// Ed25519 profile selected by all four identity objects.
pub const ED25519_PROFILE_ID_V1: u16 = 4;

/// Exact maximum canonical bytes for schema 15.
pub const MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1: usize = 282;
/// Exact maximum canonical bytes for schema 16.
pub const MAX_IDENTITY_GENESIS_BYTES_V1: usize = 427;
/// Exact maximum canonical bytes for schema 17.
pub const MAX_DEVICE_TRANSITION_BYTES_V2: usize = 484;
/// Complete hard ceiling for schema 18.
pub const MAX_IDENTITY_HISTORY_BYTES_V1: usize = 128 * 1_024;
/// Maximum transitions retained by one schema-18 history.
pub const MAX_IDENTITY_HISTORY_TRANSITIONS_V1: usize = 255;

const HARD_MAX_DEPTH: usize = 5;
const HARD_MAX_ITEMS: usize = 16_384;
const WITHDRAWN_DEVICE_CREDENTIAL_SCHEMA_ID_V1: u64 = 4;
const WITHDRAWN_DEVICE_TRANSITION_SCHEMA_ID_V1: u64 = 5;
const WITHDRAWN_SCHEMA_MAX_BYTES_V1: usize = 1_024;

/// Caller-selected decoder ceilings, capped by the compiled identity-history limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)]
pub struct DecodeLimits {
    max_object_bytes: usize,
    max_depth: usize,
    max_items: usize,
    max_transitions: usize,
}

impl DecodeLimits {
    /// Constructs limits no larger than the v1 hard ceilings.
    ///
    /// Byte, depth, and item ceilings must be nonzero. A zero transition
    /// ceiling is valid and accepts only a genesis-only history.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityWireErrorCode::InvalidLimits`] for a zero required
    /// ceiling or any ceiling above its compiled hard limit.
    pub const fn new(
        max_object_bytes: usize,
        max_depth: usize,
        max_items: usize,
        max_transitions: usize,
    ) -> Result<Self, IdentityWireError> {
        if max_object_bytes == 0
            || max_object_bytes > MAX_IDENTITY_HISTORY_BYTES_V1
            || max_depth == 0
            || max_depth > HARD_MAX_DEPTH
            || max_items == 0
            || max_items > HARD_MAX_ITEMS
            || max_transitions > MAX_IDENTITY_HISTORY_TRANSITIONS_V1
        {
            return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidLimits));
        }
        Ok(Self {
            max_object_bytes,
            max_depth,
            max_items,
            max_transitions,
        })
    }

    /// Maximum complete input bytes accepted by this invocation.
    #[must_use]
    pub const fn max_object_bytes(self) -> usize {
        self.max_object_bytes
    }

    /// Maximum collection depth accepted by this invocation.
    #[must_use]
    pub const fn max_depth(self) -> usize {
        self.max_depth
    }

    /// Maximum CBOR data items accepted by this invocation.
    #[must_use]
    pub const fn max_items(self) -> usize {
        self.max_items
    }

    /// Maximum transitions accepted in a history.
    #[must_use]
    pub const fn max_transitions(self) -> usize {
        self.max_transitions
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_object_bytes: MAX_IDENTITY_HISTORY_BYTES_V1,
            max_depth: HARD_MAX_DEPTH,
            max_items: HARD_MAX_ITEMS,
            max_transitions: MAX_IDENTITY_HISTORY_TRANSITIONS_V1,
        }
    }
}

/// Stable bounded identity-wire error categories.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IdentityWireErrorCode {
    /// A required caller limit is zero or a limit exceeds a compiled hard ceiling.
    InvalidLimits,
    /// The complete object exceeds its schema or caller byte ceiling.
    ObjectLimit,
    /// The input exceeds the caller's CBOR item ceiling.
    ItemLimit,
    /// The input exceeds the caller's collection-depth ceiling.
    DepthLimit,
    /// A history contains too many transitions.
    TransitionLimit,
    /// Input ended before one declared value was complete.
    Truncated,
    /// Bytes remain after one complete object.
    TrailingBytes,
    /// A CBOR major type does not match the fixed schema.
    UnexpectedType,
    /// A map key is missing, duplicated, unknown, or reordered.
    UnexpectedKey,
    /// A map or action has the wrong fixed shape.
    InvalidMap,
    /// A value uses an alternate deterministic-CBOR representation.
    NonCanonical,
    /// The schema identifier is unknown to this crate.
    UnsupportedSchema,
    /// The input names a withdrawn schema that must not be reinterpreted.
    WithdrawnSchema,
    /// The cryptographic profile is unknown for this object.
    UnsupportedProfile,
    /// An integer cannot be represented by the target type.
    IntegerRange,
    /// A field uses a reserved all-zero value.
    ZeroValue,
    /// Explicit predecessor/successor generations are not exact-next.
    GenerationMismatch,
    /// A declared byte string violates a fixed field bound.
    FieldLimit,
    /// Identity cryptography, role separation, predecessor, or policy validation failed.
    IdentityRejected,
    /// Derived history generation or manifest hash did not match the wire commitment.
    HistoryMismatch,
}

impl IdentityWireErrorCode {
    const fn label(self) -> &'static str {
        match self {
            Self::InvalidLimits => "E_LIMITS_INVALID",
            Self::ObjectLimit => "E_OBJECT_LIMIT",
            Self::ItemLimit => "E_ITEM_LIMIT",
            Self::DepthLimit => "E_DEPTH_LIMIT",
            Self::TransitionLimit => "E_TRANSITION_LIMIT",
            Self::Truncated => "E_TRUNCATED",
            Self::TrailingBytes => "E_TRAILING_BYTES",
            Self::UnexpectedType => "E_UNEXPECTED_TYPE",
            Self::UnexpectedKey => "E_UNEXPECTED_KEY",
            Self::InvalidMap => "E_INVALID_MAP",
            Self::NonCanonical => "E_NONCANONICAL",
            Self::UnsupportedSchema => "E_SCHEMA_UNSUPPORTED",
            Self::WithdrawnSchema => "E_SCHEMA_WITHDRAWN",
            Self::UnsupportedProfile => "E_PROFILE_UNSUPPORTED",
            Self::IntegerRange => "E_INTEGER_RANGE",
            Self::ZeroValue => "E_ZERO_VALUE",
            Self::GenerationMismatch => "E_GENERATION_MISMATCH",
            Self::FieldLimit => "E_FIELD_LIMIT",
            Self::IdentityRejected => "E_IDENTITY_REJECTED",
            Self::HistoryMismatch => "E_HISTORY_MISMATCH",
        }
    }
}

/// A redacted error containing only a stable category.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IdentityWireError {
    code: IdentityWireErrorCode,
}

impl IdentityWireError {
    const fn new(code: IdentityWireErrorCode) -> Self {
        Self { code }
    }

    /// Returns the stable machine-readable category.
    #[must_use]
    pub const fn code(self) -> IdentityWireErrorCode {
        self.code
    }
}

impl Display for IdentityWireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "secure identity wire: {}", self.code.label())
    }
}

impl Error for IdentityWireError {}

/// An authenticated role-separated credential paired with its exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalDeviceRoleCredentialV1 {
    credential: DeviceCredential,
    bytes: Vec<u8>,
}

impl CanonicalDeviceRoleCredentialV1 {
    /// Returns the authenticated device credential.
    #[must_use]
    pub const fn credential(&self) -> &DeviceCredential {
        &self.credential
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing its canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalDeviceRoleCredentialV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalDeviceRoleCredentialV1")
            .field("credential", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// An authenticated generation-one manifest paired with exact canonical genesis bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalIdentityGenesisV1 {
    manifest: DeviceManifest,
    bytes: Vec<u8>,
}

impl CanonicalIdentityGenesisV1 {
    /// Returns the verified generation-one manifest.
    #[must_use]
    pub const fn manifest(&self) -> &DeviceManifest {
        &self.manifest
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing its canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalIdentityGenesisV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalIdentityGenesisV1")
            .field("manifest", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish()
    }
}

/// One authenticated exact-next transition and its derived successor manifest.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalDeviceTransitionV2 {
    predecessor_generation: u64,
    transition: DeviceTransition,
    successor_manifest: DeviceManifest,
    bytes: Vec<u8>,
}

impl CanonicalDeviceTransitionV2 {
    /// Returns the explicit predecessor generation authenticated by the shape.
    #[must_use]
    pub const fn predecessor_generation(&self) -> u64 {
        self.predecessor_generation
    }

    /// Returns the authenticated transition.
    #[must_use]
    pub const fn transition(&self) -> &DeviceTransition {
        &self.transition
    }

    /// Returns the manifest derived by applying the transition.
    #[must_use]
    pub const fn successor_manifest(&self) -> &DeviceManifest {
        &self.successor_manifest
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing its canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalDeviceTransitionV2 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalDeviceTransitionV2")
            .field("transition", &"[redacted]")
            .field("successor_manifest", &"[redacted]")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// A fully replayed genesis-to-current history paired with exact canonical bytes.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalIdentityHistoryV1 {
    genesis_manifest: DeviceManifest,
    transitions: Vec<DeviceTransition>,
    current_manifest: DeviceManifest,
    bytes: Vec<u8>,
}

impl CanonicalIdentityHistoryV1 {
    /// Returns the verified generation-one manifest.
    #[must_use]
    pub const fn genesis_manifest(&self) -> &DeviceManifest {
        &self.genesis_manifest
    }

    /// Returns the ordered authenticated transition history.
    #[must_use]
    pub fn transitions(&self) -> &[DeviceTransition] {
        &self.transitions
    }

    /// Returns the current manifest derived by replaying the full history.
    #[must_use]
    pub const fn current_manifest(&self) -> &DeviceManifest {
        &self.current_manifest
    }

    /// Borrows the exact deterministic-CBOR bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the wrapper without changing its canonical bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

impl fmt::Debug for CanonicalIdentityHistoryV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CanonicalIdentityHistoryV1")
            .field("identity", &"[redacted]")
            .field("transition_count", &self.transitions.len())
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Encodes one already-authenticated role-separated device credential.
///
/// # Errors
///
/// Rejects a zero device identifier or a credential that fails proof/key validation.
pub fn encode_device_role_credential_v1(
    credential: &DeviceCredential,
) -> Result<CanonicalDeviceRoleCredentialV1, IdentityWireError> {
    validate_credential(credential)?;
    let mut bytes = Vec::with_capacity(MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1);
    encode_credential_map(credential, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1)?;
    Ok(CanonicalDeviceRoleCredentialV1 {
        credential: credential.clone(),
        bytes,
    })
}

/// Strictly decodes and authenticates one canonical schema-15 credential.
///
/// # Errors
///
/// Rejects malformed, noncanonical, withdrawn, excessive, or unauthenticated input.
pub fn decode_canonical_device_role_credential_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalDeviceRoleCredentialV1, IdentityWireError> {
    reject_withdrawn_prefix(bytes, limits)?;
    ensure_input_bound(bytes, limits, MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1)?;
    ensure_top_schema(bytes, limits, 9, DEVICE_ROLE_CREDENTIAL_SCHEMA_ID_V1)?;
    validate_structural_bounds(bytes, limits)?;
    let mut decoder = Decoder::new(bytes, limits);
    let credential = decode_credential_map(&mut decoder, 1)?;
    decoder.finish()?;
    let canonical = encode_device_role_credential_v1(&credential)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes one verified generation-one identity genesis.
///
/// # Errors
///
/// Rejects any manifest other than the exact authenticated genesis state.
pub fn encode_identity_genesis_v1(
    manifest: &DeviceManifest,
) -> Result<CanonicalIdentityGenesisV1, IdentityWireError> {
    let manifest = validate_genesis(manifest)?;
    let mut bytes = Vec::with_capacity(MAX_IDENTITY_GENESIS_BYTES_V1);
    encode_genesis_map(&manifest, &mut bytes)?;
    ensure_encoded_bound(&bytes, MAX_IDENTITY_GENESIS_BYTES_V1)?;
    Ok(CanonicalIdentityGenesisV1 { manifest, bytes })
}

/// Strictly decodes and authenticates one canonical schema-16 genesis.
///
/// # Errors
///
/// Rejects malformed, noncanonical, withdrawn, excessive, or unauthenticated input.
pub fn decode_canonical_identity_genesis_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalIdentityGenesisV1, IdentityWireError> {
    reject_withdrawn_prefix(bytes, limits)?;
    ensure_input_bound(bytes, limits, MAX_IDENTITY_GENESIS_BYTES_V1)?;
    ensure_top_schema(bytes, limits, 7, IDENTITY_GENESIS_SCHEMA_ID_V1)?;
    validate_structural_bounds(bytes, limits)?;
    let mut decoder = Decoder::new(bytes, limits);
    let manifest = decode_genesis_map(&mut decoder, 1)?;
    decoder.finish()?;
    let canonical = encode_identity_genesis_v1(&manifest)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

/// Encodes and applies one exact-next schema-17 transition.
///
/// # Errors
///
/// Rejects generation gaps, forks, bad signatures, invalid policy, or excessive output.
pub fn encode_device_transition_v2(
    predecessor: &DeviceManifest,
    transition: &DeviceTransition,
) -> Result<CanonicalDeviceTransitionV2, IdentityWireError> {
    let successor_manifest = validate_and_apply_transition(predecessor, transition)?;
    let predecessor_generation = predecessor.generation();
    let mut bytes = Vec::with_capacity(MAX_DEVICE_TRANSITION_BYTES_V2);
    encode_transition_map(predecessor_generation, transition, &mut bytes)?;
    ensure_encoded_bound(&bytes, MAX_DEVICE_TRANSITION_BYTES_V2)?;
    Ok(CanonicalDeviceTransitionV2 {
        predecessor_generation,
        transition: transition.clone(),
        successor_manifest,
        bytes,
    })
}

/// Strictly decodes, authenticates, and applies one canonical schema-17 transition.
///
/// # Errors
///
/// Rejects malformed, noncanonical, withdrawn, excessive, forked, or invalid input.
pub fn decode_canonical_device_transition_v2(
    bytes: &[u8],
    predecessor: &DeviceManifest,
    limits: DecodeLimits,
) -> Result<CanonicalDeviceTransitionV2, IdentityWireError> {
    reject_withdrawn_prefix(bytes, limits)?;
    ensure_input_bound(bytes, limits, MAX_DEVICE_TRANSITION_BYTES_V2)?;
    ensure_top_schema(bytes, limits, 9, DEVICE_TRANSITION_SCHEMA_ID_V2)?;
    validate_structural_bounds(bytes, limits)?;
    let mut decoder = Decoder::new(bytes, limits);
    let (predecessor_generation, transition, successor_manifest) =
        decode_transition_map(&mut decoder, 1, predecessor)?;
    decoder.finish()?;
    let canonical = encode_device_transition_v2(predecessor, &transition)?;
    if canonical.predecessor_generation != predecessor_generation {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    debug_assert_eq!(canonical.successor_manifest, successor_manifest);
    Ok(canonical)
}

/// Encodes a bounded genesis-to-current history after replaying every transition.
///
/// # Errors
///
/// Rejects invalid genesis, more than 255 transitions, any invalid transition,
/// or output beyond 128 KiB.
pub fn encode_identity_history_v1(
    genesis: &DeviceManifest,
    transitions: &[DeviceTransition],
) -> Result<CanonicalIdentityHistoryV1, IdentityWireError> {
    if transitions.len() > MAX_IDENTITY_HISTORY_TRANSITIONS_V1 {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    let genesis_manifest = validate_genesis(genesis)?;
    let mut current_manifest = genesis_manifest.clone();
    for transition in transitions {
        current_manifest = validate_and_apply_transition(&current_manifest, transition)?;
    }

    let mut bytes = Vec::new();
    encode_map_len(6, &mut bytes);
    encode_key_value_unsigned(0, u64::from(IDENTITY_HISTORY_SCHEMA_ID_V1), &mut bytes);
    encode_key_value_unsigned(1, u64::from(ED25519_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_genesis_map(&genesis_manifest, &mut bytes)?;
    encode_unsigned(3, &mut bytes);
    encode_array_len(transitions.len(), &mut bytes);
    let mut predecessor = genesis_manifest.clone();
    for transition in transitions {
        encode_transition_map(predecessor.generation(), transition, &mut bytes)?;
        predecessor = validate_and_apply_transition(&predecessor, transition)?;
    }
    encode_key_value_unsigned(4, current_manifest.generation(), &mut bytes);
    encode_unsigned(5, &mut bytes);
    let current_manifest_hash = current_manifest.manifest_hash().to_bytes();
    reject_zero(&current_manifest_hash)?;
    encode_bytes(&current_manifest_hash, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_IDENTITY_HISTORY_BYTES_V1)?;
    Ok(CanonicalIdentityHistoryV1 {
        genesis_manifest,
        transitions: transitions.to_vec(),
        current_manifest,
        bytes,
    })
}

/// Strictly decodes and replays one canonical schema-18 identity history.
///
/// # Errors
///
/// Rejects malformed, noncanonical, excessive, forked, unauthenticated, or
/// incorrectly committed history before returning authority-bearing state.
pub fn decode_canonical_identity_history_v1(
    bytes: &[u8],
    limits: DecodeLimits,
) -> Result<CanonicalIdentityHistoryV1, IdentityWireError> {
    reject_withdrawn_prefix(bytes, limits)?;
    ensure_input_bound(bytes, limits, MAX_IDENTITY_HISTORY_BYTES_V1)?;
    ensure_top_schema(bytes, limits, 6, IDENTITY_HISTORY_SCHEMA_ID_V1)?;
    validate_structural_bounds(bytes, limits)?;
    let mut decoder = Decoder::new(bytes, limits);
    let entries = decoder.map_len(1)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, IDENTITY_HISTORY_SCHEMA_ID_V1)?;
    if entries != 6 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(1)?;
    decode_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    let genesis_manifest = decode_genesis_map(&mut decoder, 2)?;
    decoder.exact_key(3)?;
    let transition_count = decoder.array_len(2)?;
    if transition_count > limits.max_transitions
        || transition_count > MAX_IDENTITY_HISTORY_TRANSITIONS_V1
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    let mut transitions = Vec::with_capacity(transition_count);
    let mut current_manifest = genesis_manifest.clone();
    for _ in 0..transition_count {
        let (_, transition, successor) = decode_transition_map(&mut decoder, 3, &current_manifest)?;
        transitions.push(transition);
        current_manifest = successor;
    }
    decoder.exact_key(4)?;
    let committed_generation = decoder.unsigned()?;
    decoder.exact_key(5)?;
    let committed_hash = decoder.fixed_bytes::<32>()?;
    reject_zero(&committed_hash)?;
    decoder.finish()?;
    if committed_generation != current_manifest.generation()
        || committed_hash != current_manifest.manifest_hash().to_bytes()
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::HistoryMismatch,
        ));
    }
    let canonical = encode_identity_history_v1(&genesis_manifest, &transitions)?;
    require_exact_bytes(canonical.as_bytes(), bytes)?;
    Ok(canonical)
}

fn validate_credential(credential: &DeviceCredential) -> Result<(), IdentityWireError> {
    reject_zero(&credential.device_id().to_bytes())?;
    let keys = credential.keys();
    let reconstructed_keys = DevicePublicKeys::from_bytes(
        keys.authorization_ed25519(),
        keys.olm_curve25519(),
        keys.olm_ed25519(),
        keys.mls_ed25519(),
        keys.route_prekey_x25519(),
    )
    .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    DeviceCredential::from_signed_parts(
        credential.device_id(),
        reconstructed_keys,
        credential.proof_of_possession(),
    )
    .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    Ok(())
}

fn validate_genesis(manifest: &DeviceManifest) -> Result<DeviceManifest, IdentityWireError> {
    if manifest.generation() != 1
        || manifest.predecessor().is_some()
        || manifest.devices().len() != 1
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    reject_zero(&manifest.identity_root().to_bytes())?;
    reject_zero(&manifest.recovery_authority().to_bytes())?;
    reject_zero(&manifest.genesis_device().to_bytes())?;
    let record = manifest
        .device(manifest.genesis_device())
        .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    if record.is_revoked() || !record.is_recovery_capable() {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::IdentityRejected,
        ));
    }
    validate_credential(record.credential())?;
    let reconstructed = DeviceManifest::from_genesis_parts(
        manifest.identity_root(),
        manifest.recovery_authority(),
        record.credential().clone(),
        manifest.genesis_signature(),
    )
    .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    if reconstructed != *manifest {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::IdentityRejected,
        ));
    }
    Ok(reconstructed)
}

fn validate_and_apply_transition(
    predecessor: &DeviceManifest,
    transition: &DeviceTransition,
) -> Result<DeviceManifest, IdentityWireError> {
    let successor_generation = predecessor
        .generation()
        .checked_add(1)
        .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::GenerationMismatch))?;
    if transition.generation() != successor_generation {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    if transition.predecessor() != predecessor.manifest_hash() {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::HistoryMismatch,
        ));
    }
    reject_zero(&transition.identity_root().to_bytes())?;
    reject_zero(&transition.predecessor().to_bytes())?;
    reject_zero(&transition.authorizing_device().to_bytes())?;
    match transition.action() {
        TransitionAction::Enroll(credential) => validate_credential(credential)?,
        TransitionAction::Revoke(device_id)
        | TransitionAction::SetRecoveryCapable { device_id, .. } => {
            reject_zero(&device_id.to_bytes())?;
        }
    }
    apply_transition(predecessor, transition)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))
}

fn encode_credential_map(credential: &DeviceCredential, output: &mut Vec<u8>) {
    encode_map_len(9, output);
    encode_key_value_unsigned(0, u64::from(DEVICE_ROLE_CREDENTIAL_SCHEMA_ID_V1), output);
    encode_key_value_unsigned(1, u64::from(ED25519_PROFILE_ID_V1), output);
    encode_unsigned(2, output);
    encode_bytes(&credential.device_id().to_bytes(), output);
    let keys = credential.keys();
    for (key, value) in [
        (3, keys.authorization_ed25519()),
        (4, keys.olm_curve25519()),
        (5, keys.olm_ed25519()),
        (6, keys.mls_ed25519()),
        (7, keys.route_prekey_x25519()),
    ] {
        encode_unsigned(key, output);
        encode_bytes(&value, output);
    }
    encode_unsigned(8, output);
    encode_bytes(&credential.proof_of_possession(), output);
}

fn encode_genesis_map(
    manifest: &DeviceManifest,
    output: &mut Vec<u8>,
) -> Result<(), IdentityWireError> {
    let first = manifest
        .device(manifest.genesis_device())
        .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    encode_map_len(7, output);
    encode_key_value_unsigned(0, u64::from(IDENTITY_GENESIS_SCHEMA_ID_V1), output);
    encode_key_value_unsigned(1, u64::from(ED25519_PROFILE_ID_V1), output);
    encode_unsigned(2, output);
    encode_bytes(&manifest.identity_root().to_bytes(), output);
    encode_unsigned(3, output);
    encode_bytes(&manifest.recovery_authority().to_bytes(), output);
    encode_key_value_unsigned(4, 1, output);
    encode_unsigned(5, output);
    encode_credential_map(first.credential(), output);
    encode_unsigned(6, output);
    encode_bytes(&manifest.genesis_signature(), output);
    Ok(())
}

fn encode_transition_map(
    predecessor_generation: u64,
    transition: &DeviceTransition,
    output: &mut Vec<u8>,
) -> Result<(), IdentityWireError> {
    if predecessor_generation == 0
        || transition.generation()
            != predecessor_generation
                .checked_add(1)
                .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::GenerationMismatch))?
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    encode_map_len(9, output);
    encode_key_value_unsigned(0, u64::from(DEVICE_TRANSITION_SCHEMA_ID_V2), output);
    encode_key_value_unsigned(1, u64::from(ED25519_PROFILE_ID_V1), output);
    encode_unsigned(2, output);
    encode_bytes(&transition.identity_root().to_bytes(), output);
    encode_key_value_unsigned(3, predecessor_generation, output);
    encode_unsigned(4, output);
    encode_bytes(&transition.predecessor().to_bytes(), output);
    encode_key_value_unsigned(5, transition.generation(), output);
    encode_unsigned(6, output);
    encode_bytes(&transition.authorizing_device().to_bytes(), output);
    encode_unsigned(7, output);
    encode_action_map(transition.action(), output);
    encode_unsigned(8, output);
    encode_bytes(&transition.signature(), output);
    Ok(())
}

fn encode_action_map(action: &TransitionAction, output: &mut Vec<u8>) {
    match action {
        TransitionAction::Enroll(credential) => {
            encode_map_len(2, output);
            encode_key_value_unsigned(0, 1, output);
            encode_unsigned(1, output);
            encode_credential_map(credential, output);
        }
        TransitionAction::Revoke(device_id) => {
            encode_map_len(2, output);
            encode_key_value_unsigned(0, 2, output);
            encode_unsigned(1, output);
            encode_bytes(&device_id.to_bytes(), output);
        }
        TransitionAction::SetRecoveryCapable { device_id, capable } => {
            encode_map_len(3, output);
            encode_key_value_unsigned(0, 3, output);
            encode_unsigned(1, output);
            encode_bytes(&device_id.to_bytes(), output);
            encode_key_value_unsigned(2, u64::from(*capable), output);
        }
    }
}

fn decode_credential_map(
    decoder: &mut Decoder<'_>,
    depth: usize,
) -> Result<DeviceCredential, IdentityWireError> {
    let entries = decoder.map_len(depth)?;
    decoder.exact_key(0)?;
    decode_schema(decoder, DEVICE_ROLE_CREDENTIAL_SCHEMA_ID_V1)?;
    if entries != 9 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(1)?;
    decode_profile(decoder)?;
    decoder.exact_key(2)?;
    let device_id_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&device_id_bytes)?;
    decoder.exact_key(3)?;
    let authorization = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(4)?;
    let olm_curve = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(5)?;
    let olm_ed = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(6)?;
    let mls_ed = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(7)?;
    let route = decoder.fixed_bytes::<32>()?;
    decoder.exact_key(8)?;
    let proof = decoder.fixed_bytes::<64>()?;
    let keys = DevicePublicKeys::from_bytes(authorization, olm_curve, olm_ed, mls_ed, route)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    DeviceCredential::from_signed_parts(DeviceId::from_bytes(device_id_bytes), keys, proof)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))
}

fn decode_genesis_map(
    decoder: &mut Decoder<'_>,
    depth: usize,
) -> Result<DeviceManifest, IdentityWireError> {
    let entries = decoder.map_len(depth)?;
    decoder.exact_key(0)?;
    decode_schema(decoder, IDENTITY_GENESIS_SCHEMA_ID_V1)?;
    if entries != 7 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(1)?;
    decode_profile(decoder)?;
    decoder.exact_key(2)?;
    let root_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&root_bytes)?;
    let identity_root = IdentityRoot::from_bytes(root_bytes)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    decoder.exact_key(3)?;
    let recovery_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&recovery_bytes)?;
    let recovery_authority = RecoveryAuthority::from_bytes(recovery_bytes)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    decoder.exact_key(4)?;
    if decoder.unsigned()? != 1 {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    decoder.exact_key(5)?;
    let first_device = decode_credential_map(decoder, depth + 1)?;
    decoder.exact_key(6)?;
    let genesis_signature = decoder.fixed_bytes::<64>()?;
    DeviceManifest::from_genesis_parts(
        identity_root,
        recovery_authority,
        first_device,
        genesis_signature,
    )
    .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))
}

fn decode_transition_map(
    decoder: &mut Decoder<'_>,
    depth: usize,
    predecessor: &DeviceManifest,
) -> Result<(u64, DeviceTransition, DeviceManifest), IdentityWireError> {
    let entries = decoder.map_len(depth)?;
    decoder.exact_key(0)?;
    decode_schema(decoder, DEVICE_TRANSITION_SCHEMA_ID_V2)?;
    if entries != 9 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(1)?;
    decode_profile(decoder)?;
    decoder.exact_key(2)?;
    let identity_root_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&identity_root_bytes)?;
    let identity_root = IdentityRoot::from_bytes(identity_root_bytes)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    decoder.exact_key(3)?;
    let predecessor_generation = decoder.unsigned()?;
    if predecessor_generation == 0 || predecessor_generation != predecessor.generation() {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    decoder.exact_key(4)?;
    let predecessor_hash_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&predecessor_hash_bytes)?;
    let predecessor_hash = ManifestHash::from_bytes(predecessor_hash_bytes);
    decoder.exact_key(5)?;
    let successor_generation = decoder.unsigned()?;
    if successor_generation
        != predecessor_generation
            .checked_add(1)
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::GenerationMismatch))?
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    decoder.exact_key(6)?;
    let authorizing_device_bytes = decoder.fixed_bytes::<32>()?;
    reject_zero(&authorizing_device_bytes)?;
    let authorizing_device = DeviceId::from_bytes(authorizing_device_bytes);
    decoder.exact_key(7)?;
    let action = decode_action_map(decoder, depth + 1)?;
    decoder.exact_key(8)?;
    let signature = decoder.fixed_bytes::<64>()?;
    let transition = DeviceTransition::from_signed_parts(
        identity_root,
        successor_generation,
        predecessor_hash,
        authorizing_device,
        action,
        signature,
    );
    if predecessor_hash != predecessor.manifest_hash() {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::HistoryMismatch,
        ));
    }
    let successor = validate_and_apply_transition(predecessor, &transition)?;
    Ok((predecessor_generation, transition, successor))
}

fn decode_action_map(
    decoder: &mut Decoder<'_>,
    depth: usize,
) -> Result<TransitionAction, IdentityWireError> {
    let entries = decoder.map_len(depth)?;
    if entries != 2 && entries != 3 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(0)?;
    let action = decoder.unsigned()?;
    decoder.exact_key(1)?;
    match action {
        1 if entries == 2 => Ok(TransitionAction::Enroll(Box::new(decode_credential_map(
            decoder,
            depth + 1,
        )?))),
        2 if entries == 2 => {
            let target = decoder.fixed_bytes::<32>()?;
            reject_zero(&target)?;
            Ok(TransitionAction::Revoke(DeviceId::from_bytes(target)))
        }
        3 if entries == 3 => {
            let target = decoder.fixed_bytes::<32>()?;
            reject_zero(&target)?;
            decoder.exact_key(2)?;
            let capable = match decoder.unsigned()? {
                0 => false,
                1 => true,
                _ => return Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical)),
            };
            Ok(TransitionAction::SetRecoveryCapable {
                device_id: DeviceId::from_bytes(target),
                capable,
            })
        }
        _ => Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap)),
    }
}

fn decode_schema(decoder: &mut Decoder<'_>, expected: u16) -> Result<(), IdentityWireError> {
    let schema = decoder.unsigned()?;
    if schema == u64::from(expected) {
        return Ok(());
    }
    if matches!(
        schema,
        WITHDRAWN_DEVICE_CREDENTIAL_SCHEMA_ID_V1 | WITHDRAWN_DEVICE_TRANSITION_SCHEMA_ID_V1
    ) {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::WithdrawnSchema,
        ));
    }
    Err(IdentityWireError::new(
        IdentityWireErrorCode::UnsupportedSchema,
    ))
}

fn decode_profile(decoder: &mut Decoder<'_>) -> Result<(), IdentityWireError> {
    if decoder.unsigned()? == u64::from(ED25519_PROFILE_ID_V1) {
        Ok(())
    } else {
        Err(IdentityWireError::new(
            IdentityWireErrorCode::UnsupportedProfile,
        ))
    }
}

fn reject_zero<const N: usize>(bytes: &[u8; N]) -> Result<(), IdentityWireError> {
    if bytes.iter().all(|byte| *byte == 0) {
        Err(IdentityWireError::new(IdentityWireErrorCode::ZeroValue))
    } else {
        Ok(())
    }
}

fn reject_withdrawn_prefix(bytes: &[u8], limits: DecodeLimits) -> Result<(), IdentityWireError> {
    if bytes.is_empty()
        || bytes.len() > limits.max_object_bytes
        || bytes.len() > MAX_IDENTITY_HISTORY_BYTES_V1
    {
        return Err(IdentityWireError::new(IdentityWireErrorCode::ObjectLimit));
    }
    let mut decoder = Decoder::new(bytes, limits);
    let _entries = decoder.map_len(1)?;
    decoder.exact_key(0)?;
    let schema = decoder.unsigned()?;
    if matches!(
        schema,
        WITHDRAWN_DEVICE_CREDENTIAL_SCHEMA_ID_V1 | WITHDRAWN_DEVICE_TRANSITION_SCHEMA_ID_V1
    ) {
        if bytes.len() > WITHDRAWN_SCHEMA_MAX_BYTES_V1 {
            Err(IdentityWireError::new(IdentityWireErrorCode::ObjectLimit))
        } else {
            Err(IdentityWireError::new(
                IdentityWireErrorCode::WithdrawnSchema,
            ))
        }
    } else {
        Ok(())
    }
}

fn validate_structural_bounds(bytes: &[u8], limits: DecodeLimits) -> Result<(), IdentityWireError> {
    let mut decoder = Decoder::new(bytes, limits);
    decoder.skip_item(1)?;
    decoder.finish()
}

fn ensure_top_schema(
    bytes: &[u8],
    limits: DecodeLimits,
    expected_entries: usize,
    expected_schema: u16,
) -> Result<(), IdentityWireError> {
    let mut decoder = Decoder::new(bytes, limits);
    let entries = decoder.map_len(1)?;
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, expected_schema)?;
    if entries == expected_entries {
        Ok(())
    } else {
        Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap))
    }
}

fn ensure_input_bound(
    bytes: &[u8],
    limits: DecodeLimits,
    schema_max: usize,
) -> Result<(), IdentityWireError> {
    if bytes.is_empty() || bytes.len() > limits.max_object_bytes || bytes.len() > schema_max {
        Err(IdentityWireError::new(IdentityWireErrorCode::ObjectLimit))
    } else {
        Ok(())
    }
}

fn ensure_encoded_bound(bytes: &[u8], schema_max: usize) -> Result<(), IdentityWireError> {
    if bytes.is_empty() || bytes.len() > schema_max {
        Err(IdentityWireError::new(IdentityWireErrorCode::ObjectLimit))
    } else {
        Ok(())
    }
}

fn require_exact_bytes(canonical: &[u8], supplied: &[u8]) -> Result<(), IdentityWireError> {
    if canonical == supplied {
        Ok(())
    } else {
        Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
    }
}

fn encode_key_value_unsigned(key: u64, value: u64, output: &mut Vec<u8>) {
    encode_unsigned(key, output);
    encode_unsigned(value, output);
}

fn encode_map_len(entries: usize, output: &mut Vec<u8>) {
    encode_head(5, entries as u64, output);
}

fn encode_array_len(entries: usize, output: &mut Vec<u8>) {
    encode_head(4, entries as u64, output);
}

fn encode_unsigned(value: u64, output: &mut Vec<u8>) {
    encode_head(0, value, output);
}

fn encode_bytes(value: &[u8], output: &mut Vec<u8>) {
    encode_head(2, value.len() as u64, output);
    output.extend_from_slice(value);
}

fn encode_head(major: u8, value: u64, output: &mut Vec<u8>) {
    let prefix = major << 5;
    let bytes = value.to_be_bytes();
    match value {
        0..=23 => output.push(prefix | bytes[7]),
        24..=0xff => {
            output.push(prefix | 0x18);
            output.push(bytes[7]);
        }
        0x100..=0xffff => {
            output.push(prefix | 0x19);
            output.extend_from_slice(&bytes[6..]);
        }
        0x1_0000..=0xffff_ffff => {
            output.push(prefix | 0x1a);
            output.extend_from_slice(&bytes[4..]);
        }
        _ => {
            output.push(prefix | 0x1b);
            output.extend_from_slice(&bytes);
        }
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
    limits: DecodeLimits,
    items: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8], limits: DecodeLimits) -> Self {
        Self {
            bytes,
            position: 0,
            limits,
            items: 0,
        }
    }

    fn map_len(&mut self, depth: usize) -> Result<usize, IdentityWireError> {
        self.collection_len(5, depth)
    }

    fn array_len(&mut self, depth: usize) -> Result<usize, IdentityWireError> {
        self.collection_len(4, depth)
    }

    fn collection_len(&mut self, major: u8, depth: usize) -> Result<usize, IdentityWireError> {
        if depth > self.limits.max_depth || depth > HARD_MAX_DEPTH {
            return Err(IdentityWireError::new(IdentityWireErrorCode::DepthLimit));
        }
        usize::try_from(self.value_for_major(major)?)
            .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IntegerRange))
    }

    fn skip_item(&mut self, depth: usize) -> Result<(), IdentityWireError> {
        let major = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::Truncated))?
            >> 5;
        match major {
            0 => {
                let _value = self.unsigned()?;
            }
            2 => {
                let length = usize::try_from(self.value_for_major(2)?)
                    .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IntegerRange))?;
                if length > self.limits.max_object_bytes {
                    return Err(IdentityWireError::new(IdentityWireErrorCode::FieldLimit));
                }
                let _value = self.take_slice(length)?;
            }
            4 => {
                let count = self.array_len(depth)?;
                if count > self.limits.max_items {
                    return Err(IdentityWireError::new(IdentityWireErrorCode::ItemLimit));
                }
                for _ in 0..count {
                    self.skip_item(depth + 1)?;
                }
            }
            5 => {
                let count = self.map_len(depth)?;
                if count > self.limits.max_items {
                    return Err(IdentityWireError::new(IdentityWireErrorCode::ItemLimit));
                }
                let mut previous = None;
                for _ in 0..count {
                    let key = self.unsigned()?;
                    if previous.is_some_and(|previous| key <= previous) {
                        return Err(IdentityWireError::new(IdentityWireErrorCode::UnexpectedKey));
                    }
                    previous = Some(key);
                    self.skip_item(depth + 1)?;
                }
            }
            _ => {
                return Err(IdentityWireError::new(
                    IdentityWireErrorCode::UnexpectedType,
                ));
            }
        }
        Ok(())
    }

    fn exact_key(&mut self, expected: u64) -> Result<(), IdentityWireError> {
        if self.unsigned()? == expected {
            Ok(())
        } else {
            Err(IdentityWireError::new(IdentityWireErrorCode::UnexpectedKey))
        }
    }

    fn unsigned(&mut self) -> Result<u64, IdentityWireError> {
        self.value_for_major(0)
    }

    fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], IdentityWireError> {
        let value = self.byte_string(N)?;
        value
            .try_into()
            .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
    }

    fn byte_string(&mut self, max_bytes: usize) -> Result<&'a [u8], IdentityWireError> {
        let length = usize::try_from(self.value_for_major(2)?)
            .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IntegerRange))?;
        if length > max_bytes {
            return Err(IdentityWireError::new(IdentityWireErrorCode::FieldLimit));
        }
        self.take_slice(length)
    }

    fn value_for_major(&mut self, expected_major: u8) -> Result<u64, IdentityWireError> {
        self.consume_item()?;
        let first = self.take_one()?;
        let major = first >> 5;
        let additional = first & 0x1f;
        if major != expected_major {
            return Err(IdentityWireError::new(
                IdentityWireErrorCode::UnexpectedType,
            ));
        }
        match additional {
            value @ 0..=23 => Ok(u64::from(value)),
            24 => {
                let value = u64::from(self.take_one()?);
                if value < 24 {
                    Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            25 => {
                let value = u64::from(u16::from_be_bytes(self.take_array()?));
                if value <= 0xff {
                    Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            26 => {
                let value = u64::from(u32::from_be_bytes(self.take_array()?));
                if value <= 0xffff {
                    Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            27 => {
                let value = u64::from_be_bytes(self.take_array()?);
                if value <= 0xffff_ffff {
                    Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical))
                } else {
                    Ok(value)
                }
            }
            _ => Err(IdentityWireError::new(IdentityWireErrorCode::NonCanonical)),
        }
    }

    fn consume_item(&mut self) -> Result<(), IdentityWireError> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::ItemLimit))?;
        if self.items > self.limits.max_items || self.items > HARD_MAX_ITEMS {
            return Err(IdentityWireError::new(IdentityWireErrorCode::ItemLimit));
        }
        Ok(())
    }

    fn take_one(&mut self) -> Result<u8, IdentityWireError> {
        let byte = self
            .bytes
            .get(self.position)
            .copied()
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::Truncated))?;
        self.position += 1;
        Ok(byte)
    }

    fn take_slice(&mut self, length: usize) -> Result<&'a [u8], IdentityWireError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::IntegerRange))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::Truncated))?;
        self.position = end;
        Ok(value)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], IdentityWireError> {
        self.take_slice(N)?
            .try_into()
            .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::Truncated))
    }

    fn finish(&self) -> Result<(), IdentityWireError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(IdentityWireError::new(IdentityWireErrorCode::TrailingBytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signer, SigningKey};
    use wobbegong_secure_identity::apply_transition;

    use super::*;

    const CREDENTIAL_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-credential\0";
    const GENESIS_DOMAIN: &[u8] = b"wobbegong.secure-v1.identity-genesis\0";
    const TRANSITION_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-transition\0";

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
        .expect("fixture role keys are valid and separate");
        let proof = signing(authorization_seed)
            .sign(&credential_statement(device_id, &keys))
            .to_bytes();
        DeviceCredential::from_signed_parts(device_id, keys, proof)
            .expect("fixture credential proof verifies")
    }

    fn credential_statement(device_id: DeviceId, keys: &DevicePublicKeys) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CREDENTIAL_DOMAIN);
        bytes.extend_from_slice(&device_id.to_bytes());
        append_keys(&mut bytes, keys);
        bytes
    }

    fn append_keys(bytes: &mut Vec<u8>, keys: &DevicePublicKeys) {
        bytes.extend_from_slice(&keys.authorization_ed25519());
        bytes.extend_from_slice(&keys.olm_curve25519());
        bytes.extend_from_slice(&keys.olm_ed25519());
        bytes.extend_from_slice(&keys.mls_ed25519());
        bytes.extend_from_slice(&keys.route_prekey_x25519());
    }

    fn append_credential(bytes: &mut Vec<u8>, credential: &DeviceCredential) {
        bytes.extend_from_slice(&credential.device_id().to_bytes());
        append_keys(bytes, credential.keys());
        bytes.extend_from_slice(&credential.proof_of_possession());
    }

    fn genesis() -> DeviceManifest {
        let root_signing = signing(1);
        let recovery_signing = signing(2);
        let first = credential(7, 20);
        let mut statement = Vec::new();
        statement.extend_from_slice(GENESIS_DOMAIN);
        statement.extend_from_slice(&recovery_signing.verifying_key().to_bytes());
        append_credential(&mut statement, &first);
        statement.push(1);
        let signature = root_signing.sign(&statement).to_bytes();
        DeviceManifest::from_genesis_parts(
            IdentityRoot::from_bytes(root_signing.verifying_key().to_bytes()).expect("valid root"),
            RecoveryAuthority::from_bytes(recovery_signing.verifying_key().to_bytes())
                .expect("valid recovery authority"),
            first,
            signature,
        )
        .expect("valid fixture genesis")
    }

    fn transition(manifest: &DeviceManifest, action: TransitionAction) -> DeviceTransition {
        let generation = manifest.generation().checked_add(1).expect("fixture bound");
        let predecessor = manifest.manifest_hash();
        let authorizing_device = DeviceId::from_bytes([7; 32]);
        let mut statement = Vec::new();
        statement.extend_from_slice(TRANSITION_DOMAIN);
        statement.extend_from_slice(&manifest.identity_root().to_bytes());
        statement.extend_from_slice(&generation.to_be_bytes());
        statement.extend_from_slice(&predecessor.to_bytes());
        statement.extend_from_slice(&authorizing_device.to_bytes());
        append_action_statement(&mut statement, &action);
        let signature = signing(2).sign(&statement).to_bytes();
        DeviceTransition::from_signed_parts(
            manifest.identity_root(),
            generation,
            predecessor,
            authorizing_device,
            action,
            signature,
        )
    }

    fn append_action_statement(bytes: &mut Vec<u8>, action: &TransitionAction) {
        match action {
            TransitionAction::Enroll(credential) => {
                bytes.push(1);
                append_credential(bytes, credential);
            }
            TransitionAction::Revoke(device_id) => {
                bytes.push(2);
                bytes.extend_from_slice(&device_id.to_bytes());
            }
            TransitionAction::SetRecoveryCapable { device_id, capable } => {
                bytes.push(3);
                bytes.extend_from_slice(&device_id.to_bytes());
                bytes.push(u8::from(*capable));
            }
        }
    }

    #[allow(clippy::needless_pass_by_value)]
    fn error_code<T>(result: Result<T, IdentityWireError>) -> IdentityWireErrorCode {
        match result {
            Ok(_) => panic!("expected bounded identity-wire error"),
            Err(error) => error.code(),
        }
    }

    #[test]
    fn credential_is_exact_bounded_and_round_trips() {
        let credential = credential(7, 20);
        let canonical = encode_device_role_credential_v1(&credential).expect("encodes");
        assert_eq!(
            canonical.as_bytes().len(),
            MAX_DEVICE_ROLE_CREDENTIAL_BYTES_V1
        );
        let decoded = decode_canonical_device_role_credential_v1(
            canonical.as_bytes(),
            DecodeLimits::default(),
        )
        .expect("canonical credential decodes");
        assert_eq!(decoded.credential(), &credential);
        assert_eq!(decoded.as_bytes(), canonical.as_bytes());
        let debug = format!("{decoded:?}");
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("07070707"));
    }

    #[test]
    fn genesis_is_exact_bounded_and_round_trips() {
        let genesis = genesis();
        let canonical = encode_identity_genesis_v1(&genesis).expect("encodes");
        assert_eq!(canonical.as_bytes().len(), MAX_IDENTITY_GENESIS_BYTES_V1);
        let decoded =
            decode_canonical_identity_genesis_v1(canonical.as_bytes(), DecodeLimits::default())
                .expect("canonical genesis decodes");
        assert_eq!(decoded.manifest(), &genesis);
        assert_eq!(decoded.as_bytes(), canonical.as_bytes());
    }

    #[test]
    fn transition_full_action_is_applied_and_round_trips() {
        let genesis = genesis();
        let pending = credential(8, 30);
        let transition = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(pending.clone())),
        );
        let canonical =
            encode_device_transition_v2(&genesis, &transition).expect("valid enrollment encodes");
        assert!(canonical.as_bytes().len() <= MAX_DEVICE_TRANSITION_BYTES_V2);
        assert_eq!(canonical.predecessor_generation(), 1);
        assert_eq!(
            canonical
                .successor_manifest()
                .device(pending.device_id())
                .expect("enrolled record")
                .credential(),
            &pending
        );
        let decoded = decode_canonical_device_transition_v2(
            canonical.as_bytes(),
            &genesis,
            DecodeLimits::default(),
        )
        .expect("canonical transition decodes and applies");
        assert_eq!(decoded.transition(), &transition);
        assert_eq!(decoded.successor_manifest(), canonical.successor_manifest());
    }

    #[test]
    fn history_replays_enroll_recovery_grant_and_revocation() {
        let genesis = genesis();
        let second = credential(8, 30);
        let enroll = transition(&genesis, TransitionAction::Enroll(Box::new(second.clone())));
        let generation_two = apply_transition(&genesis, &enroll).expect("valid enrollment");
        let grant = transition(
            &generation_two,
            TransitionAction::SetRecoveryCapable {
                device_id: second.device_id(),
                capable: true,
            },
        );
        let generation_three = apply_transition(&generation_two, &grant).expect("valid grant");
        let revoke = transition(
            &generation_three,
            TransitionAction::Revoke(DeviceId::from_bytes([7; 32])),
        );
        let transitions = vec![enroll, grant, revoke];
        let canonical =
            encode_identity_history_v1(&genesis, &transitions).expect("history encodes");
        let decoded =
            decode_canonical_identity_history_v1(canonical.as_bytes(), DecodeLimits::default())
                .expect("history authenticates and replays");
        assert_eq!(decoded.transitions(), transitions.as_slice());
        assert_eq!(decoded.current_manifest().generation(), 4);
        assert!(
            decoded
                .current_manifest()
                .device(DeviceId::from_bytes([7; 32]))
                .expect("genesis record retained")
                .is_revoked()
        );
        assert!(
            decoded
                .current_manifest()
                .device(second.device_id())
                .expect("second device retained")
                .is_recovery_capable()
        );
        assert_eq!(decoded.as_bytes(), canonical.as_bytes());
    }

    #[test]
    fn withdrawn_and_unknown_schema_ids_fail_distinctly() {
        let canonical = encode_device_role_credential_v1(&credential(7, 20)).expect("encodes");
        for withdrawn in [4, 5] {
            let mut bytes = canonical.as_bytes().to_vec();
            bytes[2] = withdrawn;
            assert_eq!(
                error_code(decode_canonical_device_role_credential_v1(
                    &bytes,
                    DecodeLimits::default()
                )),
                IdentityWireErrorCode::WithdrawnSchema
            );
        }
        let mut unknown = canonical.as_bytes().to_vec();
        unknown[2] = 6;
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &unknown,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::UnsupportedSchema
        );
    }

    #[test]
    fn exact_maps_reject_indefinite_wrong_duplicate_reordered_and_unknown_keys() {
        let canonical = encode_device_role_credential_v1(&credential(7, 20)).expect("encodes");
        let mut indefinite = canonical.as_bytes().to_vec();
        indefinite[0] = 0xbf;
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &indefinite,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::NonCanonical
        );

        let mut wrong_map = canonical.as_bytes().to_vec();
        wrong_map[0] = 0xa8;
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &wrong_map,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::InvalidMap
        );

        for replacement in [0, 2, 9] {
            let mut altered = canonical.as_bytes().to_vec();
            altered[3] = replacement;
            assert_eq!(
                error_code(decode_canonical_device_role_credential_v1(
                    &altered,
                    DecodeLimits::default()
                )),
                IdentityWireErrorCode::UnexpectedKey
            );
        }
    }

    #[test]
    fn alternate_integer_and_length_encodings_are_not_normalized() {
        let genesis = genesis();
        let transition = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(credential(8, 30))),
        );
        let canonical = encode_device_transition_v2(&genesis, &transition).expect("encodes");

        let mut nonminimal_schema = canonical.as_bytes().to_vec();
        nonminimal_schema.splice(2..3, [0x18, 0x11]);
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &nonminimal_schema,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::NonCanonical
        );

        let mut nonminimal_length = canonical.as_bytes().to_vec();
        nonminimal_length.splice(6..8, [0x59, 0x00, 0x20]);
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &nonminimal_length,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::NonCanonical
        );
    }

    #[test]
    fn zero_role_reuse_and_malformed_device_proof_fail_closed() {
        let canonical = encode_device_role_credential_v1(&credential(7, 20)).expect("encodes");

        let mut zero_device = canonical.as_bytes().to_vec();
        zero_device[8..40].fill(0);
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &zero_device,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::ZeroValue
        );

        let mut zero_role = canonical.as_bytes().to_vec();
        zero_role[43..75].fill(0);
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &zero_role,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::IdentityRejected
        );

        let mut role_reuse = canonical.as_bytes().to_vec();
        let authorization = role_reuse[43..75].to_vec();
        role_reuse[78..110].copy_from_slice(&authorization);
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &role_reuse,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::IdentityRejected
        );

        let mut invalid_proof = canonical.as_bytes().to_vec();
        let final_index = invalid_proof.len() - 1;
        invalid_proof[final_index] ^= 1;
        assert_eq!(
            error_code(decode_canonical_device_role_credential_v1(
                &invalid_proof,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::IdentityRejected
        );
    }

    #[test]
    fn malformed_genesis_and_transition_signatures_fail_closed() {
        let genesis = genesis();
        let canonical_genesis = encode_identity_genesis_v1(&genesis).expect("encodes");
        let mut invalid_genesis = canonical_genesis.as_bytes().to_vec();
        let final_index = invalid_genesis.len() - 1;
        invalid_genesis[final_index] ^= 1;
        assert_eq!(
            error_code(decode_canonical_identity_genesis_v1(
                &invalid_genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::IdentityRejected
        );

        let transition = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(credential(8, 30))),
        );
        let canonical_transition =
            encode_device_transition_v2(&genesis, &transition).expect("encodes");
        let mut invalid_transition = canonical_transition.as_bytes().to_vec();
        let final_index = invalid_transition.len() - 1;
        invalid_transition[final_index] ^= 1;
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &invalid_transition,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::IdentityRejected
        );
    }

    #[test]
    fn predecessor_generation_hash_gap_and_fork_fail_closed() {
        let genesis = genesis();
        let transition = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(credential(8, 30))),
        );
        let canonical = encode_device_transition_v2(&genesis, &transition).expect("encodes");

        let mut wrong_predecessor_generation = canonical.as_bytes().to_vec();
        wrong_predecessor_generation[41] = 2;
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &wrong_predecessor_generation,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::GenerationMismatch
        );

        let mut wrong_predecessor_hash = canonical.as_bytes().to_vec();
        wrong_predecessor_hash[45] ^= 1;
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &wrong_predecessor_hash,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::HistoryMismatch
        );

        let mut skipped_generation = canonical.as_bytes().to_vec();
        skipped_generation[78] = 3;
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &skipped_generation,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::GenerationMismatch
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn limits_overflow_trailing_and_history_commitments_fail_closed() {
        assert_eq!(
            error_code(DecodeLimits::new(
                MAX_IDENTITY_HISTORY_BYTES_V1 + 1,
                HARD_MAX_DEPTH,
                HARD_MAX_ITEMS,
                MAX_IDENTITY_HISTORY_TRANSITIONS_V1
            )),
            IdentityWireErrorCode::InvalidLimits
        );

        let genesis = genesis();
        let transition = transition(
            &genesis,
            TransitionAction::Enroll(Box::new(credential(8, 30))),
        );
        assert_eq!(
            error_code(encode_identity_history_v1(
                &genesis,
                &vec![transition.clone(); MAX_IDENTITY_HISTORY_TRANSITIONS_V1 + 1]
            )),
            IdentityWireErrorCode::TransitionLimit
        );

        let canonical_transition =
            encode_device_transition_v2(&genesis, &transition).expect("encodes");
        let mut trailing = canonical_transition.as_bytes().to_vec();
        trailing.push(0);
        assert_eq!(
            error_code(decode_canonical_device_transition_v2(
                &trailing,
                &genesis,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::TrailingBytes
        );

        let history = encode_identity_history_v1(&genesis, &[transition]).expect("encodes");
        let small_bytes = DecodeLimits::new(
            history.as_bytes().len() - 1,
            HARD_MAX_DEPTH,
            HARD_MAX_ITEMS,
            MAX_IDENTITY_HISTORY_TRANSITIONS_V1,
        )
        .expect("valid smaller limit");
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                history.as_bytes(),
                small_bytes
            )),
            IdentityWireErrorCode::ObjectLimit
        );

        let shallow = DecodeLimits::new(
            MAX_IDENTITY_HISTORY_BYTES_V1,
            1,
            HARD_MAX_ITEMS,
            MAX_IDENTITY_HISTORY_TRANSITIONS_V1,
        )
        .expect("valid shallow limit");
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                history.as_bytes(),
                shallow
            )),
            IdentityWireErrorCode::DepthLimit
        );

        let tiny_items = DecodeLimits::new(
            MAX_IDENTITY_HISTORY_BYTES_V1,
            HARD_MAX_DEPTH,
            2,
            MAX_IDENTITY_HISTORY_TRANSITIONS_V1,
        )
        .expect("valid item limit");
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                history.as_bytes(),
                tiny_items
            )),
            IdentityWireErrorCode::ItemLimit
        );

        let mut invalid_genesis_signature = history.as_bytes().to_vec();
        let signature = genesis.genesis_signature();
        let signature_offset = invalid_genesis_signature
            .windows(signature.len())
            .position(|window| window == signature)
            .expect("history contains the genesis signature");
        invalid_genesis_signature[signature_offset] ^= 1;
        let late_item_limit = DecodeLimits::new(
            MAX_IDENTITY_HISTORY_BYTES_V1,
            HARD_MAX_DEPTH,
            45,
            MAX_IDENTITY_HISTORY_TRANSITIONS_V1,
        )
        .expect("valid item ceiling below the complete history");
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                &invalid_genesis_signature,
                late_item_limit,
            )),
            IdentityWireErrorCode::ItemLimit,
            "the whole structural item bound is enforced before signature work",
        );

        let no_transitions = DecodeLimits::new(
            MAX_IDENTITY_HISTORY_BYTES_V1,
            HARD_MAX_DEPTH,
            HARD_MAX_ITEMS,
            0,
        )
        .expect("zero transitions is a valid caller ceiling");
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                history.as_bytes(),
                no_transitions
            )),
            IdentityWireErrorCode::TransitionLimit
        );

        let mut wrong_hash = history.as_bytes().to_vec();
        let final_index = wrong_hash.len() - 1;
        wrong_hash[final_index] ^= 1;
        assert_eq!(
            error_code(decode_canonical_identity_history_v1(
                &wrong_hash,
                DecodeLimits::default()
            )),
            IdentityWireErrorCode::HistoryMismatch
        );
    }
}
