//! Strict schema-25/26 device-bound identity wire objects.

use core::fmt;

use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceId, DeviceManifest, DeviceTransitionV3, IdentityRoot,
    ManifestHash, apply_device_transition_v3,
};

use super::{
    DecodeLimits, Decoder, IdentityWireError, IdentityWireErrorCode, decode_action_map,
    decode_genesis_map, decode_schema, encode_action_map, encode_array_len, encode_bytes,
    encode_genesis_map, encode_key_value_unsigned, encode_map_len, encode_unsigned,
    ensure_encoded_bound, ensure_input_bound, reject_zero, require_exact_bytes,
    validate_structural_bounds,
};

/// Immutable device-bound transition schema.
pub const DEVICE_TRANSITION_SCHEMA_ID_V3: u16 = 25;
/// Immutable device-bound history schema.
pub const IDENTITY_HISTORY_SCHEMA_ID_V2: u16 = 26;
/// Separate two-proof signing profile; never an alias of profile 4.
pub const DEVICE_BOUND_PROFILE_ID_V1: u16 = 6;
/// Maximum encoded transition, including both signatures.
pub const MAX_DEVICE_TRANSITION_BYTES_V3: usize = 552;
/// Separate history bound; the legacy 128-KiB ceiling is unchanged.
pub const MAX_IDENTITY_HISTORY_BYTES_V2: usize = 144 * 1024;
/// Maximum number of replayed transitions in one complete history.
pub const MAX_IDENTITY_HISTORY_TRANSITIONS_V2: usize = 255;

/// Caller limits that may only lower the new history hard bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(clippy::struct_field_names)] // All fields are maxima, matching legacy DecodeLimits.
pub struct DeviceBoundDecodeLimits {
    max_object_bytes: usize,
    max_depth: usize,
    max_items: usize,
    max_transitions: usize,
}

impl DeviceBoundDecodeLimits {
    /// Builds lower-or-equal limits; zero transitions permits genesis only.
    ///
    /// # Errors
    ///
    /// Returns `InvalidLimits` for zero byte/depth/item bounds or any bound
    /// above this profile's hard maximum.
    pub const fn new(
        bytes: usize,
        depth: usize,
        items: usize,
        transitions: usize,
    ) -> Result<Self, IdentityWireError> {
        if bytes == 0
            || bytes > MAX_IDENTITY_HISTORY_BYTES_V2
            || depth == 0
            || depth > 5
            || items == 0
            || items > 16_384
            || transitions > MAX_IDENTITY_HISTORY_TRANSITIONS_V2
        {
            return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidLimits));
        }
        Ok(Self {
            max_object_bytes: bytes,
            max_depth: depth,
            max_items: items,
            max_transitions: transitions,
        })
    }
}

impl Default for DeviceBoundDecodeLimits {
    fn default() -> Self {
        Self {
            max_object_bytes: MAX_IDENTITY_HISTORY_BYTES_V2,
            max_depth: 5,
            max_items: 16_384,
            max_transitions: 255,
        }
    }
}

// Child modules may configure ancestor-private fields without widening the
// legacy public constructor. Every caller holds already-validated new limits.
fn parent_limits(limits: DeviceBoundDecodeLimits) -> DecodeLimits {
    DecodeLimits {
        max_object_bytes: limits.max_object_bytes,
        max_depth: limits.max_depth,
        max_items: limits.max_items,
        max_transitions: limits.max_transitions,
    }
}

fn decode_bound_profile(dec: &mut Decoder<'_>) -> Result<(), IdentityWireError> {
    if dec.unsigned()? != u64::from(DEVICE_BOUND_PROFILE_ID_V1) {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::UnsupportedProfile,
        ));
    }
    Ok(())
}

/// Exact canonical bytes authenticated against one strong predecessor.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalDeviceTransitionV3 {
    transition: DeviceTransitionV3,
    successor_manifest: DeviceBoundManifestV1,
    bytes: Vec<u8>,
}
impl CanonicalDeviceTransitionV3 {
    /// Returns the verified transition.
    #[must_use]
    pub const fn transition(&self) -> &DeviceTransitionV3 {
        &self.transition
    }
    /// Returns its device-bound successor, not a legacy state conversion.
    #[must_use]
    pub const fn successor_manifest(&self) -> &DeviceBoundManifestV1 {
        &self.successor_manifest
    }
    /// Borrows the exact accepted bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Consumes the wrapper and returns its exact bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
impl fmt::Debug for CanonicalDeviceTransitionV3 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanonicalDeviceTransitionV3")
            .field("transition", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Complete canonical device-bound history, not freshness or migration consent.
#[derive(Clone, Eq, PartialEq)]
pub struct CanonicalIdentityHistoryV2 {
    genesis_manifest: DeviceManifest,
    current_manifest: DeviceBoundManifestV1,
    transitions: Vec<DeviceTransitionV3>,
    bytes: Vec<u8>,
}
impl CanonicalIdentityHistoryV2 {
    /// Returns the exact verified generation-one state.
    #[must_use]
    pub const fn genesis_manifest(&self) -> &DeviceManifest {
        &self.genesis_manifest
    }
    /// Returns state derived exclusively by this history's complete replay.
    #[must_use]
    pub const fn current_manifest(&self) -> &DeviceBoundManifestV1 {
        &self.current_manifest
    }
    /// Borrows the ordered authenticated transitions.
    #[must_use]
    pub fn transitions(&self) -> &[DeviceTransitionV3] {
        &self.transitions
    }
    /// Borrows the exact accepted bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Consumes this wrapper into its exact bytes.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
impl fmt::Debug for CanonicalIdentityHistoryV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanonicalIdentityHistoryV2")
            .field("transition_count", &self.transitions.len())
            .finish_non_exhaustive()
    }
}

// Callers authenticate once before projecting fixed fields; this private helper
// neither verifies nor returns an authority-bearing wrapper.
fn encode_transition(
    predecessor: &DeviceBoundManifestV1,
    t: &DeviceTransitionV3,
    out: &mut Vec<u8>,
) {
    encode_map_len(10, out);
    encode_key_value_unsigned(0, u64::from(DEVICE_TRANSITION_SCHEMA_ID_V3), out);
    encode_key_value_unsigned(1, u64::from(DEVICE_BOUND_PROFILE_ID_V1), out);
    encode_unsigned(2, out);
    encode_bytes(&t.identity_root().to_bytes(), out);
    encode_key_value_unsigned(3, predecessor.manifest().generation(), out);
    encode_unsigned(4, out);
    encode_bytes(&t.predecessor().to_bytes(), out);
    encode_key_value_unsigned(5, t.generation(), out);
    encode_unsigned(6, out);
    encode_bytes(&t.authorizing_device().to_bytes(), out);
    encode_unsigned(7, out);
    encode_action_map(t.action(), out);
    encode_unsigned(8, out);
    encode_bytes(&t.recovery_signature(), out);
    encode_unsigned(9, out);
    encode_bytes(&t.author_signature(), out);
}

/// Authenticates and encodes one transition against a strong predecessor.
///
/// # Errors
///
/// Rejects either invalid proof, stale/forked context or membership-policy failure.
pub fn encode_device_transition_v3(
    predecessor: &DeviceBoundManifestV1,
    t: &DeviceTransitionV3,
) -> Result<CanonicalDeviceTransitionV3, IdentityWireError> {
    let successor = apply_device_transition_v3(predecessor, t)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    let mut bytes = Vec::with_capacity(MAX_DEVICE_TRANSITION_BYTES_V3);
    encode_transition(predecessor, t, &mut bytes);
    ensure_encoded_bound(&bytes, MAX_DEVICE_TRANSITION_BYTES_V3)?;
    Ok(CanonicalDeviceTransitionV3 {
        transition: t.clone(),
        successor_manifest: successor,
        bytes,
    })
}

fn decode_transition(
    dec: &mut Decoder<'_>,
    predecessor: &DeviceBoundManifestV1,
    depth: usize,
) -> Result<(DeviceTransitionV3, DeviceBoundManifestV1), IdentityWireError> {
    let entries = dec.map_len(depth)?;
    if entries != 10 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    dec.exact_key(0)?;
    decode_schema(dec, DEVICE_TRANSITION_SCHEMA_ID_V3)?;
    dec.exact_key(1)?;
    decode_bound_profile(dec)?;
    dec.exact_key(2)?;
    let root = IdentityRoot::from_bytes(dec.fixed_bytes()?)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    dec.exact_key(3)?;
    let pred_gen = dec.unsigned()?;
    if pred_gen != predecessor.manifest().generation() {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::GenerationMismatch,
        ));
    }
    dec.exact_key(4)?;
    let pred = ManifestHash::from_bytes(dec.fixed_bytes()?);
    dec.exact_key(5)?;
    let generation = dec.unsigned()?;
    dec.exact_key(6)?;
    let author = DeviceId::from_bytes(dec.fixed_bytes()?);
    dec.exact_key(7)?;
    let action = decode_action_map(dec, depth + 1)?;
    dec.exact_key(8)?;
    let recovery = dec.fixed_bytes()?;
    dec.exact_key(9)?;
    let author_sig = dec.fixed_bytes()?;
    let t = DeviceTransitionV3::from_signed_parts(
        root, generation, pred, author, action, recovery, author_sig,
    );
    let successor = apply_device_transition_v3(predecessor, &t)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    Ok((t, successor))
}

/// Strictly decodes and authenticates a standalone schema-25 transition.
///
/// # Errors
///
/// Rejects invalid canonical shape, profile, limits, proof or predecessor context.
pub fn decode_canonical_device_transition_v3(
    bytes: &[u8],
    predecessor: &DeviceBoundManifestV1,
    limits: DeviceBoundDecodeLimits,
) -> Result<CanonicalDeviceTransitionV3, IdentityWireError> {
    ensure_input_bound(bytes, parent_limits(limits), MAX_DEVICE_TRANSITION_BYTES_V3)?;
    validate_structural_bounds(bytes, parent_limits(limits))?;
    let mut dec = Decoder::new(bytes, parent_limits(limits));
    let (t, successor) = decode_transition(&mut dec, predecessor, 1)?;
    dec.finish()?;
    let mut canonical = Vec::with_capacity(bytes.len());
    encode_transition(predecessor, &t, &mut canonical);
    require_exact_bytes(&canonical, bytes)?;
    Ok(CanonicalDeviceTransitionV3 {
        transition: t,
        successor_manifest: successor,
        bytes: bytes.to_vec(),
    })
}

/// Verifies and encodes a complete chain starting at exact genesis.
///
/// A strong successor is still not a genesis or a history-reset permit.
///
/// # Errors
///
/// Rejects non-genesis input, excess transitions, invalid proofs/policy or bounds.
pub fn encode_identity_history_v2(
    genesis: &DeviceBoundManifestV1,
    transitions: &[DeviceTransitionV3],
) -> Result<CanonicalIdentityHistoryV2, IdentityWireError> {
    let (bytes, current) = encode_history_bytes(genesis, transitions)?;
    Ok(CanonicalIdentityHistoryV2 {
        genesis_manifest: genesis.manifest().clone(),
        current_manifest: current,
        transitions: transitions.to_vec(),
        bytes,
    })
}

// Share the exact encoder/replay with bounded streaming canonical comparison.
fn encode_history_bytes(
    genesis: &DeviceBoundManifestV1,
    transitions: &[DeviceTransitionV3],
) -> Result<(Vec<u8>, DeviceBoundManifestV1), IdentityWireError> {
    if transitions.len() > MAX_IDENTITY_HISTORY_TRANSITIONS_V2 {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    let mut bytes = Vec::with_capacity(MAX_IDENTITY_HISTORY_BYTES_V2);
    let current = encode_history_chunks(genesis, transitions, |chunk| {
        if bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|len| len > MAX_IDENTITY_HISTORY_BYTES_V2)
        {
            return Err(IdentityWireError::new(IdentityWireErrorCode::ObjectLimit));
        }
        bytes.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok((bytes, current))
}

// A schema-26 header contains a single-device genesis; each schema-25 transition
// is bounded at 552 bytes. One 1024-byte reusable chunk covers either and the
// final tip. No public caller can supply this callback or replace canonical bytes.
fn encode_history_chunks(
    genesis: &DeviceBoundManifestV1,
    transitions: &[DeviceTransitionV3],
    mut consume: impl FnMut(&[u8]) -> Result<(), IdentityWireError>,
) -> Result<DeviceBoundManifestV1, IdentityWireError> {
    if transitions.len() > MAX_IDENTITY_HISTORY_TRANSITIONS_V2 {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    let mut current = DeviceBoundManifestV1::from_genesis(genesis.manifest())
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    let mut bytes = Vec::with_capacity(1024);
    encode_map_len(6, &mut bytes);
    encode_key_value_unsigned(0, u64::from(IDENTITY_HISTORY_SCHEMA_ID_V2), &mut bytes);
    encode_key_value_unsigned(1, u64::from(DEVICE_BOUND_PROFILE_ID_V1), &mut bytes);
    encode_unsigned(2, &mut bytes);
    encode_genesis_map(genesis.manifest(), &mut bytes)?;
    encode_unsigned(3, &mut bytes);
    encode_array_len(transitions.len(), &mut bytes);
    ensure_encoded_bound(&bytes, 1024)?;
    consume(&bytes)?;
    bytes.clear();
    for t in transitions {
        let next = apply_device_transition_v3(&current, t)
            .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
        encode_transition(&current, t, &mut bytes);
        ensure_encoded_bound(&bytes, 1024)?;
        consume(&bytes)?;
        bytes.clear();
        current = next;
    }
    encode_key_value_unsigned(4, current.manifest().generation(), &mut bytes);
    encode_unsigned(5, &mut bytes);
    let current_hash = current.manifest().manifest_hash().to_bytes();
    reject_zero(&current_hash)?;
    encode_bytes(&current_hash, &mut bytes);
    ensure_encoded_bound(&bytes, 1024)?;
    consume(&bytes)?;
    Ok(current)
}

fn require_history_bytes(
    genesis: &DeviceBoundManifestV1,
    transitions: &[DeviceTransitionV3],
    mut supplied: &[u8],
) -> Result<(), IdentityWireError> {
    encode_history_chunks(genesis, transitions, |chunk| {
        let prefix = supplied
            .get(..chunk.len())
            .ok_or_else(|| IdentityWireError::new(IdentityWireErrorCode::NonCanonical))?;
        require_exact_bytes(chunk, prefix)?;
        supplied = &supplied[chunk.len()..];
        Ok(())
    })?;
    require_exact_bytes(&[], supplied)
}

// Run the transition-count bound before genesis proof verification/allocation.
fn preflight_history(bytes: &[u8], limits: DecodeLimits) -> Result<(), IdentityWireError> {
    let mut decoder = Decoder::new(bytes, limits);
    if decoder.map_len(1)? != 6 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    decoder.exact_key(0)?;
    decode_schema(&mut decoder, IDENTITY_HISTORY_SCHEMA_ID_V2)?;
    decoder.exact_key(1)?;
    decode_bound_profile(&mut decoder)?;
    decoder.exact_key(2)?;
    decoder.skip_item(2)?;
    decoder.exact_key(3)?;
    if decoder.array_len(2)? > limits.max_transitions {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    Ok(())
}

/// Strictly decodes a complete schema-26 history and replays both proofs.
///
/// This does not decide contact trust, freshness or migration from old history.
///
/// # Errors
///
/// Rejects noncanonical/bounded-invalid input, legacy/mixed profiles, invalid
/// proofs, noncontiguous history or a mismatched derived generation/hash.
pub fn decode_canonical_identity_history_v2(
    bytes: &[u8],
    limits: DeviceBoundDecodeLimits,
) -> Result<CanonicalIdentityHistoryV2, IdentityWireError> {
    let pl = parent_limits(limits);
    ensure_input_bound(bytes, pl, MAX_IDENTITY_HISTORY_BYTES_V2)?;
    validate_structural_bounds(bytes, pl)?;
    preflight_history(bytes, pl)?;
    let mut dec = Decoder::new(bytes, pl);
    let entries = dec.map_len(1)?;
    if entries != 6 {
        return Err(IdentityWireError::new(IdentityWireErrorCode::InvalidMap));
    }
    dec.exact_key(0)?;
    decode_schema(&mut dec, IDENTITY_HISTORY_SCHEMA_ID_V2)?;
    dec.exact_key(1)?;
    decode_bound_profile(&mut dec)?;
    dec.exact_key(2)?;
    let genesis = decode_genesis_map(&mut dec, 2)?;
    let strong = DeviceBoundManifestV1::from_genesis(&genesis)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    dec.exact_key(3)?;
    let count = dec.array_len(2)?;
    if count > limits.max_transitions {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::TransitionLimit,
        ));
    }
    let mut current = strong;
    let mut transitions = Vec::with_capacity(count);
    for _ in 0..count {
        let (t, next) = decode_transition(&mut dec, &current, 3)?;
        transitions.push(t);
        current = next;
    }
    dec.exact_key(4)?;
    let generation = dec.unsigned()?;
    dec.exact_key(5)?;
    let hash = dec.fixed_bytes::<32>()?;
    reject_zero(&hash)?;
    dec.finish()?;
    if generation != current.manifest().generation()
        || hash != current.manifest().manifest_hash().to_bytes()
    {
        return Err(IdentityWireError::new(
            IdentityWireErrorCode::HistoryMismatch,
        ));
    }
    let strong = DeviceBoundManifestV1::from_genesis(&genesis)
        .map_err(|_| IdentityWireError::new(IdentityWireErrorCode::IdentityRejected))?;
    // Replay and compare every canonical chunk, then drop all comparison scratch
    // and its derived manifest before copying the final exact retained bytes.
    require_history_bytes(&strong, &transitions, bytes)?;
    Ok(CanonicalIdentityHistoryV2 {
        genesis_manifest: genesis,
        current_manifest: current,
        transitions,
        bytes: bytes.to_vec(),
    })
}

#[cfg(test)]
mod backing_tests {
    use super::*;

    #[test]
    fn canonical_replay_uses_bounded_bytes_without_retaining_a_second_history() {
        let text =
            include_str!("../../../docs/schemas/secure-v1/vectors/device-bound-positive-v1.txt");
        for name in ["DB-HISTORY-GENESIS-001", "DB-HISTORY-FULL-001"] {
            let record_line = format!("vector={name}");
            let record = text
                .split("\n\n")
                .find(|record| record.lines().any(|line| line == record_line))
                .unwrap();
            let line = record
                .lines()
                .find_map(|line| line.strip_prefix("segments="))
                .unwrap();
            let hex = line
                .strip_prefix("HEX(")
                .unwrap()
                .strip_suffix(')')
                .unwrap();
            let bytes = hex
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
                .collect::<Vec<_>>();
            let decoded =
                decode_canonical_identity_history_v2(&bytes, DeviceBoundDecodeLimits::default())
                    .unwrap();
            assert_eq!(decoded.bytes.capacity(), bytes.len());
            assert_eq!(decoded.transitions.capacity(), decoded.transitions.len());
            let genesis = DeviceBoundManifestV1::from_genesis(decoded.genesis_manifest()).unwrap();
            let (encoded, current) = encode_history_bytes(&genesis, decoded.transitions()).unwrap();
            assert!(encoded.eq(&bytes));
            assert_eq!(encoded.capacity(), MAX_IDENTITY_HISTORY_BYTES_V2);
            assert_eq!(current, *decoded.current_manifest());
            let mut chunks = Vec::new();
            encode_history_chunks(&genesis, decoded.transitions(), |chunk| {
                assert!(chunk.len() <= 1024);
                chunks.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
            assert!(chunks.eq(&bytes));
            assert!(
                require_history_bytes(&genesis, decoded.transitions(), &bytes[..bytes.len() - 1])
                    .is_err()
            );
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert!(require_history_bytes(&genesis, decoded.transitions(), &trailing).is_err());
            for index in 0..bytes.len() {
                let mut changed = bytes.clone();
                changed[index] ^= 1;
                assert!(require_history_bytes(&genesis, decoded.transitions(), &changed).is_err());
            }
        }
    }
}
