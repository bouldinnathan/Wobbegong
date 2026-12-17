//! Carrier-facing protocol types for Wobbegong.
//!
//! This crate deliberately starts at the ciphertext boundary. It does not
//! implement content encryption and must only receive bytes emitted by a
//! separately reviewed endpoint cryptography implementation. In particular,
//! a carrier adapter must never receive a semantic event, filename, room ID,
//! portable identity, or content key through these interfaces.
//!
//! [`ReplayWindow`] is an in-memory state machine. A deployment must persist
//! and rebuild its accepted and pending admission records under an authenticated
//! path epoch, or rotate/fence that path epoch after restart. In production the
//! pending record must be journaled before the external capability commit and
//! its promotion must be journaled before delivery. Constructing an empty
//! replacement and accepting old traffic is not replay-safe, even if the
//! external capability store retained its claim tombstones.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

/// Current carrier-envelope wire version.
pub const CURRENT_WIRE_VERSION: u16 = 1;
/// Protocol ceiling before any receiver-specific frame policy is applied.
pub const HARD_MAX_CIPHERTEXT_FRAME_BYTES: usize = 64 * 1_024;
/// Protocol ceiling on ciphertext frames in one carrier envelope.
pub const HARD_MAX_ENVELOPE_FRAMES: usize = 256;
/// Protocol ceiling matching the largest currently defined padding class.
pub const HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 64 * 1_024;
/// Hard retained replay-state ceiling for one receiver window.
pub const HARD_MAX_REPLAY_ENTRIES: usize = 1_000_000;
/// Hard retained replay-state ceiling for one authenticated effective peer or
/// operator bucket.
pub const HARD_MAX_REPLAY_ENTRIES_PER_SCOPE: usize = 65_536;
/// Hard limit on capability proof material processed before replay insertion.
pub const HARD_MAX_ADMISSION_PROOF_BYTES: usize = 64 * 1_024;
/// A receiver policy may not retain sender-created replay entries farther in
/// the future than this clock-lead allowance.
pub const HARD_MAX_FUTURE_SKEW_MS: u64 = 5 * 60 * 1_000;

/// A fixed-size, path-scoped opaque identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OpaqueId([u8; 32]);

impl OpaqueId {
    /// Constructs an opaque identifier from cryptographically random bytes.
    ///
    /// This constructor rejects the all-zero sentinel but cannot establish
    /// randomness. Callers must use an operating-system CSPRNG through the
    /// reviewed cryptography layer.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::ZeroOpaqueId`] for the reserved all-zero value.
    pub fn from_random_bytes(bytes: [u8; 32]) -> Result<Self, ProtocolError> {
        if bytes == [0; 32] {
            return Err(ProtocolError::ZeroOpaqueId);
        }
        Ok(Self(bytes))
    }

    /// Returns the opaque bytes for serialization at the carrier boundary.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A carrier scheduling lane. Semantic content kinds are intentionally absent.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Lane {
    /// Handshake, membership, and key-state ciphertext.
    Control,
    /// Encrypted persistent events.
    Event,
    /// Encrypted files and large immutable objects.
    Bulk,
    /// Encrypted signaling for a separately protected real-time session.
    RealtimeSignal,
}

/// Coarse padding selected before a carrier receives an envelope.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaddingClass {
    /// 1 KiB padded envelope target.
    Kibi1,
    /// 4 KiB padded envelope target.
    Kibi4,
    /// 16 KiB padded envelope target.
    Kibi16,
    /// 64 KiB padded envelope target.
    Kibi64,
}

impl PaddingClass {
    /// Returns the padded target in bytes.
    #[must_use]
    pub const fn target_bytes(self) -> usize {
        match self {
            Self::Kibi1 => 1_024,
            Self::Kibi4 => 4_096,
            Self::Kibi16 => 16_384,
            Self::Kibi64 => 65_536,
        }
    }
}

/// Ciphertext emitted by an endpoint content-protection implementation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CiphertextFrame {
    frame_id: OpaqueId,
    crypto_suite: &'static str,
    ciphertext: Vec<u8>,
}

impl CiphertextFrame {
    /// Builds a ciphertext frame.
    ///
    /// `crypto_suite` is a versioned suite identifier selected by the reviewed
    /// endpoint crypto implementation. This API never encrypts plaintext.
    ///
    /// # Errors
    ///
    /// Returns an error when the suite identifier is malformed or the
    /// ciphertext is empty/above the protocol frame ceiling.
    pub fn from_crypto_output(
        frame_id: OpaqueId,
        crypto_suite: &'static str,
        ciphertext: Vec<u8>,
    ) -> Result<Self, ProtocolError> {
        if crypto_suite.is_empty()
            || crypto_suite.len() > 64
            || !crypto_suite.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(ProtocolError::InvalidCryptoSuite);
        }
        if ciphertext.is_empty() {
            return Err(ProtocolError::EmptyCiphertext);
        }
        if ciphertext.len() > HARD_MAX_CIPHERTEXT_FRAME_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        Ok(Self {
            frame_id,
            crypto_suite,
            ciphertext,
        })
    }

    /// Returns the frame's opaque, content-independent identifier.
    #[must_use]
    pub const fn frame_id(&self) -> OpaqueId {
        self.frame_id
    }

    /// Returns the negotiated suite identifier.
    #[must_use]
    pub const fn crypto_suite(&self) -> &'static str {
        self.crypto_suite
    }

    /// Returns ciphertext bytes. No plaintext accessor exists in this crate.
    #[must_use]
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }
}

/// A replay-keyed carrier envelope containing only opaque ciphertext frames.
/// Replay safety additionally requires authenticated admission plus retained
/// [`ReplayWindow`] state or an authenticated path-epoch replacement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpaqueEnvelope {
    /// Version of the carrier-envelope encoding.
    pub wire_version: u16,
    /// Random tag scoped to one path epoch, not a user or room identifier.
    pub path_tag: OpaqueId,
    /// Monotonic epoch changed when path state is replaced.
    pub path_epoch: u64,
    /// Monotonic sequence allocated crash-safely within the path epoch.
    pub sequence: u64,
    /// Sender-declared creation time in Unix milliseconds.
    pub created_at_ms: u64,
    /// Hard envelope expiry in Unix milliseconds.
    pub expires_at_ms: u64,
    /// Coarse carrier scheduling lane.
    pub lane: Lane,
    /// Coarse padding target.
    pub padding: PaddingClass,
    frames: Vec<CiphertextFrame>,
}

impl OpaqueEnvelope {
    /// Constructs an envelope without performing receiver-policy validation.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero epoch/sequence, an empty/oversized frame
    /// list, or aggregate ciphertext above the protocol ceiling.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path_tag: OpaqueId,
        path_epoch: u64,
        sequence: u64,
        created_at_ms: u64,
        expires_at_ms: u64,
        lane: Lane,
        padding: PaddingClass,
        frames: Vec<CiphertextFrame>,
    ) -> Result<Self, ProtocolError> {
        if path_epoch == 0 {
            return Err(ProtocolError::ZeroPathEpoch);
        }
        if sequence == 0 {
            return Err(ProtocolError::ZeroSequence);
        }
        if frames.is_empty() {
            return Err(ProtocolError::EmptyEnvelope);
        }
        if frames.len() > HARD_MAX_ENVELOPE_FRAMES {
            return Err(ProtocolError::TooManyFrames);
        }
        let total = frames.iter().try_fold(0_usize, |total, frame| {
            total.checked_add(frame.ciphertext.len())
        });
        if total.is_none_or(|total| total > HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES) {
            return Err(ProtocolError::EnvelopeTooLarge);
        }
        Ok(Self {
            wire_version: CURRENT_WIRE_VERSION,
            path_tag,
            path_epoch,
            sequence,
            created_at_ms,
            expires_at_ms,
            lane,
            padding,
            frames,
        })
    }

    /// Returns the ciphertext frames visible to a carrier.
    #[must_use]
    pub fn frames(&self) -> &[CiphertextFrame] {
        &self.frames
    }

    /// Returns complete versioned bytes for the mandatory opaque route/
    /// capability verifier. The ciphertext itself is covered without exposing
    /// plaintext or semantic identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::SizeOverflow`] if a canonical length cannot be
    /// represented. Constructor hard caps make this fail closed before normal
    /// admission.
    pub fn canonical_admission_bytes(&self) -> Result<Vec<u8>, ProtocolError> {
        let ciphertext_bytes = self.ciphertext_bytes().ok_or(ProtocolError::SizeOverflow)?;
        let capacity = ciphertext_bytes
            .checked_add(
                self.frames
                    .len()
                    .checked_mul(80)
                    .ok_or(ProtocolError::SizeOverflow)?,
            )
            .and_then(|value| value.checked_add(128))
            .ok_or(ProtocolError::SizeOverflow)?;
        let mut bytes = Vec::with_capacity(capacity);
        bytes.extend_from_slice(b"wobbegong/carrier-admission/v1\0");
        bytes.extend_from_slice(&self.wire_version.to_be_bytes());
        bytes.extend_from_slice(self.path_tag.as_bytes());
        bytes.extend_from_slice(&self.path_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.created_at_ms.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        bytes.push(lane_code(self.lane));
        bytes.push(padding_code(self.padding));
        let frame_count =
            u32::try_from(self.frames.len()).map_err(|_| ProtocolError::SizeOverflow)?;
        bytes.extend_from_slice(&frame_count.to_be_bytes());
        for frame in &self.frames {
            bytes.extend_from_slice(frame.frame_id.as_bytes());
            let suite_length =
                u16::try_from(frame.crypto_suite.len()).map_err(|_| ProtocolError::SizeOverflow)?;
            bytes.extend_from_slice(&suite_length.to_be_bytes());
            bytes.extend_from_slice(frame.crypto_suite.as_bytes());
            let frame_length =
                u32::try_from(frame.ciphertext.len()).map_err(|_| ProtocolError::SizeOverflow)?;
            bytes.extend_from_slice(&frame_length.to_be_bytes());
            bytes.extend_from_slice(&frame.ciphertext);
        }
        Ok(bytes)
    }

    fn replay_key(&self) -> ReplayKey {
        ReplayKey {
            path_tag: self.path_tag,
            path_epoch: self.path_epoch,
            sequence: self.sequence,
        }
    }

    fn ciphertext_bytes(&self) -> Option<usize> {
        self.frames.iter().try_fold(0_usize, |total, frame| {
            total.checked_add(frame.ciphertext.len())
        })
    }
}

const fn lane_code(lane: Lane) -> u8 {
    match lane {
        Lane::Control => 1,
        Lane::Event => 2,
        Lane::Bulk => 3,
        Lane::RealtimeSignal => 4,
    }
}

const fn padding_code(padding: PaddingClass) -> u8 {
    match padding {
        PaddingClass::Kibi1 => 1,
        PaddingClass::Kibi4 => 2,
        PaddingClass::Kibi16 => 3,
        PaddingClass::Kibi64 => 4,
    }
}

/// Local receiver limits for an untrusted carrier envelope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EnvelopePolicy {
    /// Wire versions this receiver accepts.
    pub accepted_versions: BTreeSet<u16>,
    /// Lanes permitted on this path.
    pub allowed_lanes: BTreeSet<Lane>,
    /// Maximum number of ciphertext frames per envelope.
    pub max_frames: usize,
    /// Maximum size of any single ciphertext frame.
    pub max_frame_bytes: usize,
    /// Maximum combined ciphertext bytes per envelope.
    pub max_ciphertext_bytes: usize,
    /// Maximum sender-declared lifetime.
    pub max_lifetime_ms: u64,
    /// Maximum accepted sender clock lead.
    pub max_future_skew_ms: u64,
}

impl EnvelopePolicy {
    /// Conservative defaults suitable for control and persistent-event paths.
    #[must_use]
    pub fn conservative() -> Self {
        Self {
            accepted_versions: BTreeSet::from([CURRENT_WIRE_VERSION]),
            allowed_lanes: BTreeSet::from([Lane::Control, Lane::Event]),
            max_frames: 16,
            max_frame_bytes: 64 * 1_024,
            max_ciphertext_bytes: HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES,
            max_lifetime_ms: 5 * 60 * 1_000,
            max_future_skew_ms: 30_000,
        }
    }

    /// Validates static policy without consuming replay state.
    ///
    /// # Errors
    ///
    /// Returns the first unsafe receiver policy, version, lane, lifetime,
    /// count, or size violation found.
    pub fn validate(&self, envelope: &OpaqueEnvelope, now_ms: u64) -> Result<(), ProtocolError> {
        if self.max_frames == 0
            || self.max_frames > HARD_MAX_ENVELOPE_FRAMES
            || self.max_frame_bytes == 0
            || self.max_frame_bytes > HARD_MAX_CIPHERTEXT_FRAME_BYTES
            || self.max_ciphertext_bytes == 0
            || self.max_ciphertext_bytes > HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES
            || self.max_lifetime_ms == 0
            || self.max_future_skew_ms > HARD_MAX_FUTURE_SKEW_MS
        {
            return Err(ProtocolError::InvalidEnvelopePolicy);
        }
        if !self.accepted_versions.contains(&envelope.wire_version) {
            return Err(ProtocolError::UnsupportedWireVersion);
        }
        if !self.allowed_lanes.contains(&envelope.lane) {
            return Err(ProtocolError::LaneNotAllowed);
        }
        if envelope.expires_at_ms <= envelope.created_at_ms {
            return Err(ProtocolError::InvalidLifetime);
        }
        if envelope.expires_at_ms <= now_ms {
            return Err(ProtocolError::Expired);
        }
        let latest_creation = now_ms
            .checked_add(self.max_future_skew_ms)
            .ok_or(ProtocolError::SizeOverflow)?;
        if envelope.created_at_ms > latest_creation {
            return Err(ProtocolError::CreatedInFuture);
        }
        let lifetime = envelope
            .expires_at_ms
            .checked_sub(envelope.created_at_ms)
            .ok_or(ProtocolError::InvalidLifetime)?;
        if lifetime > self.max_lifetime_ms {
            return Err(ProtocolError::LifetimeTooLong);
        }
        if envelope.frames.len() > self.max_frames {
            return Err(ProtocolError::TooManyFrames);
        }
        if envelope
            .frames
            .iter()
            .any(|frame| frame.ciphertext.len() > self.max_frame_bytes)
        {
            return Err(ProtocolError::FrameTooLarge);
        }
        let total = envelope
            .ciphertext_bytes()
            .ok_or(ProtocolError::SizeOverflow)?;
        if total > self.max_ciphertext_bytes || total > envelope.padding.target_bytes() {
            return Err(ProtocolError::EnvelopeTooLarge);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ReplayKey {
    path_tag: OpaqueId,
    path_epoch: u64,
    sequence: u64,
}

/// Authenticated effective peer/operator bucket for fair replay-state quotas.
/// Multiple aliases controlled by one party must map to the same scope in the
/// reviewed admission policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReplayScopeId([u8; 32]);

impl ReplayScopeId {
    /// Creates a scope from an authenticated policy digest.
    ///
    /// # Errors
    ///
    /// Rejects the all-zero sentinel.
    pub fn from_policy_digest(bytes: [u8; 32]) -> Result<Self, ProtocolError> {
        if bytes == [0; 32] {
            return Err(ProtocolError::ZeroReplayScope);
        }
        Ok(Self(bytes))
    }

    /// Complete scope bytes for durable replay snapshots.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Full-width durable identity for one exact capability/rate-budget claim.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct AdmissionClaimId([u8; 32]);

impl AdmissionClaimId {
    /// Creates a claim identity from an authenticated policy digest.
    ///
    /// # Errors
    ///
    /// Rejects the all-zero sentinel.
    pub fn from_policy_digest(bytes: [u8; 32]) -> Result<Self, ProtocolError> {
        if bytes == [0; 32] {
            return Err(ProtocolError::ZeroAdmissionClaim);
        }
        Ok(Self(bytes))
    }

    /// Complete claim bytes for durable idempotency and audit records.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Fixed-size result of side-effect-free capability authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EnvelopeAdmissionClaim {
    claim_id: AdmissionClaimId,
    scope: ReplayScopeId,
}

impl EnvelopeAdmissionClaim {
    /// Binds one durable claim ID to its effective quota scope.
    #[must_use]
    pub const fn new(claim_id: AdmissionClaimId, scope: ReplayScopeId) -> Self {
        Self { claim_id, scope }
    }

    /// Returns the full-width durable claim identity.
    #[must_use]
    pub const fn claim_id(self) -> AdmissionClaimId {
        self.claim_id
    }

    /// Returns the authenticated effective quota scope.
    #[must_use]
    pub const fn scope(self) -> ReplayScopeId {
        self.scope
    }
}

/// Side-effect-free authentication/preflight result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionPreflightOutcome {
    /// The exact bounded claim and effective scope were authenticated.
    Authorized(EnvelopeAdmissionClaim),
    /// Proof, route, or current capability policy definitively rejected it.
    Rejected,
    /// Authoritative state was unavailable or could not be read conclusively.
    Indeterminate,
}

/// Durable idempotent claim-commit result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionCommitOutcome {
    /// This call durably consumed the exact claim for the first time.
    CommittedFresh,
    /// The durable store already contains this exact claim and commitment.
    AlreadyCommittedExact,
    /// The claim definitively failed policy or conflicts with retained state.
    Rejected,
    /// The store may or may not have committed; retry/reconciliation is needed.
    Ambiguous,
}

/// Mandatory two-phase opaque capability boundary. Authentication/preflight is
/// side-effect-free and returns one stable full-width claim plus effective
/// scope. Commit must be durable and idempotent over the exact canonical claim
/// commitment. A production implementation must map aliases to one effective
/// scope and must never report `AlreadyCommittedExact` for a changed claim or
/// commitment. No permissive verifier is supplied.
pub trait EnvelopeAdmissionVerifier {
    /// Authenticates without consuming capability/rate budget. The same exact
    /// envelope/proof must return the same claim and scope across retries.
    fn preflight_capability(
        &mut self,
        canonical_envelope: &[u8],
        receiver_now_ms: u64,
        proof: &[u8],
    ) -> AdmissionPreflightOutcome;

    /// Idempotently consumes the exact claim. `canonical_commitment` binds the
    /// full claim ID, scope, and canonical envelope, but not retry-local time.
    fn commit_capability(
        &mut self,
        claim: EnvelopeAdmissionClaim,
        canonical_commitment: &[u8],
    ) -> AdmissionCommitOutcome;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct AdmissionRecord {
    claim: EnvelopeAdmissionClaim,
    expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PendingAdmissionPhase {
    Prepared,
    Ambiguous,
    ReconciliationRequired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PendingAdmission {
    record: AdmissionRecord,
    phase: PendingAdmissionPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LocalAdmissionPreflight {
    Fresh,
    PendingExact,
}

/// Expiry-indexed replay state for one receiver, with global and authenticated
/// effective-scope quotas. This type is volatile unless its integrating state
/// machine durably reconstructs it or fences the old path epoch.
#[derive(Debug)]
pub struct ReplayWindow {
    accepted: BTreeMap<ReplayKey, AdmissionRecord>,
    pending: BTreeMap<ReplayKey, PendingAdmission>,
    expirations: BTreeSet<(u64, ReplayKey)>,
    scope_counts: BTreeMap<ReplayScopeId, usize>,
    max_entries: usize,
    max_entries_per_scope: usize,
}

impl ReplayWindow {
    /// Creates expiry-bounded replay state with a hard control-plane limit.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError::InvalidReplayCapacity`] for a zero or
    /// protocol-maximum-exceeding limit.
    pub fn new(max_entries: usize) -> Result<Self, ProtocolError> {
        Self::with_limits(max_entries, max_entries.min(1_024))
    }

    /// Creates replay state with global and effective-scope limits.
    ///
    /// # Errors
    ///
    /// Rejects zero, inverted, or protocol-maximum-exceeding limits.
    pub fn with_limits(
        max_entries: usize,
        max_entries_per_scope: usize,
    ) -> Result<Self, ProtocolError> {
        if max_entries == 0
            || max_entries > HARD_MAX_REPLAY_ENTRIES
            || max_entries_per_scope == 0
            || max_entries_per_scope > max_entries
            || max_entries_per_scope > HARD_MAX_REPLAY_ENTRIES_PER_SCOPE
        {
            return Err(ProtocolError::InvalidReplayCapacity);
        }
        Ok(Self {
            accepted: BTreeMap::new(),
            pending: BTreeMap::new(),
            expirations: BTreeSet::new(),
            scope_counts: BTreeMap::new(),
            max_entries,
            max_entries_per_scope,
        })
    }

    /// Returns the number of unexpired replay records retained.
    #[must_use]
    pub fn len(&self) -> usize {
        self.accepted.len()
    }

    /// Returns the number of indeterminate, fail-closed admission claims.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Returns whether no replay records are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.accepted.is_empty() && self.pending.is_empty()
    }

    /// Returns accepted plus indeterminate retained claims for one
    /// authenticated quota scope.
    #[must_use]
    pub fn scope_len(&self, scope: ReplayScopeId) -> usize {
        self.scope_counts.get(&scope).copied().unwrap_or(0)
    }

    /// Removes records whose envelope expiry has passed.
    pub fn prune(&mut self, now_ms: u64) {
        while let Some((expiry, key)) = self.expirations.first().copied() {
            if expiry > now_ms {
                break;
            }
            self.expirations.pop_first();
            let removed = self
                .accepted
                .get(&key)
                .filter(|record| record.expires_at_ms == expiry)
                .copied()
                .and_then(|record| self.accepted.remove(&key).map(|_| record))
                .or_else(|| {
                    self.pending
                        .get(&key)
                        .filter(|pending| pending.record.expires_at_ms == expiry)
                        .copied()
                        .and_then(|pending| self.pending.remove(&key).map(|_| pending.record))
                });
            if let Some(record) = removed {
                self.decrement_scope(record.claim.scope());
            }
        }
    }

    fn preflight_admission(
        &mut self,
        key: ReplayKey,
        claim: EnvelopeAdmissionClaim,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<LocalAdmissionPreflight, ProtocolError> {
        self.prune(now_ms);
        if self.accepted.contains_key(&key) {
            return Err(ProtocolError::Replay);
        }
        if let Some(pending) = self.pending.get(&key) {
            if pending.record.claim != claim || pending.record.expires_at_ms != expires_at_ms {
                return Err(ProtocolError::AdmissionClaimConflict);
            }
            return match pending.phase {
                PendingAdmissionPhase::Prepared | PendingAdmissionPhase::Ambiguous => {
                    Ok(LocalAdmissionPreflight::PendingExact)
                }
                PendingAdmissionPhase::ReconciliationRequired => {
                    Err(ProtocolError::AdmissionReconciliationRequired)
                }
            };
        }
        let retained = self
            .accepted
            .len()
            .checked_add(self.pending.len())
            .ok_or(ProtocolError::SizeOverflow)?;
        if retained >= self.max_entries {
            return Err(ProtocolError::ReplayWindowFull);
        }
        if self.scope_len(claim.scope()) >= self.max_entries_per_scope {
            return Err(ProtocolError::ReplayScopeFull);
        }
        Ok(LocalAdmissionPreflight::Fresh)
    }

    fn stage_admission(
        &mut self,
        key: ReplayKey,
        claim: EnvelopeAdmissionClaim,
        expires_at_ms: u64,
    ) -> Result<(), ProtocolError> {
        if self.accepted.contains_key(&key) || self.pending.contains_key(&key) {
            return Err(ProtocolError::AdmissionStateConflict);
        }
        let record = AdmissionRecord {
            claim,
            expires_at_ms,
        };
        self.pending.insert(
            key,
            PendingAdmission {
                record,
                phase: PendingAdmissionPhase::Prepared,
            },
        );
        self.expirations.insert((expires_at_ms, key));
        *self.scope_counts.entry(claim.scope()).or_default() += 1;
        Ok(())
    }

    fn promote_admission(
        &mut self,
        key: ReplayKey,
        expected: AdmissionRecord,
    ) -> Result<(), ProtocolError> {
        if self.pending.get(&key).map(|pending| pending.record) != Some(expected)
            || self.accepted.contains_key(&key)
        {
            return Err(ProtocolError::AdmissionStateConflict);
        }
        self.pending.remove(&key);
        self.accepted.insert(key, expected);
        Ok(())
    }

    fn discard_pending_admission(
        &mut self,
        key: ReplayKey,
        expected: AdmissionRecord,
    ) -> Result<(), ProtocolError> {
        if self.pending.get(&key).map(|pending| pending.record) != Some(expected) {
            return Err(ProtocolError::AdmissionStateConflict);
        }
        self.pending.remove(&key);
        self.expirations.remove(&(expected.expires_at_ms, key));
        self.decrement_scope(expected.claim.scope());
        Ok(())
    }

    fn set_pending_phase(
        &mut self,
        key: ReplayKey,
        expected: AdmissionRecord,
        phase: PendingAdmissionPhase,
    ) -> Result<(), ProtocolError> {
        let pending = self
            .pending
            .get_mut(&key)
            .ok_or(ProtocolError::AdmissionStateConflict)?;
        if pending.record != expected {
            return Err(ProtocolError::AdmissionStateConflict);
        }
        pending.phase = phase;
        Ok(())
    }

    fn decrement_scope(&mut self, scope: ReplayScopeId) {
        let remove_scope = if let Some(count) = self.scope_counts.get_mut(&scope) {
            *count = count.saturating_sub(1);
            *count == 0
        } else {
            false
        };
        if remove_scope {
            self.scope_counts.remove(&scope);
        }
    }
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            accepted: BTreeMap::new(),
            pending: BTreeMap::new(),
            expirations: BTreeSet::new(),
            scope_counts: BTreeMap::new(),
            max_entries: 65_536,
            max_entries_per_scope: 1_024,
        }
    }
}

/// Validates an envelope, authenticates its opaque route without side effects,
/// preflights replay quotas, stages a bounded pending record, durably commits
/// the exact external claim, and promotes the local replay record.
///
/// The external capability store and this in-memory window are not one atomic
/// store. An ambiguous commit deliberately retains its pending slot and only
/// an exact retry can reconcile it. Production must durably journal that stage
/// before external commit and the accepted promotion before envelope delivery.
///
/// # Errors
///
/// Returns a static policy, capability, quota, commit, or replay error. Static,
/// unauthenticated, replay, and full-window failures never call the consuming
/// commit hook. Definitive commit rejection releases its pending slot;
/// ambiguous or inconsistent outcomes retain it fail closed.
pub fn accept_envelope<V: EnvelopeAdmissionVerifier>(
    policy: &EnvelopePolicy,
    replay: &mut ReplayWindow,
    envelope: &OpaqueEnvelope,
    now_ms: u64,
    capability_proof: &[u8],
    verifier: &mut V,
) -> Result<(), ProtocolError> {
    policy.validate(envelope, now_ms)?;
    if capability_proof.is_empty() || capability_proof.len() > HARD_MAX_ADMISSION_PROOF_BYTES {
        return Err(ProtocolError::InvalidAdmissionProof);
    }
    let canonical = envelope.canonical_admission_bytes()?;
    let claim = match verifier.preflight_capability(&canonical, now_ms, capability_proof) {
        AdmissionPreflightOutcome::Authorized(claim) => claim,
        AdmissionPreflightOutcome::Rejected => return Err(ProtocolError::AdmissionRejected),
        AdmissionPreflightOutcome::Indeterminate => {
            return Err(ProtocolError::AdmissionPreflightIndeterminate);
        }
    };
    let key = envelope.replay_key();
    let local = replay.preflight_admission(key, claim, envelope.expires_at_ms, now_ms)?;
    let commitment = canonical_admission_commitment(claim, &canonical)?;
    let record = AdmissionRecord {
        claim,
        expires_at_ms: envelope.expires_at_ms,
    };
    if local == LocalAdmissionPreflight::Fresh {
        replay.stage_admission(key, claim, envelope.expires_at_ms)?;
    }

    match (local, verifier.commit_capability(claim, &commitment)) {
        (
            LocalAdmissionPreflight::Fresh | LocalAdmissionPreflight::PendingExact,
            AdmissionCommitOutcome::CommittedFresh,
        )
        | (LocalAdmissionPreflight::PendingExact, AdmissionCommitOutcome::AlreadyCommittedExact) => {
            replay.promote_admission(key, record)
        }
        (LocalAdmissionPreflight::Fresh, AdmissionCommitOutcome::Rejected) => {
            replay.discard_pending_admission(key, record)?;
            Err(ProtocolError::AdmissionCommitRejected)
        }
        (_, AdmissionCommitOutcome::Ambiguous) => {
            replay.set_pending_phase(key, record, PendingAdmissionPhase::Ambiguous)?;
            Err(ProtocolError::AdmissionCommitAmbiguous)
        }
        (LocalAdmissionPreflight::Fresh, AdmissionCommitOutcome::AlreadyCommittedExact)
        | (LocalAdmissionPreflight::PendingExact, AdmissionCommitOutcome::Rejected) => {
            replay.set_pending_phase(key, record, PendingAdmissionPhase::ReconciliationRequired)?;
            Err(ProtocolError::AdmissionCommitStateMismatch)
        }
    }
}

fn canonical_admission_commitment(
    claim: EnvelopeAdmissionClaim,
    canonical_envelope: &[u8],
) -> Result<Vec<u8>, ProtocolError> {
    let capacity = canonical_envelope
        .len()
        .checked_add(96)
        .ok_or(ProtocolError::SizeOverflow)?;
    let envelope_length =
        u32::try_from(canonical_envelope.len()).map_err(|_| ProtocolError::SizeOverflow)?;
    let mut bytes = Vec::with_capacity(capacity);
    bytes.extend_from_slice(b"wobbegong/carrier-admission-claim/v1\0");
    bytes.extend_from_slice(claim.claim_id().as_bytes());
    bytes.extend_from_slice(claim.scope().as_bytes());
    bytes.extend_from_slice(&envelope_length.to_be_bytes());
    bytes.extend_from_slice(canonical_envelope);
    Ok(bytes)
}

/// Independently declared carrier features.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CarrierFeature {
    /// Reliable ordered byte streams.
    ReliableStream,
    /// Unreliable or partially reliable datagrams.
    Datagram,
    /// Delayed mailbox delivery.
    StoreAndForward,
    /// The route discloses the peer IP to another participant.
    ExposesPeerIp,
}

/// Explicit carrier capabilities used for fail-closed route selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarrierCapabilities {
    /// Stable adapter-local identifier, never a portable identity.
    pub adapter_id: String,
    /// Supported carrier lanes.
    pub lanes: BTreeSet<Lane>,
    /// Independently declared delivery and exposure features.
    pub features: BTreeSet<CarrierFeature>,
    /// Maximum encoded carrier payload.
    pub max_payload_bytes: usize,
}

impl CarrierCapabilities {
    /// Rejects an invalid or insufficient capability record.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed metadata, an unsupported lane, or a
    /// payload above the carrier's discovered limit.
    pub fn supports(&self, lane: Lane, encoded_size: usize) -> Result<(), ProtocolError> {
        if self.adapter_id.is_empty()
            || self.adapter_id.len() > 128
            || !self.adapter_id.bytes().all(|byte| byte.is_ascii_graphic())
            || self.max_payload_bytes == 0
            || self.max_payload_bytes > HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES
        {
            return Err(ProtocolError::InvalidCapabilityRecord);
        }
        if !self.lanes.contains(&lane) {
            return Err(ProtocolError::LaneNotAllowed);
        }
        if encoded_size > self.max_payload_bytes {
            return Err(ProtocolError::CarrierPayloadTooLarge);
        }
        Ok(())
    }
}

/// Errors raised before any untrusted carrier input reaches endpoint state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    /// Opaque IDs may not use the all-zero sentinel.
    ZeroOpaqueId,
    /// Effective replay scopes may not use the all-zero sentinel.
    ZeroReplayScope,
    /// Admission claim IDs may not use the all-zero sentinel.
    ZeroAdmissionClaim,
    /// A crypto suite identifier is empty, oversized, or non-graphic.
    InvalidCryptoSuite,
    /// A frame contains no ciphertext.
    EmptyCiphertext,
    /// An envelope contains no frames.
    EmptyEnvelope,
    /// Receiver limits are zero or exceed protocol ceilings.
    InvalidEnvelopePolicy,
    /// Path epochs start at one.
    ZeroPathEpoch,
    /// Path sequences start at one.
    ZeroSequence,
    /// The wire version is not accepted by policy.
    UnsupportedWireVersion,
    /// The path does not permit this lane.
    LaneNotAllowed,
    /// Expiry does not follow creation time.
    InvalidLifetime,
    /// The envelope is already expired.
    Expired,
    /// Sender creation time exceeds the receiver's allowed clock lead.
    CreatedInFuture,
    /// The sender requested a lifetime beyond policy.
    LifetimeTooLong,
    /// The envelope contains too many frames.
    TooManyFrames,
    /// A frame exceeds its bound.
    FrameTooLarge,
    /// Ciphertext-length arithmetic overflowed.
    SizeOverflow,
    /// Combined ciphertext exceeds the envelope/padding bound.
    EnvelopeTooLarge,
    /// This path/epoch/sequence was already accepted.
    Replay,
    /// Opaque route/capability proof is empty or above its hard bound.
    InvalidAdmissionProof,
    /// The reviewed route/capability verifier rejected admission or budget.
    AdmissionRejected,
    /// Capability authority could not complete a side-effect-free preflight.
    AdmissionPreflightIndeterminate,
    /// Durable capability consumption definitively rejected the exact claim.
    AdmissionCommitRejected,
    /// Durable capability consumption may or may not have committed.
    AdmissionCommitAmbiguous,
    /// Commit outcome conflicts with the retained local retry phase.
    AdmissionCommitStateMismatch,
    /// A quarantined claim requires durable operator/store reconciliation.
    AdmissionReconciliationRequired,
    /// A pending replay key was retried with another claim, scope, or expiry.
    AdmissionClaimConflict,
    /// Internal pending/accepted admission state was inconsistent.
    AdmissionStateConflict,
    /// Replay state reached its hard control-plane capacity.
    ReplayWindowFull,
    /// One authenticated effective peer/operator reached its fair replay quota.
    ReplayScopeFull,
    /// Replay state cannot have zero or protocol-maximum-exceeding capacity.
    InvalidReplayCapacity,
    /// An adapter published a malformed capability record.
    InvalidCapabilityRecord,
    /// Encoded bytes exceed the carrier's discovered limit.
    CarrierPayloadTooLarge,
}

impl Display for ProtocolError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ZeroOpaqueId => "opaque identifier is all zero",
            Self::ZeroReplayScope => "replay scope identifier is all zero",
            Self::ZeroAdmissionClaim => "admission claim identifier is all zero",
            Self::InvalidCryptoSuite => "invalid crypto suite identifier",
            Self::EmptyCiphertext => "ciphertext frame is empty",
            Self::EmptyEnvelope => "envelope has no ciphertext frames",
            Self::InvalidEnvelopePolicy => "envelope policy exceeds protocol bounds",
            Self::ZeroPathEpoch => "path epoch must be non-zero",
            Self::ZeroSequence => "path sequence must be non-zero",
            Self::UnsupportedWireVersion => "unsupported wire version",
            Self::LaneNotAllowed => "lane is not allowed on this path",
            Self::InvalidLifetime => "invalid envelope lifetime",
            Self::Expired => "envelope is expired",
            Self::CreatedInFuture => "envelope creation time is too far in the future",
            Self::LifetimeTooLong => "envelope lifetime exceeds policy",
            Self::TooManyFrames => "too many ciphertext frames",
            Self::FrameTooLarge => "ciphertext frame exceeds policy",
            Self::SizeOverflow => "ciphertext size overflow",
            Self::EnvelopeTooLarge => "envelope exceeds its size bound",
            Self::Replay => "envelope replay detected",
            Self::InvalidAdmissionProof => "invalid envelope admission proof",
            Self::AdmissionRejected => "envelope route capability was rejected",
            Self::AdmissionPreflightIndeterminate => {
                "envelope capability preflight was indeterminate"
            }
            Self::AdmissionCommitRejected => "envelope capability claim was definitively rejected",
            Self::AdmissionCommitAmbiguous => "envelope capability claim commit was ambiguous",
            Self::AdmissionCommitStateMismatch => {
                "capability commit outcome conflicts with local admission state"
            }
            Self::AdmissionReconciliationRequired => {
                "envelope admission claim requires durable reconciliation"
            }
            Self::AdmissionClaimConflict => {
                "pending envelope replay key changed its admission claim"
            }
            Self::AdmissionStateConflict => "local envelope admission state is inconsistent",
            Self::ReplayWindowFull => "replay window is at capacity",
            Self::ReplayScopeFull => "authenticated replay scope is at capacity",
            Self::InvalidReplayCapacity => "replay capacity is outside protocol bounds",
            Self::InvalidCapabilityRecord => "invalid carrier capability record",
            Self::CarrierPayloadTooLarge => "payload exceeds carrier limit",
        })
    }
}

impl Error for ProtocolError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct TestAdmissionVerifier {
        scope: ReplayScopeId,
    }

    impl EnvelopeAdmissionVerifier for TestAdmissionVerifier {
        fn preflight_capability(
            &mut self,
            canonical_envelope: &[u8],
            _receiver_now_ms: u64,
            proof: &[u8],
        ) -> AdmissionPreflightOutcome {
            if proof != test_proof(canonical_envelope) {
                return AdmissionPreflightOutcome::Rejected;
            }
            AdmissionPreflightOutcome::Authorized(test_claim(canonical_envelope, self.scope))
        }

        fn commit_capability(
            &mut self,
            _claim: EnvelopeAdmissionClaim,
            _canonical_commitment: &[u8],
        ) -> AdmissionCommitOutcome {
            AdmissionCommitOutcome::CommittedFresh
        }
    }

    struct CountingAdmissionVerifier {
        scope: ReplayScopeId,
        preflight_calls: usize,
        commit_calls: usize,
        scripted_commits: VecDeque<AdmissionCommitOutcome>,
        last_possible_commit: Option<(EnvelopeAdmissionClaim, Vec<u8>)>,
    }

    impl CountingAdmissionVerifier {
        fn new(
            scope: ReplayScopeId,
            commits: impl IntoIterator<Item = AdmissionCommitOutcome>,
        ) -> Self {
            Self {
                scope,
                preflight_calls: 0,
                commit_calls: 0,
                scripted_commits: commits.into_iter().collect(),
                last_possible_commit: None,
            }
        }
    }

    impl EnvelopeAdmissionVerifier for CountingAdmissionVerifier {
        fn preflight_capability(
            &mut self,
            canonical_envelope: &[u8],
            _receiver_now_ms: u64,
            proof: &[u8],
        ) -> AdmissionPreflightOutcome {
            self.preflight_calls += 1;
            if proof != test_proof(canonical_envelope) {
                return AdmissionPreflightOutcome::Rejected;
            }
            AdmissionPreflightOutcome::Authorized(test_claim(canonical_envelope, self.scope))
        }

        fn commit_capability(
            &mut self,
            claim: EnvelopeAdmissionClaim,
            canonical_commitment: &[u8],
        ) -> AdmissionCommitOutcome {
            self.commit_calls += 1;
            let outcome = self
                .scripted_commits
                .pop_front()
                .unwrap_or(AdmissionCommitOutcome::CommittedFresh);
            if outcome == AdmissionCommitOutcome::AlreadyCommittedExact
                && self
                    .last_possible_commit
                    .as_ref()
                    .is_some_and(|(retained_claim, retained)| {
                        *retained_claim != claim || retained.as_slice() != canonical_commitment
                    })
            {
                return AdmissionCommitOutcome::Rejected;
            }
            if matches!(
                outcome,
                AdmissionCommitOutcome::CommittedFresh | AdmissionCommitOutcome::Ambiguous
            ) {
                self.last_possible_commit = Some((claim, canonical_commitment.to_vec()));
            }
            outcome
        }
    }

    fn test_proof(message: &[u8]) -> Vec<u8> {
        let mut state = [0_u8; 32];
        for (index, byte) in message.iter().copied().enumerate() {
            let slot = index % state.len();
            state[slot] = state[slot]
                .wrapping_add(byte)
                .rotate_left(u32::try_from(index % 8).expect("bounded rotation"));
            state[(slot + 13) % state.len()] ^= byte.wrapping_mul(31);
        }
        state.to_vec()
    }

    fn test_claim(message: &[u8], scope: ReplayScopeId) -> EnvelopeAdmissionClaim {
        let digest: [u8; 32] = test_proof(message)
            .try_into()
            .expect("test proof has one full-width claim digest");
        EnvelopeAdmissionClaim::new(
            AdmissionClaimId::from_policy_digest(digest).expect("nonzero claim fixture"),
            scope,
        )
    }

    fn opaque(byte: u8) -> OpaqueId {
        OpaqueId::from_random_bytes([byte; 32]).expect("nonzero fixture")
    }

    fn scope(byte: u8) -> ReplayScopeId {
        ReplayScopeId::from_policy_digest([byte; 32]).expect("nonzero fixture")
    }

    fn accept(
        policy: &EnvelopePolicy,
        replay: &mut ReplayWindow,
        value: &OpaqueEnvelope,
        now_ms: u64,
    ) -> Result<(), ProtocolError> {
        let proof = test_proof(
            &value
                .canonical_admission_bytes()
                .expect("bounded canonical envelope"),
        );
        let mut verifier = TestAdmissionVerifier { scope: scope(9) };
        accept_envelope(policy, replay, value, now_ms, &proof, &mut verifier)
    }

    fn accept_with<V: EnvelopeAdmissionVerifier>(
        policy: &EnvelopePolicy,
        replay: &mut ReplayWindow,
        value: &OpaqueEnvelope,
        now_ms: u64,
        verifier: &mut V,
    ) -> Result<(), ProtocolError> {
        let proof = test_proof(
            &value
                .canonical_admission_bytes()
                .expect("bounded canonical envelope"),
        );
        accept_envelope(policy, replay, value, now_ms, &proof, verifier)
    }

    fn envelope(sequence: u64) -> OpaqueEnvelope {
        let frame =
            CiphertextFrame::from_crypto_output(opaque(2), "reviewed-suite-v1", vec![7; 256])
                .expect("valid ciphertext fixture");
        OpaqueEnvelope::new(
            opaque(1),
            1,
            sequence,
            1_000,
            2_000,
            Lane::Event,
            PaddingClass::Kibi1,
            vec![frame],
        )
        .expect("valid envelope fixture")
    }

    #[test]
    fn accepts_once_and_rejects_replay() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::default();
        let envelope = envelope(1);

        assert_eq!(accept(&policy, &mut replay, &envelope, 1_500), Ok(()));
        assert_eq!(
            accept(&policy, &mut replay, &envelope, 1_500),
            Err(ProtocolError::Replay)
        );
    }

    #[test]
    fn static_failure_does_not_consume_replay_key() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::default();
        let mut envelope = envelope(1);
        envelope.wire_version = CURRENT_WIRE_VERSION + 1;

        assert_eq!(
            accept(&policy, &mut replay, &envelope, 1_500),
            Err(ProtocolError::UnsupportedWireVersion)
        );
        assert!(replay.is_empty());
    }

    #[test]
    fn rejects_expiry_and_oversized_ciphertext() {
        let policy = EnvelopePolicy::conservative();
        let mut expired = envelope(1);
        expired.expires_at_ms = 1_400;
        assert_eq!(
            policy.validate(&expired, 1_500),
            Err(ProtocolError::Expired)
        );

        let large_frame =
            CiphertextFrame::from_crypto_output(opaque(3), "reviewed-suite-v1", vec![8; 2_048])
                .expect("valid ciphertext fixture");
        let too_large = OpaqueEnvelope::new(
            opaque(1),
            1,
            2,
            1_000,
            2_000,
            Lane::Event,
            PaddingClass::Kibi1,
            vec![large_frame],
        )
        .expect("structurally valid envelope");
        assert_eq!(
            policy.validate(&too_large, 1_500),
            Err(ProtocolError::EnvelopeTooLarge)
        );
    }

    #[test]
    fn replay_records_expire_only_after_envelope_expiry() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::default();
        accept(&policy, &mut replay, &envelope(1), 1_500).expect("first accept");
        assert_eq!(replay.len(), 1);
        replay.prune(1_999);
        assert_eq!(replay.len(), 1);
        replay.prune(2_000);
        assert!(replay.is_empty());
    }

    #[test]
    fn future_clock_and_replay_flood_fail_closed() {
        let policy = EnvelopePolicy::conservative();
        let mut future = envelope(1);
        future.created_at_ms = 40_001;
        future.expires_at_ms = 41_001;
        assert_eq!(
            policy.validate(&future, 10_000),
            Err(ProtocolError::CreatedInFuture)
        );

        let mut replay = ReplayWindow::new(1).expect("nonzero capacity");
        accept(&policy, &mut replay, &envelope(1), 1_500).expect("first accept");
        assert_eq!(
            accept(&policy, &mut replay, &envelope(2), 1_500),
            Err(ProtocolError::ReplayWindowFull)
        );
        assert!(matches!(
            ReplayWindow::new(HARD_MAX_REPLAY_ENTRIES + 1),
            Err(ProtocolError::InvalidReplayCapacity)
        ));

        let mut unsafe_policy = policy;
        unsafe_policy.max_future_skew_ms = HARD_MAX_FUTURE_SKEW_MS + 1;
        assert_eq!(
            unsafe_policy.validate(&envelope(3), 1_500),
            Err(ProtocolError::InvalidEnvelopePolicy)
        );
    }

    #[test]
    fn unauthenticated_paths_cannot_consume_replay_memory() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::with_limits(2, 1).expect("bounded replay window");
        let first = envelope(1);
        let mut verifier = TestAdmissionVerifier { scope: scope(1) };
        assert_eq!(
            accept_envelope(
                &policy,
                &mut replay,
                &first,
                1_500,
                b"forged capability",
                &mut verifier,
            ),
            Err(ProtocolError::AdmissionRejected)
        );
        assert!(replay.is_empty());

        let first_proof = test_proof(
            &first
                .canonical_admission_bytes()
                .expect("bounded canonical envelope"),
        );
        assert_eq!(
            accept_envelope(
                &policy,
                &mut replay,
                &first,
                1_500,
                &first_proof,
                &mut verifier,
            ),
            Ok(())
        );
        assert_eq!(replay.scope_len(scope(1)), 1);

        let second = envelope(2);
        let second_proof = test_proof(
            &second
                .canonical_admission_bytes()
                .expect("bounded canonical envelope"),
        );
        assert_eq!(
            accept_envelope(
                &policy,
                &mut replay,
                &second,
                1_500,
                &second_proof,
                &mut verifier,
            ),
            Err(ProtocolError::ReplayScopeFull)
        );

        let mut other_scope = TestAdmissionVerifier { scope: scope(2) };
        assert_eq!(
            accept_envelope(
                &policy,
                &mut replay,
                &second,
                1_500,
                &second_proof,
                &mut other_scope,
            ),
            Ok(())
        );
    }

    #[test]
    fn replay_and_full_windows_do_not_commit_capability_budget() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::with_limits(2, 1).expect("bounded replay window");
        let mut verifier = CountingAdmissionVerifier::new(scope(1), []);
        let first = envelope(1);
        let second = envelope(2);
        let third = envelope(3);

        assert_eq!(
            accept_with(&policy, &mut replay, &first, 1_500, &mut verifier),
            Ok(())
        );
        assert_eq!(verifier.commit_calls, 1);
        assert_eq!(
            accept_with(&policy, &mut replay, &first, 1_500, &mut verifier),
            Err(ProtocolError::Replay)
        );
        assert_eq!(verifier.commit_calls, 1);

        assert_eq!(
            accept_with(&policy, &mut replay, &second, 1_500, &mut verifier),
            Err(ProtocolError::ReplayScopeFull)
        );
        assert_eq!(verifier.commit_calls, 1);

        verifier.scope = scope(2);
        assert_eq!(
            accept_with(&policy, &mut replay, &second, 1_500, &mut verifier),
            Ok(())
        );
        assert_eq!(verifier.commit_calls, 2);
        assert_eq!(
            accept_with(&policy, &mut replay, &third, 1_500, &mut verifier),
            Err(ProtocolError::ReplayWindowFull)
        );
        assert_eq!(verifier.commit_calls, 2);
    }

    #[test]
    fn definitive_commit_failure_releases_pending_slot_for_retry() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::with_limits(1, 1).expect("bounded replay window");
        let mut verifier = CountingAdmissionVerifier::new(
            scope(1),
            [
                AdmissionCommitOutcome::Rejected,
                AdmissionCommitOutcome::CommittedFresh,
            ],
        );
        let value = envelope(1);

        assert_eq!(
            accept_with(&policy, &mut replay, &value, 1_500, &mut verifier),
            Err(ProtocolError::AdmissionCommitRejected)
        );
        assert!(replay.is_empty());
        assert_eq!(replay.scope_len(scope(1)), 0);
        assert_eq!(
            accept_with(&policy, &mut replay, &value, 1_500, &mut verifier),
            Ok(())
        );
        assert_eq!(verifier.commit_calls, 2);
        assert_eq!(replay.len(), 1);
        assert_eq!(replay.pending_len(), 0);
    }

    #[test]
    fn ambiguous_commit_retains_quota_and_only_exact_retry_recovers() {
        let policy = EnvelopePolicy::conservative();
        let mut replay = ReplayWindow::with_limits(1, 1).expect("bounded replay window");
        let mut verifier = CountingAdmissionVerifier::new(
            scope(1),
            [
                AdmissionCommitOutcome::Ambiguous,
                AdmissionCommitOutcome::AlreadyCommittedExact,
            ],
        );
        let value = envelope(1);

        assert_eq!(
            accept_with(&policy, &mut replay, &value, 1_500, &mut verifier),
            Err(ProtocolError::AdmissionCommitAmbiguous)
        );
        assert_eq!(replay.len(), 0);
        assert_eq!(replay.pending_len(), 1);
        assert_eq!(replay.scope_len(scope(1)), 1);

        verifier.scope = scope(2);
        assert_eq!(
            accept_with(&policy, &mut replay, &value, 1_500, &mut verifier),
            Err(ProtocolError::AdmissionClaimConflict)
        );
        assert_eq!(verifier.commit_calls, 1);
        assert_eq!(replay.pending_len(), 1);

        verifier.scope = scope(1);
        assert_eq!(
            accept_with(&policy, &mut replay, &value, 1_500, &mut verifier),
            Ok(())
        );
        assert_eq!(verifier.commit_calls, 2);
        assert_eq!(replay.len(), 1);
        assert_eq!(replay.pending_len(), 0);
    }

    #[test]
    fn unrecognized_exact_commit_is_not_trusted_after_local_state_loss() {
        let policy = EnvelopePolicy::conservative();
        let mut empty_replacement = ReplayWindow::with_limits(1, 1).expect("bounded replay window");
        let mut verifier = CountingAdmissionVerifier::new(
            scope(1),
            [AdmissionCommitOutcome::AlreadyCommittedExact],
        );

        assert_eq!(
            accept_with(
                &policy,
                &mut empty_replacement,
                &envelope(1),
                1_500,
                &mut verifier,
            ),
            Err(ProtocolError::AdmissionCommitStateMismatch)
        );
        assert_eq!(empty_replacement.len(), 0);
        assert_eq!(empty_replacement.pending_len(), 1);
        assert_eq!(empty_replacement.scope_len(scope(1)), 1);
        assert_eq!(
            accept_with(
                &policy,
                &mut empty_replacement,
                &envelope(1),
                1_500,
                &mut verifier,
            ),
            Err(ProtocolError::AdmissionReconciliationRequired)
        );
        assert_eq!(verifier.commit_calls, 1);
    }

    #[test]
    fn protocol_hard_caps_override_unsafe_local_policy() {
        assert_eq!(
            CiphertextFrame::from_crypto_output(
                opaque(3),
                "reviewed-suite-v1",
                vec![8; HARD_MAX_CIPHERTEXT_FRAME_BYTES + 1],
            ),
            Err(ProtocolError::FrameTooLarge)
        );

        let chunk = CiphertextFrame::from_crypto_output(
            opaque(4),
            "reviewed-suite-v1",
            vec![9; 40 * 1_024],
        )
        .expect("one bounded chunk");
        assert_eq!(
            OpaqueEnvelope::new(
                opaque(1),
                1,
                2,
                1_000,
                2_000,
                Lane::Bulk,
                PaddingClass::Kibi64,
                vec![chunk.clone(), chunk],
            ),
            Err(ProtocolError::EnvelopeTooLarge)
        );

        let mut policy = EnvelopePolicy::conservative();
        policy.max_frames = HARD_MAX_ENVELOPE_FRAMES + 1;
        assert_eq!(
            policy.validate(&envelope(1), 1_500),
            Err(ProtocolError::InvalidEnvelopePolicy)
        );
    }

    #[test]
    fn carrier_capabilities_fail_closed() {
        let capabilities = CarrierCapabilities {
            adapter_id: "loopback-test".to_owned(),
            lanes: BTreeSet::from([Lane::Control, Lane::Event]),
            features: BTreeSet::from([CarrierFeature::ReliableStream]),
            max_payload_bytes: 4_096,
        };

        assert_eq!(capabilities.supports(Lane::Event, 4_096), Ok(()));
        assert_eq!(
            capabilities.supports(Lane::Bulk, 1_024),
            Err(ProtocolError::LaneNotAllowed)
        );
        assert_eq!(
            capabilities.supports(Lane::Event, 4_097),
            Err(ProtocolError::CarrierPayloadTooLarge)
        );

        let unsafe_capabilities = CarrierCapabilities {
            max_payload_bytes: HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES + 1,
            ..capabilities
        };
        assert_eq!(
            unsafe_capabilities.supports(Lane::Event, 1),
            Err(ProtocolError::InvalidCapabilityRecord)
        );
    }
}
