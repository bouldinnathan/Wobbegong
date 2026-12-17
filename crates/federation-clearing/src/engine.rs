use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::canonical::{CanonicalEncode, Encoder};
use crate::checkpoint::{
    AnchorReceipt, Checkpoint, CheckpointPackage, FinalizedCheckpoint, checkpoint_digest,
    state_root, validate_blob, validate_checkpoint_header, validate_finalized_checkpoint,
};
use crate::model::{
    AnchorId, AuthenticatedClearingTime, AuthenticatedTimeWatermark, AuthorizationId,
    AuthorizationRecord, AuthorizationView, ClearingConfig, ClearingState, Digest, Finality,
    HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES, Horizon, Nullifier, NullifierRecord,
    REDEMPTION_BASE_CRYPTO_WORK_UNITS, REDEMPTION_CRYPTO_WORK_PER_NOTE, RedemptionBinding,
    RedemptionRequest, RequestId, ResourceClass,
};
use crate::persistence::{StateRepository, StoreError};
use crate::verification::VerificationHooks;

const GENESIS_DOMAIN: &[u8] = b"wobbegong/clearing-genesis/v1";
const NULLIFIER_DOMAIN: &[u8] = b"wobbegong/note-nullifier/v1";
const TOKEN_SET_DOMAIN: &[u8] = b"wobbegong/token-set/v1";
const REQUEST_ID_DOMAIN: &[u8] = b"wobbegong/redemption-request-id/v1";
const AUTHORIZATION_ID_DOMAIN: &[u8] = b"wobbegong/authorization-id/v1";
const RESPONSE_KEY_DOMAIN: &[u8] = b"wobbegong/response-key-commitment/v1";
const CHALLENGE_ID_DOMAIN: &[u8] = b"wobbegong/challenge-id/v1";
const TRANSITION_DOMAIN: &[u8] = b"wobbegong/clearing-transition/v2";

#[derive(Debug, Error)]
pub enum ClearingError {
    #[error("invalid clearing configuration: {0}")]
    InvalidConfiguration(String),
    #[error("clearing engine is frozen after unresolved durable-state divergence")]
    Frozen,
    #[error("repository failure: {0}")]
    Persistence(#[from] StoreError),
    #[error("repository outcome was ambiguous and could not be resolved: {0}")]
    UnresolvedPersistence(String),
    #[error("durable repository diverged from the engine's expected state")]
    PersistenceDivergence,
    #[error("snapshot serialization failed: {0}")]
    Serialization(String),
    #[error("persisted clearing state is corrupt: {0}")]
    CorruptState(String),
    #[error("persisted envelope has {got} bytes, exceeding the maximum {maximum}")]
    PersistedEnvelopeTooLarge { got: usize, maximum: usize },

    #[error("redemption contains no notes")]
    EmptyRedemption,
    #[error("redemption has {got} notes, exceeding the maximum {maximum}")]
    TooManyNotes { got: usize, maximum: usize },
    #[error("redemption processing charge is {got} bytes, exceeding the maximum {maximum}")]
    RedemptionRequestTooLarge { got: usize, maximum: usize },
    #[error("redemption requires {got} crypto-work units, exceeding the maximum {maximum}")]
    RedemptionCryptoWorkExceeded { got: usize, maximum: usize },
    #[error("redemption federation does not match this clearing service")]
    WrongFederation,
    #[error("redemption policy epoch does not match the active policy")]
    WrongPolicyEpoch,
    #[error("unsupported canonical note version {0}")]
    UnsupportedNoteVersion(u16),
    #[error("note {index} has an invalid typed resource class")]
    InvalidResourceClass { index: usize },
    #[error("note {index} has zero denomination")]
    ZeroDenomination { index: usize },
    #[error("note {index} passed its source/backing terminal horizon {terminal_horizon}")]
    NoteTerminalHorizonPassed { index: usize, terminal_horizon: u64 },
    #[error("note {index} has a zero backing horizon")]
    InvalidBackingHorizon { index: usize },
    #[error("redemption request expired at {expiry}")]
    RequestExpired { expiry: u64 },
    #[error("redemption request lifetime {lifetime} exceeds maximum {maximum}")]
    RequestLifetimeTooLong { lifetime: u64, maximum: u64 },
    #[error("authenticated time {now} precedes durable watermark {watermark}")]
    AuthenticatedTimeRollback { now: u64, watermark: u64 },
    #[error("authenticated authority epoch {supplied} precedes durable watermark {watermark}")]
    AuthenticatedAuthorityEpochRollback { supplied: u64, watermark: u64 },
    #[error("authenticated acceptance time must be nonzero")]
    ZeroAuthenticatedTime,
    #[error("authenticated time authority epoch must be nonzero")]
    ZeroAuthenticatedTimeAuthorityEpoch,
    #[error("authenticated time evidence is empty")]
    EmptyAuthenticatedTimeEvidence,
    #[error("authenticated time evidence has {got} bytes, exceeding the hard maximum {maximum}")]
    AuthenticatedTimeEvidenceTooLarge { got: usize, maximum: usize },
    #[error("authenticated time evidence does not verify over the exact redemption transition")]
    InvalidAuthenticatedTimeEvidence,
    #[error("destination identifier is malformed or too long")]
    InvalidDestination,
    #[error("{field} length {length} is outside 1..={maximum}")]
    InvalidBlobLength {
        field: &'static str,
        length: usize,
        maximum: usize,
    },
    #[error("note {index} has an invalid threshold mint signature")]
    InvalidNoteSignature { index: usize },
    #[error("note {index} does not open its redemption-key commitment")]
    InvalidRedemptionKeyOpening { index: usize },
    #[error("note {index} has an invalid holder binding signature")]
    InvalidHolderSignature { index: usize },
    #[error("challenge is invalid, unauthenticated, or stale")]
    InvalidChallenge,
    #[error("fresh challenge was already used by another semantic request")]
    ChallengeAlreadyUsed,
    #[error("note {index} is outside the homogeneous clearing horizon")]
    MixedHorizon { index: usize },
    #[error("same note/nullifier occurs more than once in this redemption")]
    DuplicateNullifier,
    #[error("note nullifier has already been redeemed for another binding")]
    NullifierAlreadySpent,
    #[error("integer arithmetic overflow")]
    ArithmeticOverflow,
    #[error("request identifier collides with a different authorization")]
    RequestIdentifierCollision,
    #[error("authorization identifier collides with existing state")]
    AuthorizationIdentifierCollision,

    #[error("a checkpoint is sealed; new transitions are blocked until it finalizes")]
    CheckpointInProgress,
    #[error("there are no transitions newer than the last anchor-final checkpoint")]
    NothingToCheckpoint,
    #[error("there is no sealed checkpoint awaiting anchor receipts")]
    NoPendingCheckpoint,
    #[error("unsupported checkpoint schema version {0}")]
    UnsupportedCheckpointVersion(u16),
    #[error("clearing quorum certificate is invalid")]
    InvalidClearingQuorumCertificate,
    #[error("checkpoint snapshot cannot be decoded: {0}")]
    InvalidCheckpointSnapshot(String),
    #[error("checkpoint snapshot has {got} bytes, exceeding the maximum {maximum}")]
    CheckpointSnapshotTooLarge { got: usize, maximum: usize },
    #[error("checkpoint epochs or federation do not match configuration")]
    CheckpointConfigurationMismatch,
    #[error("checkpoint header does not match its retained state")]
    CheckpointStateMismatch,
    #[error("checkpoint retained state does not match the authenticated state root")]
    CheckpointStateRootMismatch,
    #[error("anchor {0:?} is not in the configured roster")]
    UnknownAnchor(AnchorId),
    #[error("anchor {0:?} supplied more than one receipt")]
    DuplicateAnchorReceipt(AnchorId),
    #[error("checkpoint has {got} anchor receipts, exceeding the roster maximum {maximum}")]
    TooManyAnchorReceipts { got: usize, maximum: usize },
    #[error("anchor receipt from {0:?} is bound to the wrong checkpoint")]
    AnchorReceiptBindingMismatch(AnchorId),
    #[error("anchor receipt signature from {0:?} is invalid")]
    InvalidAnchorReceipt(AnchorId),
    #[error("only {got} distinct anchor receipts were valid; {required} are required")]
    InsufficientAnchorReceipts { got: usize, required: usize },
    #[error("anchor {0:?} was observed more than once")]
    DuplicateAnchorObservation(AnchorId),
    #[error("only {got} of {required} configured anchors were accounted for")]
    IncompleteAnchorObservations { got: usize, required: usize },
    #[error(
        "latest checkpoint cannot be established within fault bounds ({unavailable} unavailable, {invalid} invalid)"
    )]
    LatestCheckpointCannotBeEstablished { unavailable: usize, invalid: usize },
    #[error("conflicting finalized checkpoints exist at sequence {sequence}")]
    ConflictingFinalizedCheckpoints { sequence: u64 },
    #[error("recovered checkpoint is not a direct descendant of local anchor-final state")]
    RecoveryDoesNotExtendLocalFinal,
    #[error("recovered checkpoint would roll back local anchor-final state")]
    RecoveryRollback,
    #[error("recovered checkpoint state does not append to the local state prefix")]
    RecoveryDoesNotExtendLocalState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedEnvelope {
    state: ClearingState,
    last_anchor_final_sequence: u64,
    last_anchor_final_checkpoint_hash: Digest,
    last_finalized_checkpoint: Option<FinalizedCheckpoint>,
    pending_checkpoint: Option<CheckpointPackage>,
}

pub struct ClearingEngine<V, R> {
    hooks: V,
    repository: R,
    envelope: PersistedEnvelope,
    repository_revision: Option<u64>,
    persisted_bytes: Option<Vec<u8>>,
    frozen: bool,
}

impl<V: VerificationHooks, R: StateRepository> ClearingEngine<V, R> {
    /// Open an existing snapshot or atomically establish deterministic genesis in
    /// an empty repository.  The supplied config is a pin: persisted epochs and
    /// rosters must match it exactly.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid configuration, repository failure, corrupt
    /// or incompatible persisted state, or an unresolved genesis commit.
    pub fn open(
        config: ClearingConfig,
        hooks: V,
        mut repository: R,
    ) -> Result<Self, ClearingError> {
        config
            .validate()
            .map_err(ClearingError::InvalidConfiguration)?;
        let loaded = repository.load()?;

        if let Some(snapshot) = loaded {
            validate_persisted_envelope_size(&snapshot.bytes, config.max_persisted_envelope_bytes)?;
            let envelope: PersistedEnvelope = serde_json::from_slice(&snapshot.bytes)
                .map_err(|error| ClearingError::CorruptState(error.to_string()))?;
            if envelope.state.config != config {
                return Err(ClearingError::CheckpointConfigurationMismatch);
            }
            let engine = Self {
                hooks,
                repository,
                envelope,
                repository_revision: Some(snapshot.revision),
                persisted_bytes: Some(snapshot.bytes),
                frozen: false,
            };
            engine.validate_loaded_envelope()?;
            return Ok(engine);
        }

        let genesis_hash = hooks.digest(GENESIS_DOMAIN, &config.canonical_bytes());
        let state = ClearingState {
            config,
            transition_sequence: 0,
            transition_chain_hash: genesis_hash,
            time_watermark: 0,
            time_authority_epoch_watermark: 0,
            nullifiers: BTreeMap::default(),
            used_challenges: BTreeMap::default(),
            replays: BTreeMap::default(),
            authorizations: BTreeMap::default(),
        };
        let envelope = PersistedEnvelope {
            state,
            last_anchor_final_sequence: 0,
            last_anchor_final_checkpoint_hash: Digest::ZERO,
            last_finalized_checkpoint: None,
            pending_checkpoint: None,
        };
        let mut engine = Self {
            hooks,
            repository,
            envelope: envelope.clone(),
            repository_revision: None,
            persisted_bytes: None,
            frozen: false,
        };
        engine.commit_envelope(envelope)?;
        Ok(engine)
    }

    pub fn state(&self) -> &ClearingState {
        &self.envelope.state
    }

    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    pub fn pending_checkpoint(&self) -> Option<&CheckpointPackage> {
        self.envelope.pending_checkpoint.as_ref()
    }

    pub fn last_finalized_checkpoint(&self) -> Option<&FinalizedCheckpoint> {
        self.envelope.last_finalized_checkpoint.as_ref()
    }

    pub fn last_anchor_final_sequence(&self) -> u64 {
        self.envelope.last_anchor_final_sequence
    }

    /// Returns the durable component-wise authenticated-time floor.
    pub fn authenticated_time_watermark(&self) -> AuthenticatedTimeWatermark {
        AuthenticatedTimeWatermark {
            unix_seconds: self.envelope.state.time_watermark,
            authority_epoch: self.envelope.state.time_authority_epoch_watermark,
        }
    }

    pub fn into_parts(self) -> (V, R) {
        (self.hooks, self.repository)
    }

    pub fn authorization(&self, id: &AuthorizationId) -> Option<AuthorizationView> {
        self.envelope
            .state
            .authorizations
            .get(id)
            .cloned()
            .map(|record| self.authorization_view(record))
    }

    /// Destination- and purpose-independent nullifier for an immutable canonical
    /// bearer-note message.
    pub fn derive_nullifier(&self, note: &crate::BearerNote) -> Nullifier {
        Nullifier(
            self.hooks
                .digest(NULLIFIER_DOMAIN, &note.canonical_message())
                .0,
        )
    }

    /// Construct the exact holder-signed binding.  This helper allows wallets to
    /// populate holder signatures without duplicating canonicalization logic.
    ///
    /// # Errors
    ///
    /// Returns an error when the request exceeds the configured aggregate note,
    /// byte, or verification-work budget.
    pub fn redemption_binding(
        &self,
        request: &RedemptionRequest,
    ) -> Result<RedemptionBinding, ClearingError> {
        validate_redemption_budget(&self.envelope.state.config, request)?;
        let mut nullifiers: Vec<_> = request
            .notes
            .iter()
            .map(|presented| self.derive_nullifier(&presented.note))
            .collect();
        nullifiers.sort_unstable();
        let token_set_digest = self.token_set_digest(&nullifiers);
        Ok(RedemptionBinding {
            federation_id: request.federation_id,
            policy_epoch: request.policy_epoch,
            sorted_token_set_digest: token_set_digest,
            purpose: request.purpose,
            output_commitment: request.output_commitment,
            destination: request.destination.clone(),
            challenge: request.challenge.clone(),
            request_expiry: request.request_expiry,
            response_encryption_key: request.response_encryption_key.clone(),
        })
    }

    /// Verifies and atomically records one redemption.
    ///
    /// The mandatory verification hook authenticates `time` over the complete
    /// semantic transition. The durable component-wise watermark rejects either
    /// clock or authority-epoch rollback on fresh transitions. An exact retained
    /// replay remains available without re-verifying time or changing the fence.
    ///
    /// # Errors
    ///
    /// Returns an error when request bounds, cryptographic evidence, freshness,
    /// uniqueness, checkpoint state, arithmetic, or durable persistence checks
    /// fail. Failed redemptions do not publish a transition.
    #[allow(clippy::too_many_lines)]
    pub fn redeem(
        &mut self,
        request: &RedemptionRequest,
        time: &AuthenticatedClearingTime,
    ) -> Result<AuthorizationView, ClearingError> {
        self.ensure_mutable()?;
        let config = &self.envelope.state.config;
        // This is deliberately the first request-dependent gate. It runs before
        // per-note canonical allocation, hashing, signature verification, or the
        // semantic replay lookup, so a bloated exact replay cannot evade it.
        validate_redemption_budget(config, request)?;
        if time.evidence.len() > HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES {
            return Err(ClearingError::AuthenticatedTimeEvidenceTooLarge {
                got: time.evidence.len(),
                maximum: HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES,
            });
        }
        if request.federation_id != config.federation_id {
            return Err(ClearingError::WrongFederation);
        }
        if request.policy_epoch != config.policy_epoch {
            return Err(ClearingError::WrongPolicyEpoch);
        }
        if !request.destination.validate() {
            return Err(ClearingError::InvalidDestination);
        }
        validate_blob(
            &request.challenge,
            config.max_crypto_blob_length,
            "challenge",
        )?;
        validate_blob(
            &request.response_encryption_key,
            config.max_crypto_blob_length,
            "response encryption key",
        )?;
        let mut nullifier_set = BTreeSet::new();
        let mut amount = 0u64;
        let mut horizon: Option<Horizon> = None;
        for (index, presented) in request.notes.iter().enumerate() {
            let note = &presented.note;
            if !config
                .supported_canonical_versions
                .contains(&note.canonical_version)
            {
                return Err(ClearingError::UnsupportedNoteVersion(
                    note.canonical_version,
                ));
            }
            if note.federation_id != config.federation_id {
                return Err(ClearingError::WrongFederation);
            }
            if !note.resource_class.validate() {
                return Err(ClearingError::InvalidResourceClass { index });
            }
            if note.denomination == 0 {
                return Err(ClearingError::ZeroDenomination { index });
            }
            if note.backing_horizon == 0 {
                return Err(ClearingError::InvalidBackingHorizon { index });
            }
            validate_blob(
                &note.threshold_signature,
                config.max_crypto_blob_length,
                "threshold mint signature",
            )?;
            validate_blob(
                &presented.redemption_public_key,
                config.max_crypto_blob_length,
                "redemption public key",
            )?;
            validate_blob(
                &presented.commitment_opening,
                config.max_crypto_blob_length,
                "redemption key opening",
            )?;
            validate_blob(
                &presented.holder_signature,
                config.max_crypto_blob_length,
                "holder signature",
            )?;
            let message = note.canonical_message();
            if !self.hooks.verify_note_signature(
                &note.mint_key_id,
                &message,
                &note.threshold_signature,
            ) {
                return Err(ClearingError::InvalidNoteSignature { index });
            }
            if !self.hooks.verify_redemption_key_opening(
                &note.redemption_public_key_commitment,
                &presented.redemption_public_key,
                &presented.commitment_opening,
            ) {
                return Err(ClearingError::InvalidRedemptionKeyOpening { index });
            }

            let note_horizon = Horizon::from_note(note);
            if let Some(expected) = &horizon {
                if expected != &note_horizon {
                    return Err(ClearingError::MixedHorizon { index });
                }
            } else {
                horizon = Some(note_horizon);
            }
            amount = amount
                .checked_add(note.denomination)
                .ok_or(ClearingError::ArithmeticOverflow)?;
            if !nullifier_set.insert(self.derive_nullifier(note)) {
                return Err(ClearingError::DuplicateNullifier);
            }
        }

        let nullifiers: Vec<_> = nullifier_set.into_iter().collect();
        let binding = RedemptionBinding {
            federation_id: request.federation_id,
            policy_epoch: request.policy_epoch,
            sorted_token_set_digest: self.token_set_digest(&nullifiers),
            purpose: request.purpose,
            output_commitment: request.output_commitment,
            destination: request.destination.clone(),
            challenge: request.challenge.clone(),
            request_expiry: request.request_expiry,
            response_encryption_key: request.response_encryption_key.clone(),
        };
        let binding_bytes = binding.canonical_bytes();
        for (index, presented) in request.notes.iter().enumerate() {
            if !self.hooks.verify_holder_signature(
                &presented.redemption_public_key,
                &binding_bytes,
                &presented.holder_signature,
            ) {
                return Err(ClearingError::InvalidHolderSignature { index });
            }
        }

        // Signature bytes are deliberately excluded: multiple valid encodings of
        // the same signature cannot create multiple semantic requests.
        let request_id = RequestId(self.hooks.digest(REQUEST_ID_DOMAIN, &binding_bytes).0);
        if let Some(existing_id) = self.envelope.state.replays.get(&request_id) {
            let existing = self
                .envelope
                .state
                .authorizations
                .get(existing_id)
                .ok_or_else(|| {
                    ClearingError::CorruptState(
                        "replay entry has no authorization record".to_string(),
                    )
                })?
                .clone();
            if existing.request_id != request_id {
                return Err(ClearingError::RequestIdentifierCollision);
            }
            return Ok(self.authorization_view(existing));
        }

        // Freshness constrains creation of a new transition, not retrieval of an
        // already committed idempotent outcome.  All signatures and the complete
        // semantic binding were still reverified before the replay lookup above.
        let now = time.unix_seconds;
        if now == 0 {
            return Err(ClearingError::ZeroAuthenticatedTime);
        }
        if time.authority_epoch == 0 {
            return Err(ClearingError::ZeroAuthenticatedTimeAuthorityEpoch);
        }
        if time.evidence.is_empty() {
            return Err(ClearingError::EmptyAuthenticatedTimeEvidence);
        }
        if now < self.envelope.state.time_watermark {
            return Err(ClearingError::AuthenticatedTimeRollback {
                now,
                watermark: self.envelope.state.time_watermark,
            });
        }
        if time.authority_epoch < self.envelope.state.time_authority_epoch_watermark {
            return Err(ClearingError::AuthenticatedAuthorityEpochRollback {
                supplied: time.authority_epoch,
                watermark: self.envelope.state.time_authority_epoch_watermark,
            });
        }
        if now >= request.request_expiry {
            return Err(ClearingError::RequestExpired {
                expiry: request.request_expiry,
            });
        }
        let request_lifetime = request.request_expiry - now;
        if request_lifetime > config.max_request_lifetime {
            return Err(ClearingError::RequestLifetimeTooLong {
                lifetime: request_lifetime,
                maximum: config.max_request_lifetime,
            });
        }
        for (index, presented) in request.notes.iter().enumerate() {
            let terminal_horizon = presented.note.expiry.min(presented.note.backing_horizon);
            if now >= terminal_horizon {
                return Err(ClearingError::NoteTerminalHorizonPassed {
                    index,
                    terminal_horizon,
                });
            }
        }
        if !self.hooks.verify_challenge(
            &request.federation_id,
            &request.challenge,
            request.request_expiry,
            now,
        ) {
            return Err(ClearingError::InvalidChallenge);
        }
        let challenge_id = self.hooks.digest(CHALLENGE_ID_DOMAIN, &request.challenge);
        if self
            .envelope
            .state
            .used_challenges
            .contains_key(&challenge_id)
        {
            return Err(ClearingError::ChallengeAlreadyUsed);
        }

        for nullifier in &nullifiers {
            if self.envelope.state.nullifiers.contains_key(nullifier) {
                return Err(ClearingError::NullifierAlreadySpent);
            }
        }
        // Sealing blocks only a new transition; authenticated exact replay above
        // remains available during the anchor round.
        if self.envelope.pending_checkpoint.is_some() {
            return Err(ClearingError::CheckpointInProgress);
        }

        let authorization_id =
            AuthorizationId(self.hooks.digest(AUTHORIZATION_ID_DOMAIN, &binding_bytes).0);
        if self
            .envelope
            .state
            .authorizations
            .contains_key(&authorization_id)
        {
            return Err(ClearingError::AuthorizationIdentifierCollision);
        }
        let sequence = self
            .envelope
            .state
            .transition_sequence
            .checked_add(1)
            .ok_or(ClearingError::ArithmeticOverflow)?;
        let horizon = horizon.ok_or_else(|| {
            ClearingError::CorruptState("validated redemption has no horizon".into())
        })?;
        let timed_redemption = canonical_timed_redemption(
            config,
            &self.envelope.state.transition_chain_hash,
            sequence,
            request_id,
            authorization_id,
            &binding,
            &nullifiers,
            amount,
            &horizon,
            time,
        );
        let Some(time_evidence_commitment) = self
            .hooks
            .verify_authenticated_time(&timed_redemption, time)
        else {
            return Err(ClearingError::InvalidAuthenticatedTimeEvidence);
        };
        if time_evidence_commitment == Digest::ZERO {
            return Err(ClearingError::InvalidAuthenticatedTimeEvidence);
        }
        let response_key_commitment = self
            .hooks
            .digest(RESPONSE_KEY_DOMAIN, &request.response_encryption_key);
        let record = AuthorizationRecord {
            authorization_id,
            request_id,
            nullifiers: nullifiers.clone(),
            amount,
            accepted_at: now,
            accepted_authority_epoch: time.authority_epoch,
            accepted_time_evidence_commitment: time_evidence_commitment,
            horizon,
            purpose: request.purpose,
            output_commitment: request.output_commitment,
            destination: request.destination.clone(),
            response_key_commitment,
            transition_sequence: sequence,
        };

        let mut next = self.envelope.clone();
        next.state.transition_sequence = sequence;
        next.state.time_watermark = now;
        next.state.time_authority_epoch_watermark = time.authority_epoch;
        let mut transition = Encoder::new();
        transition.string("wobbegong/authorization-transition/v2");
        transition.item(&next.state.transition_chain_hash);
        transition.item(&record);
        next.state.transition_chain_hash =
            self.hooks.digest(TRANSITION_DOMAIN, &transition.finish());
        for nullifier in nullifiers {
            next.state.nullifiers.insert(
                nullifier,
                NullifierRecord {
                    request_id,
                    authorization_id,
                    transition_sequence: sequence,
                },
            );
        }
        next.state.replays.insert(request_id, authorization_id);
        next.state.used_challenges.insert(challenge_id, request_id);
        next.state
            .authorizations
            .insert(authorization_id, record.clone());

        self.commit_envelope(next)?;
        Ok(self.authorization_view(record))
    }

    pub fn current_state_root(&self) -> Digest {
        state_root(&self.hooks, &self.envelope.state)
    }

    /// Deterministic checkpoint header for clearing quorum members to sign.
    ///
    /// # Errors
    ///
    /// Returns an error if the engine is frozen, a checkpoint is already in
    /// progress, or no transition exists beyond the latest anchor-final state.
    pub fn checkpoint_candidate(&self) -> Result<Checkpoint, ClearingError> {
        self.ensure_mutable()?;
        if self.envelope.pending_checkpoint.is_some() {
            return Err(ClearingError::CheckpointInProgress);
        }
        if self.envelope.state.transition_sequence <= self.envelope.last_anchor_final_sequence {
            return Err(ClearingError::NothingToCheckpoint);
        }
        let config = &self.envelope.state.config;
        Ok(Checkpoint {
            schema_version: 1,
            federation_id: config.federation_id,
            state_sequence: self.envelope.state.transition_sequence,
            previous_checkpoint_hash: self.envelope.last_anchor_final_checkpoint_hash,
            full_state_root: state_root(&self.hooks, &self.envelope.state),
            transition_chain_hash: self.envelope.state.transition_chain_hash,
            clearing_epoch: config.clearing_epoch,
            mint_epoch: config.mint_epoch,
            policy_epoch: config.policy_epoch,
            anchor_epoch: config.anchor_policy.anchor_epoch,
        })
    }

    /// Persistently seals the current state before exposing an anchor package.
    /// New transitions are blocked until that exact package finalizes.
    ///
    /// # Errors
    ///
    /// Returns an error when no checkpoint can be created, the quorum
    /// certificate is invalid, serialization exceeds configured bounds, or the
    /// sealed package cannot be persisted.
    pub fn seal_checkpoint(
        &mut self,
        clearing_quorum_certificate: Vec<u8>,
    ) -> Result<CheckpointPackage, ClearingError> {
        let checkpoint = self.checkpoint_candidate()?;
        validate_blob(
            &clearing_quorum_certificate,
            self.envelope.state.config.max_crypto_blob_length,
            "clearing quorum certificate",
        )?;
        if !self.hooks.verify_clearing_quorum_certificate(
            &checkpoint.canonical_bytes(),
            &clearing_quorum_certificate,
        ) {
            return Err(ClearingError::InvalidClearingQuorumCertificate);
        }
        let state_snapshot = serde_json::to_vec(&self.envelope.state)
            .map_err(|error| ClearingError::Serialization(error.to_string()))?;
        crate::checkpoint::validate_checkpoint_snapshot_size(
            &state_snapshot,
            self.envelope.state.config.max_checkpoint_snapshot_bytes,
        )?;
        let package = CheckpointPackage {
            checkpoint,
            state_snapshot,
            clearing_quorum_certificate,
        };
        let mut next = self.envelope.clone();
        next.pending_checkpoint = Some(package.clone());
        self.commit_envelope(next)?;
        Ok(package)
    }

    /// Apply anchor-finality only after a distinct valid threshold is durable.
    ///
    /// # Errors
    ///
    /// Returns an error when there is no pending package, receipts are invalid
    /// or insufficient, the engine is frozen, or persistence fails.
    pub fn finalize_checkpoint(
        &mut self,
        receipts: Vec<AnchorReceipt>,
    ) -> Result<FinalizedCheckpoint, ClearingError> {
        self.ensure_mutable()?;
        let package = self
            .envelope
            .pending_checkpoint
            .as_ref()
            .ok_or(ClearingError::NoPendingCheckpoint)?;
        let maximum = self.envelope.state.config.anchor_policy.roster.len();
        if receipts.len() > maximum {
            return Err(ClearingError::TooManyAnchorReceipts {
                got: receipts.len(),
                maximum,
            });
        }
        let package = package.clone();
        let mut finalized = FinalizedCheckpoint { package, receipts };
        finalized.receipts.sort_by_key(|receipt| receipt.anchor_id);
        validate_finalized_checkpoint(&self.envelope.state.config, &self.hooks, &finalized)?;

        let digest = checkpoint_digest(&self.hooks, &finalized.package.checkpoint);
        let mut next = self.envelope.clone();
        next.last_anchor_final_sequence = finalized.package.checkpoint.state_sequence;
        next.last_anchor_final_checkpoint_hash = digest;
        next.last_finalized_checkpoint = Some(finalized.clone());
        next.pending_checkpoint = None;
        self.commit_envelope(next)?;
        Ok(finalized)
    }

    /// Install one directly-descending, independently validated anchor-final
    /// checkpoint.  Callers recovering multiple epochs must apply the retained
    /// chain in order; the direct-parent rule prevents silent fork jumps.
    ///
    /// # Errors
    ///
    /// Returns an error when the checkpoint or retained state is invalid, does
    /// not directly extend local final state, would roll state back, or cannot be
    /// persisted.
    pub fn install_recovered_checkpoint(
        &mut self,
        finalized: FinalizedCheckpoint,
    ) -> Result<(), ClearingError> {
        self.ensure_mutable()?;
        let recovered_state =
            validate_finalized_checkpoint(&self.envelope.state.config, &self.hooks, &finalized)?;
        self.validate_state_indexes(&recovered_state)?;
        let checkpoint = &finalized.package.checkpoint;
        let digest = checkpoint_digest(&self.hooks, checkpoint);
        if digest == self.envelope.last_anchor_final_checkpoint_hash {
            if checkpoint.state_sequence != self.envelope.last_anchor_final_sequence
                || !state_extends_prefix(&recovered_state, &self.envelope.state)
            {
                return Err(ClearingError::RecoveryDoesNotExtendLocalState);
            }
            return Ok(());
        }
        if checkpoint.state_sequence <= self.envelope.last_anchor_final_sequence {
            return Err(ClearingError::RecoveryRollback);
        }
        if checkpoint.previous_checkpoint_hash != self.envelope.last_anchor_final_checkpoint_hash {
            return Err(ClearingError::RecoveryDoesNotExtendLocalFinal);
        }
        if !state_extends_prefix(&self.envelope.state, &recovered_state) {
            return Err(ClearingError::RecoveryDoesNotExtendLocalState);
        }

        let mut next = self.envelope.clone();
        next.state = recovered_state;
        next.last_anchor_final_sequence = checkpoint.state_sequence;
        next.last_anchor_final_checkpoint_hash = digest;
        next.last_finalized_checkpoint = Some(finalized);
        next.pending_checkpoint = None;
        self.commit_envelope(next)
    }

    fn authorization_view(&self, record: AuthorizationRecord) -> AuthorizationView {
        let finality = if record.transition_sequence <= self.envelope.last_anchor_final_sequence {
            Finality::AnchorFinal
        } else {
            Finality::Provisional
        };
        AuthorizationView { record, finality }
    }

    fn token_set_digest(&self, sorted_nullifiers: &[Nullifier]) -> Digest {
        let mut encoder = Encoder::new();
        encoder.string("wobbegong/sorted-token-set/v1");
        encoder.sequence(sorted_nullifiers);
        self.hooks.digest(TOKEN_SET_DOMAIN, &encoder.finish())
    }

    fn ensure_mutable(&self) -> Result<(), ClearingError> {
        if self.frozen {
            Err(ClearingError::Frozen)
        } else {
            Ok(())
        }
    }

    fn commit_envelope(&mut self, next: PersistedEnvelope) -> Result<(), ClearingError> {
        self.ensure_mutable()?;
        let intended = serde_json::to_vec(&next)
            .map_err(|error| ClearingError::Serialization(error.to_string()))?;
        validate_persisted_envelope_size(
            &intended,
            next.state.config.max_persisted_envelope_bytes,
        )?;
        match self
            .repository
            .compare_and_swap(self.repository_revision, &intended)
        {
            Ok(revision) => {
                self.envelope = next;
                self.repository_revision = Some(revision);
                self.persisted_bytes = Some(intended);
                Ok(())
            }
            Err(commit_error) => match self.repository.load() {
                Ok(Some(observed)) if observed.bytes == intended => {
                    // The atomic write committed before an ambiguous transport or
                    // process error.  Adopt only after byte-for-byte confirmation.
                    self.envelope = next;
                    self.repository_revision = Some(observed.revision);
                    self.persisted_bytes = Some(observed.bytes);
                    Ok(())
                }
                Ok(observed) if self.matches_current_snapshot(observed.as_ref()) => {
                    Err(ClearingError::Persistence(commit_error))
                }
                Ok(_) => {
                    self.frozen = true;
                    Err(ClearingError::PersistenceDivergence)
                }
                Err(load_error) => {
                    self.frozen = true;
                    Err(ClearingError::UnresolvedPersistence(format!(
                        "commit: {commit_error}; reload: {load_error}"
                    )))
                }
            },
        }
    }

    fn matches_current_snapshot(&self, observed: Option<&crate::StoredSnapshot>) -> bool {
        match (observed, &self.persisted_bytes, self.repository_revision) {
            (None, None, None) => true,
            (Some(observed), Some(bytes), Some(revision)) => {
                observed.revision == revision && observed.bytes == *bytes
            }
            _ => false,
        }
    }

    fn validate_loaded_envelope(&self) -> Result<(), ClearingError> {
        let envelope = &self.envelope;
        if envelope.last_anchor_final_sequence > envelope.state.transition_sequence {
            return Err(ClearingError::CorruptState(
                "anchor-final sequence exceeds state sequence".into(),
            ));
        }
        self.validate_state_indexes(&envelope.state)?;

        match &envelope.last_finalized_checkpoint {
            Some(finalized) => {
                let finalized_state =
                    validate_finalized_checkpoint(&envelope.state.config, &self.hooks, finalized)?;
                self.validate_state_indexes(&finalized_state)?;
                let checkpoint = &finalized.package.checkpoint;
                if checkpoint.state_sequence != envelope.last_anchor_final_sequence
                    || checkpoint_digest(&self.hooks, checkpoint)
                        != envelope.last_anchor_final_checkpoint_hash
                {
                    return Err(ClearingError::CorruptState(
                        "last-final checkpoint metadata mismatch".into(),
                    ));
                }
                if !state_extends_prefix(&finalized_state, &envelope.state) {
                    return Err(ClearingError::CorruptState(
                        "current state does not append to the retained last-final checkpoint"
                            .into(),
                    ));
                }
            }
            None => {
                if envelope.last_anchor_final_sequence != 0
                    || envelope.last_anchor_final_checkpoint_hash != Digest::ZERO
                {
                    return Err(ClearingError::CorruptState(
                        "non-genesis finality metadata has no retained checkpoint".into(),
                    ));
                }
            }
        }

        if let Some(package) = &envelope.pending_checkpoint {
            let retained = self.validate_checkpoint_package(package)?;
            if retained != envelope.state
                || package.checkpoint.previous_checkpoint_hash
                    != envelope.last_anchor_final_checkpoint_hash
            {
                return Err(ClearingError::CorruptState(
                    "sealed checkpoint does not exactly represent current state".into(),
                ));
            }
        }
        Ok(())
    }

    fn validate_checkpoint_package(
        &self,
        package: &CheckpointPackage,
    ) -> Result<ClearingState, ClearingError> {
        let config = &self.envelope.state.config;
        crate::checkpoint::validate_checkpoint_snapshot_size(
            &package.state_snapshot,
            config.max_checkpoint_snapshot_bytes,
        )?;
        validate_checkpoint_header(config, &package.checkpoint)?;
        validate_blob(
            &package.clearing_quorum_certificate,
            config.max_crypto_blob_length,
            "clearing quorum certificate",
        )?;
        if !self.hooks.verify_clearing_quorum_certificate(
            &package.checkpoint.canonical_bytes(),
            &package.clearing_quorum_certificate,
        ) {
            return Err(ClearingError::InvalidClearingQuorumCertificate);
        }
        let state: ClearingState = serde_json::from_slice(&package.state_snapshot)
            .map_err(|error| ClearingError::InvalidCheckpointSnapshot(error.to_string()))?;
        if state.config != *config {
            return Err(ClearingError::CheckpointConfigurationMismatch);
        }
        if state.transition_sequence != package.checkpoint.state_sequence
            || state.transition_chain_hash != package.checkpoint.transition_chain_hash
        {
            return Err(ClearingError::CheckpointStateMismatch);
        }
        if state_root(&self.hooks, &state) != package.checkpoint.full_state_root {
            return Err(ClearingError::CheckpointStateRootMismatch);
        }
        Ok(state)
    }

    #[allow(clippy::too_many_lines)]
    fn validate_state_indexes(&self, state: &ClearingState) -> Result<(), ClearingError> {
        let expected_transition_count = u64::try_from(state.authorizations.len())
            .map_err(|_| ClearingError::CorruptState("too many transitions".into()))?;
        if expected_transition_count != state.transition_sequence {
            return Err(ClearingError::CorruptState(
                "transition sequence does not match authorization count".into(),
            ));
        }
        let mut seen_sequences = BTreeSet::new();
        for (authorization_id, record) in &state.authorizations {
            if authorization_id != &record.authorization_id
                || record.transition_sequence == 0
                || record.transition_sequence > state.transition_sequence
            {
                return Err(ClearingError::CorruptState(
                    "authorization key or sequence mismatch".into(),
                ));
            }
            if !seen_sequences.insert(record.transition_sequence)
                || record.nullifiers.is_empty()
                || record.amount == 0
                || record.accepted_at == 0
                || record.accepted_at > state.time_watermark
                || record.accepted_authority_epoch == 0
                || record.accepted_authority_epoch > state.time_authority_epoch_watermark
                || record.accepted_time_evidence_commitment == Digest::ZERO
                || record.accepted_at >= record.horizon.terminal_horizon()
                || record.horizon.federation_id != state.config.federation_id
                || record.horizon.backing_horizon == 0
                || !record.horizon.resource_class.validate()
                || !record.destination.validate()
            {
                return Err(ClearingError::CorruptState(
                    "authorization has invalid content or duplicate transition sequence".into(),
                ));
            }
            if state.replays.get(&record.request_id) != Some(authorization_id) {
                return Err(ClearingError::CorruptState(
                    "authorization replay index mismatch".into(),
                ));
            }
            if !record
                .nullifiers
                .windows(2)
                .all(|window| window[0] < window[1])
            {
                return Err(ClearingError::CorruptState(
                    "authorization nullifiers are not strictly sorted".into(),
                ));
            }
            for nullifier in &record.nullifiers {
                let indexed = state.nullifiers.get(nullifier).ok_or_else(|| {
                    ClearingError::CorruptState("authorization nullifier is not indexed".into())
                })?;
                if indexed.request_id != record.request_id
                    || indexed.authorization_id != *authorization_id
                    || indexed.transition_sequence != record.transition_sequence
                {
                    return Err(ClearingError::CorruptState(
                        "nullifier index points at different authorization".into(),
                    ));
                }
            }
        }
        if state.replays.len() != state.authorizations.len() {
            return Err(ClearingError::CorruptState(
                "replay and authorization index cardinality differs".into(),
            ));
        }
        if state.used_challenges.len() != state.authorizations.len()
            || state
                .used_challenges
                .values()
                .any(|request_id| !state.replays.contains_key(request_id))
        {
            return Err(ClearingError::CorruptState(
                "challenge-use index mismatch".into(),
            ));
        }
        let indexed_nullifiers: usize = state
            .authorizations
            .values()
            .map(|record| record.nullifiers.len())
            .sum();
        if indexed_nullifiers != state.nullifiers.len() {
            return Err(ClearingError::CorruptState(
                "orphan nullifier index entry".into(),
            ));
        }
        if seen_sequences
            .iter()
            .copied()
            .ne(1..=state.transition_sequence)
        {
            return Err(ClearingError::CorruptState(
                "transition sequence contains a gap".into(),
            ));
        }

        let mut chain = self
            .hooks
            .digest(GENESIS_DOMAIN, &state.config.canonical_bytes());
        let mut records: Vec<_> = state.authorizations.values().collect();
        records.sort_by_key(|record| record.transition_sequence);
        let mut accepted_at_watermark = 0;
        let mut accepted_authority_epoch_watermark = 0;
        for record in records {
            if record.accepted_at < accepted_at_watermark {
                return Err(ClearingError::CorruptState(
                    "authorization acceptance times move backward".into(),
                ));
            }
            if record.accepted_authority_epoch < accepted_authority_epoch_watermark {
                return Err(ClearingError::CorruptState(
                    "authorization authority epochs move backward".into(),
                ));
            }
            accepted_at_watermark = record.accepted_at;
            accepted_authority_epoch_watermark = record.accepted_authority_epoch;
            let mut transition = Encoder::new();
            transition.string("wobbegong/authorization-transition/v2");
            transition.item(&chain);
            transition.item(record);
            chain = self.hooks.digest(TRANSITION_DOMAIN, &transition.finish());
        }
        if chain != state.transition_chain_hash {
            return Err(ClearingError::CorruptState(
                "transition chain hash does not match retained records".into(),
            ));
        }
        if accepted_at_watermark != state.time_watermark {
            return Err(ClearingError::CorruptState(
                "time watermark does not match latest authorization acceptance time".into(),
            ));
        }
        if accepted_authority_epoch_watermark != state.time_authority_epoch_watermark {
            return Err(ClearingError::CorruptState(
                "authority-epoch watermark does not match latest authorization acceptance epoch"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn canonical_timed_redemption(
    config: &ClearingConfig,
    previous_transition_chain_hash: &Digest,
    transition_sequence: u64,
    request_id: RequestId,
    authorization_id: AuthorizationId,
    binding: &RedemptionBinding,
    nullifiers: &[Nullifier],
    amount: u64,
    horizon: &Horizon,
    time: &AuthenticatedClearingTime,
) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.string("wobbegong/clearing-authenticated-time/v1");
    encoder.item(config);
    encoder.item(previous_transition_chain_hash);
    encoder.u64(transition_sequence);
    encoder.item(&request_id);
    encoder.item(&authorization_id);
    encoder.item(binding);
    encoder.sequence(nullifiers);
    encoder.u64(amount);
    encoder.item(horizon);
    encoder.u64(time.unix_seconds);
    encoder.u64(time.authority_epoch);
    encoder.finish()
}

fn state_extends_prefix(prefix: &ClearingState, state: &ClearingState) -> bool {
    prefix.config == state.config
        && prefix.transition_sequence <= state.transition_sequence
        && prefix.time_watermark <= state.time_watermark
        && prefix.time_authority_epoch_watermark <= state.time_authority_epoch_watermark
        && (prefix.transition_sequence != state.transition_sequence
            || prefix.time_watermark == state.time_watermark)
        && (prefix.transition_sequence != state.transition_sequence
            || prefix.time_authority_epoch_watermark == state.time_authority_epoch_watermark)
        && (prefix.transition_sequence != state.transition_sequence
            || prefix.transition_chain_hash == state.transition_chain_hash)
        && map_contains_exact(&prefix.nullifiers, &state.nullifiers)
        && map_contains_exact(&prefix.used_challenges, &state.used_challenges)
        && map_contains_exact(&prefix.replays, &state.replays)
        && map_contains_exact(&prefix.authorizations, &state.authorizations)
}

fn map_contains_exact<K: Ord, V: PartialEq>(
    prefix: &BTreeMap<K, V>,
    state: &BTreeMap<K, V>,
) -> bool {
    prefix
        .iter()
        .all(|(key, value)| state.get(key) == Some(value))
}

const LENGTH_PREFIX_BYTES: usize = 4;
const NOTE_MESSAGE_DOMAIN: &str = "wobbegong/federation-note/v1";

fn validate_redemption_budget(
    config: &ClearingConfig,
    request: &RedemptionRequest,
) -> Result<(), ClearingError> {
    if request.notes.is_empty() {
        return Err(ClearingError::EmptyRedemption);
    }
    if request.notes.len() > config.max_notes_per_redemption {
        return Err(ClearingError::TooManyNotes {
            got: request.notes.len(),
            maximum: config.max_notes_per_redemption,
        });
    }

    let work = request
        .notes
        .len()
        .checked_mul(REDEMPTION_CRYPTO_WORK_PER_NOTE)
        .and_then(|work| work.checked_add(REDEMPTION_BASE_CRYPTO_WORK_UNITS))
        .ok_or(ClearingError::ArithmeticOverflow)?;
    if work > config.max_redemption_crypto_work_units {
        return Err(ClearingError::RedemptionCryptoWorkExceeded {
            got: work,
            maximum: config.max_redemption_crypto_work_units,
        });
    }

    let bytes = redemption_processing_bytes(request)?;
    if bytes > config.max_redemption_request_bytes {
        return Err(ClearingError::RedemptionRequestTooLarge {
            got: bytes,
            maximum: config.max_redemption_request_bytes,
        });
    }
    Ok(())
}

/// Deterministic charge for the attacker-controlled request plus the canonical
/// note-message material allocated during verification. Length prefixes and all
/// fixed fields are included, so many tiny notes cannot evade the aggregate cap.
fn redemption_processing_bytes(request: &RedemptionRequest) -> Result<usize, ClearingError> {
    // Federation, policy, note-count, purpose, output commitment, three variable
    // field prefixes, and request expiry.
    let mut total = 32usize
        .checked_add(8)
        .and_then(|value| value.checked_add(LENGTH_PREFIX_BYTES))
        .and_then(|value| value.checked_add(1))
        .and_then(|value| value.checked_add(32))
        .and_then(|value| value.checked_add(3 * LENGTH_PREFIX_BYTES))
        .and_then(|value| value.checked_add(8))
        .ok_or(ClearingError::ArithmeticOverflow)?;
    for length in [
        request.destination.0.len(),
        request.challenge.len(),
        request.response_encryption_key.len(),
    ] {
        total = total
            .checked_add(length)
            .ok_or(ClearingError::ArithmeticOverflow)?;
    }

    for presented in &request.notes {
        // Canonical note domain/prefix, version, federation/mint IDs, epoch,
        // resource tag, five u64 terms, three fixed digests, and four prefixes
        // for the detached signature/opening/key/holder blobs.
        let fixed_note = LENGTH_PREFIX_BYTES
            .checked_add(NOTE_MESSAGE_DOMAIN.len())
            .and_then(|value| value.checked_add(2 + 32 + 32 + 8 + 1))
            .and_then(|value| value.checked_add(5 * 8))
            .and_then(|value| value.checked_add(3 * 32))
            .and_then(|value| value.checked_add(4 * LENGTH_PREFIX_BYTES))
            .ok_or(ClearingError::ArithmeticOverflow)?;
        total = total
            .checked_add(fixed_note)
            .ok_or(ClearingError::ArithmeticOverflow)?;
        match &presented.note.resource_class {
            ResourceClass::Store { quality }
            | ResourceClass::Cpu {
                compatibility: quality,
            }
            | ResourceClass::Gpu {
                compatibility: quality,
            } => {
                total = total
                    .checked_add(LENGTH_PREFIX_BYTES)
                    .and_then(|value| value.checked_add(quality.len()))
                    .ok_or(ClearingError::ArithmeticOverflow)?;
            }
            ResourceClass::Bandwidth { lane, slo } => {
                total = total
                    .checked_add(2 * LENGTH_PREFIX_BYTES)
                    .and_then(|value| value.checked_add(lane.len()))
                    .and_then(|value| value.checked_add(slo.len()))
                    .ok_or(ClearingError::ArithmeticOverflow)?;
            }
        }
        for length in [
            presented.note.threshold_signature.len(),
            presented.redemption_public_key.len(),
            presented.commitment_opening.len(),
            presented.holder_signature.len(),
        ] {
            total = total
                .checked_add(length)
                .ok_or(ClearingError::ArithmeticOverflow)?;
        }
    }
    Ok(total)
}

fn validate_persisted_envelope_size(bytes: &[u8], maximum: usize) -> Result<(), ClearingError> {
    if bytes.len() > maximum {
        return Err(ClearingError::PersistedEnvelopeTooLarge {
            got: bytes.len(),
            maximum,
        });
    }
    Ok(())
}
