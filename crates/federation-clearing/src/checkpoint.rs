use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, Encoder};
use crate::engine::ClearingError;
use crate::model::{AnchorId, ClearingConfig, ClearingState, Digest, FederationId};
use crate::verification::VerificationHooks;

pub(crate) const CHECKPOINT_DIGEST_DOMAIN: &[u8] = b"wobbegong/checkpoint-digest/v1";
pub(crate) const STATE_ROOT_DOMAIN: &[u8] = b"wobbegong/clearing-state-root/v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub schema_version: u16,
    pub federation_id: FederationId,
    pub state_sequence: u64,
    pub previous_checkpoint_hash: Digest,
    pub full_state_root: Digest,
    pub transition_chain_hash: Digest,
    pub clearing_epoch: u64,
    pub mint_epoch: u64,
    pub policy_epoch: u64,
    pub anchor_epoch: u64,
}

impl CanonicalEncode for Checkpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/checkpoint/v1");
        encoder.u16(self.schema_version);
        encoder.item(&self.federation_id);
        encoder.u64(self.state_sequence);
        encoder.item(&self.previous_checkpoint_hash);
        encoder.item(&self.full_state_root);
        encoder.item(&self.transition_chain_hash);
        encoder.u64(self.clearing_epoch);
        encoder.u64(self.mint_epoch);
        encoder.u64(self.policy_epoch);
        encoder.u64(self.anchor_epoch);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPackage {
    pub checkpoint: Checkpoint,
    /// Complete authenticated clearing state retained by anchors (or stored in a
    /// content-addressed system they can reliably retrieve).
    pub state_snapshot: Vec<u8>,
    pub clearing_quorum_certificate: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReceipt {
    pub anchor_id: AnchorId,
    pub anchor_epoch: u64,
    pub federation_id: FederationId,
    pub checkpoint_digest: Digest,
    pub state_sequence: u64,
    pub full_state_root: Digest,
    pub signature: Vec<u8>,
}

impl AnchorReceipt {
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder.string("wobbegong/anchor-receipt/v1");
        encoder.item(&self.anchor_id);
        encoder.u64(self.anchor_epoch);
        encoder.item(&self.federation_id);
        encoder.item(&self.checkpoint_digest);
        encoder.u64(self.state_sequence);
        encoder.item(&self.full_state_root);
        encoder.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedCheckpoint {
    pub package: CheckpointPackage,
    pub receipts: Vec<AnchorReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorObservation {
    pub anchor_id: AnchorId,
    pub report: AnchorReport,
}

/// An authenticated transport must associate each report with `anchor_id`.
/// Honest available anchors are required to report their highest known finalized
/// checkpoint.  `Unavailable` covers both honest outages and Byzantine silence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorReport {
    Unavailable,
    NoFinalizedCheckpoint,
    Finalized(Box<FinalizedCheckpoint>),
}

pub(crate) fn checkpoint_digest<V: VerificationHooks>(
    hooks: &V,
    checkpoint: &Checkpoint,
) -> Digest {
    hooks.digest(CHECKPOINT_DIGEST_DOMAIN, &checkpoint.canonical_bytes())
}

pub(crate) fn state_root<V: VerificationHooks>(hooks: &V, state: &ClearingState) -> Digest {
    hooks.digest(STATE_ROOT_DOMAIN, &state.canonical_bytes())
}

/// Fully validates a final checkpoint, including its retained state, clearing
/// quorum certificate, and a distinct threshold of roster anchor receipts.
///
/// # Errors
///
/// Returns an error when the configuration, checkpoint header, retained state,
/// quorum certificate, or anchor-receipt threshold is invalid.
pub fn validate_finalized_checkpoint<V: VerificationHooks>(
    config: &ClearingConfig,
    hooks: &V,
    finalized: &FinalizedCheckpoint,
) -> Result<ClearingState, ClearingError> {
    config
        .validate()
        .map_err(ClearingError::InvalidConfiguration)?;
    let package = &finalized.package;
    let checkpoint = &package.checkpoint;

    validate_checkpoint_snapshot_size(
        &package.state_snapshot,
        config.max_checkpoint_snapshot_bytes,
    )?;
    let maximum_receipts = config.anchor_policy.roster.len();
    if finalized.receipts.len() > maximum_receipts {
        return Err(ClearingError::TooManyAnchorReceipts {
            got: finalized.receipts.len(),
            maximum: maximum_receipts,
        });
    }

    validate_checkpoint_header(config, checkpoint)?;
    validate_blob(
        &package.clearing_quorum_certificate,
        config.max_crypto_blob_length,
        "clearing quorum certificate",
    )?;
    if !hooks.verify_clearing_quorum_certificate(
        &checkpoint.canonical_bytes(),
        &package.clearing_quorum_certificate,
    ) {
        return Err(ClearingError::InvalidClearingQuorumCertificate);
    }

    let state: ClearingState = serde_json::from_slice(&package.state_snapshot)
        .map_err(|error| ClearingError::InvalidCheckpointSnapshot(error.to_string()))?;
    if state.config != *config {
        return Err(ClearingError::CheckpointConfigurationMismatch);
    }
    if state.transition_sequence != checkpoint.state_sequence
        || state.transition_chain_hash != checkpoint.transition_chain_hash
    {
        return Err(ClearingError::CheckpointStateMismatch);
    }
    if state_root(hooks, &state) != checkpoint.full_state_root {
        return Err(ClearingError::CheckpointStateRootMismatch);
    }

    let digest = checkpoint_digest(hooks, checkpoint);
    let mut distinct = BTreeSet::new();
    for receipt in &finalized.receipts {
        validate_blob(
            &receipt.signature,
            config.max_crypto_blob_length,
            "anchor receipt signature",
        )?;
        if !config.anchor_policy.roster.contains(&receipt.anchor_id) {
            return Err(ClearingError::UnknownAnchor(receipt.anchor_id));
        }
        if !distinct.insert(receipt.anchor_id) {
            return Err(ClearingError::DuplicateAnchorReceipt(receipt.anchor_id));
        }
        if receipt.anchor_epoch != config.anchor_policy.anchor_epoch
            || receipt.federation_id != config.federation_id
            || receipt.checkpoint_digest != digest
            || receipt.state_sequence != checkpoint.state_sequence
            || receipt.full_state_root != checkpoint.full_state_root
        {
            return Err(ClearingError::AnchorReceiptBindingMismatch(
                receipt.anchor_id,
            ));
        }
        if !hooks.verify_anchor_receipt(
            &receipt.anchor_id,
            &receipt.canonical_message(),
            &receipt.signature,
        ) {
            return Err(ClearingError::InvalidAnchorReceipt(receipt.anchor_id));
        }
    }
    if distinct.len() < config.anchor_policy.receipt_threshold {
        return Err(ClearingError::InsufficientAnchorReceipts {
            got: distinct.len(),
            required: config.anchor_policy.receipt_threshold,
        });
    }
    Ok(state)
}

pub(crate) fn validate_checkpoint_header(
    config: &ClearingConfig,
    checkpoint: &Checkpoint,
) -> Result<(), ClearingError> {
    if checkpoint.schema_version != 1 {
        return Err(ClearingError::UnsupportedCheckpointVersion(
            checkpoint.schema_version,
        ));
    }
    if checkpoint.federation_id != config.federation_id
        || checkpoint.clearing_epoch != config.clearing_epoch
        || checkpoint.mint_epoch != config.mint_epoch
        || checkpoint.policy_epoch != config.policy_epoch
        || checkpoint.anchor_epoch != config.anchor_policy.anchor_epoch
    {
        return Err(ClearingError::CheckpointConfigurationMismatch);
    }
    Ok(())
}

pub(crate) fn validate_blob(
    blob: &[u8],
    maximum: usize,
    field: &'static str,
) -> Result<(), ClearingError> {
    if blob.is_empty() || blob.len() > maximum {
        return Err(ClearingError::InvalidBlobLength {
            field,
            length: blob.len(),
            maximum,
        });
    }
    Ok(())
}

pub(crate) fn validate_checkpoint_snapshot_size(
    snapshot: &[u8],
    maximum: usize,
) -> Result<(), ClearingError> {
    if snapshot.len() > maximum {
        return Err(ClearingError::CheckpointSnapshotTooLarge {
            got: snapshot.len(),
            maximum,
        });
    }
    Ok(())
}

/// Select the highest final checkpoint observable under the configured fault
/// bounds.  It never falls back to an older candidate when too many anchors are
/// missing to prove that candidate is latest.
///
/// # Errors
///
/// Returns an error when observations do not cover the configured roster,
/// violate its fault bounds, contain conflicting highest checkpoints, or when
/// arithmetic/configuration validation fails.
pub fn select_latest_anchor_final<V: VerificationHooks>(
    config: &ClearingConfig,
    hooks: &V,
    observations: &[AnchorObservation],
) -> Result<Option<FinalizedCheckpoint>, ClearingError> {
    config
        .validate()
        .map_err(ClearingError::InvalidConfiguration)?;

    if observations.len() != config.anchor_policy.roster.len() {
        return Err(ClearingError::IncompleteAnchorObservations {
            got: observations.len(),
            required: config.anchor_policy.roster.len(),
        });
    }

    let mut by_anchor = BTreeMap::new();
    for observation in observations {
        if !config.anchor_policy.roster.contains(&observation.anchor_id) {
            return Err(ClearingError::UnknownAnchor(observation.anchor_id));
        }
        if by_anchor
            .insert(observation.anchor_id, &observation.report)
            .is_some()
        {
            return Err(ClearingError::DuplicateAnchorObservation(
                observation.anchor_id,
            ));
        }
    }
    if by_anchor.len() != config.anchor_policy.roster.len() {
        return Err(ClearingError::IncompleteAnchorObservations {
            got: by_anchor.len(),
            required: config.anchor_policy.roster.len(),
        });
    }

    let mut unavailable = 0usize;
    let mut invalid = 0usize;
    let mut candidates: Vec<(Digest, FinalizedCheckpoint)> = Vec::new();
    for report in by_anchor.values() {
        match report {
            AnchorReport::Unavailable => unavailable += 1,
            AnchorReport::NoFinalizedCheckpoint => {}
            AnchorReport::Finalized(candidate) => {
                if validate_finalized_checkpoint(config, hooks, candidate).is_err() {
                    invalid += 1;
                } else {
                    candidates.push((
                        checkpoint_digest(hooks, &candidate.package.checkpoint),
                        candidate.as_ref().clone(),
                    ));
                }
            }
        }
    }

    // Allocate at most f_u silent nodes to honest unavailability.  Any excess
    // silence consumes Byzantine budget, as do authenticated invalid reports.
    let unavailable_byzantine = unavailable.saturating_sub(config.anchor_policy.max_unavailable);
    let byzantine_evidence = invalid
        .checked_add(unavailable_byzantine)
        .ok_or(ClearingError::ArithmeticOverflow)?;
    let total_silence_bound = config
        .anchor_policy
        .max_unavailable
        .checked_add(config.anchor_policy.max_byzantine)
        .ok_or(ClearingError::ArithmeticOverflow)?;
    if unavailable > total_silence_bound || byzantine_evidence > config.anchor_policy.max_byzantine
    {
        return Err(ClearingError::LatestCheckpointCannotBeEstablished {
            unavailable,
            invalid,
        });
    }

    candidates.sort_by_key(|(_, candidate)| candidate.package.checkpoint.state_sequence);
    let Some((best_digest, best)) = candidates.pop() else {
        return Ok(None);
    };

    for (digest, candidate) in candidates.iter().rev() {
        if candidate.package.checkpoint.state_sequence == best.package.checkpoint.state_sequence
            && digest != &best_digest
        {
            return Err(ClearingError::ConflictingFinalizedCheckpoints {
                sequence: best.package.checkpoint.state_sequence,
            });
        }
        if candidate.package.checkpoint.state_sequence < best.package.checkpoint.state_sequence {
            break;
        }
    }

    Ok(Some(best))
}
