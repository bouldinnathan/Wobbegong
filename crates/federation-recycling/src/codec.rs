use std::error::Error;
use std::fmt;

use crate::RecyclingLedger;
use crate::model::{
    CompensationSourceId, ContributionAuthorizationCommitment, ContributionReward,
    ContributionSourceId, HARD_MAX_EVIDENCE_BYTES, HARD_MAX_RANDOM_WORDS, LockId, LockPosition,
    LockReceipt, ObligationId, ObligationPurposeCommitment, OwnerCommitment, PositionId,
    PublicRandomness, RandomnessId, RecyclingError, ReleaseId, ReleasePosition, ReleaseReceipt,
    ResourceClassId, RewardReceipt, StatePoint, StateRoot, TaxedTransfer, TransferId,
    TransferPurpose, TransferReceipt, VerificationHooks,
};

/// Canonical command codec version stored at the start of every command.
pub const RECYCLING_COMMAND_VERSION: u16 = 1;
/// Allocation ceiling enforced before decoding an untrusted command payload.
pub(crate) const HARD_MAX_COMMAND_BYTES: usize = 8 * 1024 * 1024;

const REWARD: u8 = 1;
const TRANSFER: u8 = 2;
const LOCK: u8 = 3;
const RELEASE: u8 = 4;

/// A complete, typed input to one recycling-ledger state transition.
///
/// Its canonical encoding contains all evidence, expected-state coordinates and
/// the proposed successor root required to deterministically reconstruct the
/// authoritative in-memory ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecyclingCommand {
    Reward(ContributionReward),
    Transfer(TaxedTransfer),
    Lock(LockPosition),
    Release(ReleasePosition),
}

/// The typed receipt returned after a command is durably committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecyclingReceipt {
    Reward(RewardReceipt),
    Transfer(TransferReceipt),
    Lock(LockReceipt),
    Release(ReleaseReceipt),
}

impl RecyclingReceipt {
    #[must_use]
    pub const fn committed_state(&self) -> StatePoint {
        match self {
            Self::Reward(receipt) => receipt.committed_state,
            Self::Transfer(receipt) => receipt.committed_state,
            Self::Lock(receipt) => receipt.committed_state,
            Self::Release(receipt) => receipt.committed_state,
        }
    }
}

impl RecyclingCommand {
    /// Encodes this command using the versioned, big-endian M0 layout.
    ///
    /// Version 1 is retained for valueless fixture and journal compatibility;
    /// it is not a stable Wobbegong wire protocol or a promotion target.
    ///
    /// # Errors
    ///
    /// Returns an error if a variable input exceeds a compiled hard ceiling or
    /// cannot be represented by the canonical length fields.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, CommandCodecError> {
        let mut output = Vec::new();
        put_u16(&mut output, RECYCLING_COMMAND_VERSION);
        match self {
            Self::Reward(request) => {
                put_u8(&mut output, REWARD);
                output.extend_from_slice(request.source_id.as_bytes());
                output.extend_from_slice(request.compensation_source_id.as_bytes());
                output.extend_from_slice(request.resource_class.as_bytes());
                put_u64(&mut output, request.units);
                output.extend_from_slice(request.output_position_id.as_bytes());
                output.extend_from_slice(request.beneficiary.as_bytes());
                output.extend_from_slice(request.authorization_commitment.as_bytes());
                put_evidence(&mut output, &request.verification_evidence)?;
                match &request.randomness {
                    None => put_u8(&mut output, 0),
                    Some(randomness) => {
                        put_u8(&mut output, 1);
                        output.extend_from_slice(randomness.randomness_id.as_bytes());
                        put_u64(&mut output, randomness.reclamation_epoch);
                        put_words(&mut output, &randomness.words)?;
                        put_evidence(&mut output, &randomness.evidence)?;
                    }
                }
                put_state_point(&mut output, request.expected_state);
                output.extend_from_slice(request.next_state_root.as_bytes());
            }
            Self::Transfer(request) => {
                put_u8(&mut output, TRANSFER);
                output.extend_from_slice(request.transfer_id.as_bytes());
                match request.purpose {
                    TransferPurpose::Ordinary => put_u8(&mut output, 0),
                    TransferPurpose::DirectService(source) => {
                        put_u8(&mut output, 1);
                        output.extend_from_slice(source.as_bytes());
                    }
                }
                output.extend_from_slice(request.resource_class.as_bytes());
                output.extend_from_slice(request.input_position_id.as_bytes());
                output.extend_from_slice(request.output_position_id.as_bytes());
                output.extend_from_slice(request.beneficiary.as_bytes());
                put_u64(&mut output, request.gross_units);
                put_evidence(&mut output, &request.authorization_evidence)?;
                put_state_point(&mut output, request.expected_state);
                output.extend_from_slice(request.next_state_root.as_bytes());
            }
            Self::Lock(request) => {
                put_u8(&mut output, LOCK);
                output.extend_from_slice(request.lock_id.as_bytes());
                output.extend_from_slice(request.obligation_id.as_bytes());
                output.extend_from_slice(request.purpose_commitment.as_bytes());
                put_u64(&mut output, request.terminal_epoch);
                output.extend_from_slice(request.resource_class.as_bytes());
                output.extend_from_slice(request.position_id.as_bytes());
                put_u64(&mut output, request.units);
                put_evidence(&mut output, &request.authorization_evidence)?;
                put_state_point(&mut output, request.expected_state);
                output.extend_from_slice(request.next_state_root.as_bytes());
            }
            Self::Release(request) => {
                put_u8(&mut output, RELEASE);
                output.extend_from_slice(request.release_id.as_bytes());
                output.extend_from_slice(request.lock_id.as_bytes());
                put_evidence(&mut output, &request.authorization_evidence)?;
                put_state_point(&mut output, request.expected_state);
                output.extend_from_slice(request.next_state_root.as_bytes());
            }
        }
        if output.len() > HARD_MAX_COMMAND_BYTES {
            return Err(CommandCodecError::PayloadTooLarge {
                actual: output.len(),
                maximum: HARD_MAX_COMMAND_BYTES,
            });
        }
        Ok(output)
    }

    /// Decodes one command and rejects unknown versions/kinds, truncation,
    /// trailing data and variable fields above compiled hard ceilings.
    ///
    /// # Errors
    ///
    /// Returns a precise codec error for any non-canonical payload.
    pub fn decode_canonical(bytes: &[u8]) -> Result<Self, CommandCodecError> {
        if bytes.len() > HARD_MAX_COMMAND_BYTES {
            return Err(CommandCodecError::PayloadTooLarge {
                actual: bytes.len(),
                maximum: HARD_MAX_COMMAND_BYTES,
            });
        }
        let mut decoder = Decoder::new(bytes);
        let version = decoder.u16()?;
        if version != RECYCLING_COMMAND_VERSION {
            return Err(CommandCodecError::UnknownVersion(version));
        }
        let command = match decoder.u8()? {
            REWARD => Self::Reward(decode_reward(&mut decoder)?),
            TRANSFER => Self::Transfer(decode_transfer(&mut decoder)?),
            LOCK => Self::Lock(decode_lock(&mut decoder)?),
            RELEASE => Self::Release(decode_release(&mut decoder)?),
            kind => return Err(CommandCodecError::UnknownKind(kind)),
        };
        if !decoder.is_finished() {
            return Err(CommandCodecError::TrailingBytes);
        }
        if command.encode_canonical()?.as_slice() != bytes {
            return Err(CommandCodecError::NonCanonical);
        }
        Ok(command)
    }

    pub(crate) const fn expected_state(&self) -> StatePoint {
        match self {
            Self::Reward(request) => request.expected_state,
            Self::Transfer(request) => request.expected_state,
            Self::Lock(request) => request.expected_state,
            Self::Release(request) => request.expected_state,
        }
    }

    pub(crate) fn apply<V: VerificationHooks>(
        self,
        ledger: &mut RecyclingLedger,
        verifier: &V,
    ) -> Result<RecyclingReceipt, RecyclingError> {
        match self {
            Self::Reward(request) => ledger
                .reward_contribution(request, verifier)
                .map(RecyclingReceipt::Reward),
            Self::Transfer(request) => ledger
                .taxed_transfer(request, verifier)
                .map(RecyclingReceipt::Transfer),
            Self::Lock(request) => ledger
                .lock_position(request, verifier)
                .map(RecyclingReceipt::Lock),
            Self::Release(request) => ledger
                .release_position(request, verifier)
                .map(RecyclingReceipt::Release),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandCodecError {
    UnknownVersion(u16),
    UnknownKind(u8),
    Truncated,
    TrailingBytes,
    NonCanonical,
    LengthOverflow(&'static str),
    LengthLimit {
        field: &'static str,
        actual: usize,
        maximum: usize,
    },
    PayloadTooLarge {
        actual: usize,
        maximum: usize,
    },
}

impl fmt::Display for CommandCodecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion(version) => {
                write!(formatter, "unsupported recycling command version {version}")
            }
            Self::UnknownKind(kind) => write!(formatter, "unknown recycling command kind {kind}"),
            Self::Truncated => formatter.write_str("truncated recycling command"),
            Self::TrailingBytes => formatter.write_str("recycling command contains trailing bytes"),
            Self::NonCanonical => formatter.write_str("non-canonical recycling command"),
            Self::LengthOverflow(field) => {
                write!(
                    formatter,
                    "{field} length does not fit the canonical encoding"
                )
            }
            Self::LengthLimit {
                field,
                actual,
                maximum,
            } => write!(
                formatter,
                "{field} length {actual} exceeds compiled maximum {maximum}"
            ),
            Self::PayloadTooLarge { actual, maximum } => write!(
                formatter,
                "recycling command length {actual} exceeds compiled maximum {maximum}"
            ),
        }
    }
}

impl Error for CommandCodecError {}

fn decode_reward(decoder: &mut Decoder<'_>) -> Result<ContributionReward, CommandCodecError> {
    let source_id = ContributionSourceId::new(decoder.array_32()?);
    let compensation_source_id = CompensationSourceId::new(decoder.array_32()?);
    let resource_class = ResourceClassId::new(decoder.array_32()?);
    let units = decoder.u64()?;
    let output_position_id = PositionId::new(decoder.array_32()?);
    let beneficiary = OwnerCommitment::new(decoder.array_32()?);
    let authorization_commitment = ContributionAuthorizationCommitment::new(decoder.array_32()?);
    let verification_evidence = decoder.evidence("contribution evidence")?;
    let randomness = match decoder.u8()? {
        0 => None,
        1 => Some(PublicRandomness {
            randomness_id: RandomnessId::new(decoder.array_32()?),
            reclamation_epoch: decoder.u64()?,
            words: decoder.words()?,
            evidence: decoder.evidence("randomness evidence")?,
        }),
        _ => return Err(CommandCodecError::NonCanonical),
    };
    Ok(ContributionReward {
        source_id,
        compensation_source_id,
        resource_class,
        units,
        output_position_id,
        beneficiary,
        authorization_commitment,
        verification_evidence,
        randomness,
        expected_state: decoder.state_point()?,
        next_state_root: StateRoot::new(decoder.array_32()?),
    })
}

fn decode_transfer(decoder: &mut Decoder<'_>) -> Result<TaxedTransfer, CommandCodecError> {
    let transfer_id = TransferId::new(decoder.array_32()?);
    let purpose = match decoder.u8()? {
        0 => TransferPurpose::Ordinary,
        1 => TransferPurpose::DirectService(CompensationSourceId::new(decoder.array_32()?)),
        _ => return Err(CommandCodecError::NonCanonical),
    };
    Ok(TaxedTransfer {
        transfer_id,
        purpose,
        resource_class: ResourceClassId::new(decoder.array_32()?),
        input_position_id: PositionId::new(decoder.array_32()?),
        output_position_id: PositionId::new(decoder.array_32()?),
        beneficiary: OwnerCommitment::new(decoder.array_32()?),
        gross_units: decoder.u64()?,
        authorization_evidence: decoder.evidence("transfer evidence")?,
        expected_state: decoder.state_point()?,
        next_state_root: StateRoot::new(decoder.array_32()?),
    })
}

fn decode_lock(decoder: &mut Decoder<'_>) -> Result<LockPosition, CommandCodecError> {
    Ok(LockPosition {
        lock_id: LockId::new(decoder.array_32()?),
        obligation_id: ObligationId::new(decoder.array_32()?),
        purpose_commitment: ObligationPurposeCommitment::new(decoder.array_32()?),
        terminal_epoch: decoder.u64()?,
        resource_class: ResourceClassId::new(decoder.array_32()?),
        position_id: PositionId::new(decoder.array_32()?),
        units: decoder.u64()?,
        authorization_evidence: decoder.evidence("lock evidence")?,
        expected_state: decoder.state_point()?,
        next_state_root: StateRoot::new(decoder.array_32()?),
    })
}

fn decode_release(decoder: &mut Decoder<'_>) -> Result<ReleasePosition, CommandCodecError> {
    Ok(ReleasePosition {
        release_id: ReleaseId::new(decoder.array_32()?),
        lock_id: LockId::new(decoder.array_32()?),
        authorization_evidence: decoder.evidence("release evidence")?,
        expected_state: decoder.state_point()?,
        next_state_root: StateRoot::new(decoder.array_32()?),
    })
}

fn put_u8(output: &mut Vec<u8>, value: u8) {
    output.push(value);
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_state_point(output: &mut Vec<u8>, state: StatePoint) {
    put_u64(output, state.revision);
    output.extend_from_slice(state.root.as_bytes());
}

fn put_evidence(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CommandCodecError> {
    if bytes.len() > HARD_MAX_EVIDENCE_BYTES {
        return Err(CommandCodecError::LengthLimit {
            field: "evidence",
            actual: bytes.len(),
            maximum: HARD_MAX_EVIDENCE_BYTES,
        });
    }
    let length =
        u32::try_from(bytes.len()).map_err(|_| CommandCodecError::LengthOverflow("evidence"))?;
    put_u32(output, length);
    output.extend_from_slice(bytes);
    Ok(())
}

fn put_words(output: &mut Vec<u8>, words: &[u64]) -> Result<(), CommandCodecError> {
    if words.len() > HARD_MAX_RANDOM_WORDS {
        return Err(CommandCodecError::LengthLimit {
            field: "random words",
            actual: words.len(),
            maximum: HARD_MAX_RANDOM_WORDS,
        });
    }
    let length = u32::try_from(words.len())
        .map_err(|_| CommandCodecError::LengthOverflow("random words"))?;
    put_u32(output, length);
    for word in words {
        put_u64(output, *word);
    }
    Ok(())
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    const fn is_finished(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], CommandCodecError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(CommandCodecError::Truncated)?;
        if end > self.bytes.len() {
            return Err(CommandCodecError::Truncated);
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, CommandCodecError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, CommandCodecError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("fixed length");
        Ok(u16::from_be_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, CommandCodecError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("fixed length");
        Ok(u32::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, CommandCodecError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("fixed length");
        Ok(u64::from_be_bytes(bytes))
    }

    fn array_32(&mut self) -> Result<[u8; 32], CommandCodecError> {
        Ok(self.take(32)?.try_into().expect("fixed length"))
    }

    fn evidence(&mut self, field: &'static str) -> Result<Vec<u8>, CommandCodecError> {
        let length =
            usize::try_from(self.u32()?).map_err(|_| CommandCodecError::LengthOverflow(field))?;
        if length > HARD_MAX_EVIDENCE_BYTES {
            return Err(CommandCodecError::LengthLimit {
                field,
                actual: length,
                maximum: HARD_MAX_EVIDENCE_BYTES,
            });
        }
        Ok(self.take(length)?.to_vec())
    }

    fn words(&mut self) -> Result<Vec<u64>, CommandCodecError> {
        let length = usize::try_from(self.u32()?)
            .map_err(|_| CommandCodecError::LengthOverflow("random words"))?;
        if length > HARD_MAX_RANDOM_WORDS {
            return Err(CommandCodecError::LengthLimit {
                field: "random words",
                actual: length,
                maximum: HARD_MAX_RANDOM_WORDS,
            });
        }
        let mut words = Vec::with_capacity(length);
        for _ in 0..length {
            words.push(self.u64()?);
        }
        Ok(words)
    }

    fn state_point(&mut self) -> Result<StatePoint, CommandCodecError> {
        Ok(StatePoint {
            revision: self.u64()?,
            root: StateRoot::new(self.array_32()?),
        })
    }
}
