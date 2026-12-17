use crate::model::{CommandKey, StoreLimits};
use crate::store::StoreError;

const RECORD_VERSION: u16 = 1;
const INITIALIZE: u8 = 0;
const INTENT: u8 = 1;
const APPLIED: u8 = 2;
const REJECTED: u8 = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Record {
    Initialize {
        limits: StoreLimits,
    },
    Intent {
        generation: u64,
        key: CommandKey,
        canonical_bytes: Vec<u8>,
    },
    Applied {
        generation: u64,
        key: CommandKey,
        intent_generation: u64,
    },
    Rejected {
        generation: u64,
        key: CommandKey,
        intent_generation: u64,
    },
}

pub(crate) fn encode(record: &Record) -> Result<Vec<u8>, StoreError> {
    let mut output = Vec::new();
    put_u16(&mut output, RECORD_VERSION);
    match record {
        Record::Initialize { limits } => {
            put_u8(&mut output, INITIALIZE);
            put_u32(&mut output, limits.max_command_bytes);
            put_u32(&mut output, limits.max_commands);
            put_u64(&mut output, limits.max_total_command_bytes);
        }
        Record::Intent {
            generation,
            key,
            canonical_bytes,
        } => {
            put_u8(&mut output, INTENT);
            put_u64(&mut output, *generation);
            output.extend_from_slice(key.as_bytes());
            let length: u32 = canonical_bytes
                .len()
                .try_into()
                .map_err(|_| StoreError::RecordTooLarge)?;
            put_u32(&mut output, length);
            output.extend_from_slice(canonical_bytes);
        }
        Record::Applied {
            generation,
            key,
            intent_generation,
        } => {
            put_u8(&mut output, APPLIED);
            put_u64(&mut output, *generation);
            output.extend_from_slice(key.as_bytes());
            put_u64(&mut output, *intent_generation);
        }
        Record::Rejected {
            generation,
            key,
            intent_generation,
        } => {
            put_u8(&mut output, REJECTED);
            put_u64(&mut output, *generation);
            output.extend_from_slice(key.as_bytes());
            put_u64(&mut output, *intent_generation);
        }
    }
    Ok(output)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Record, StoreError> {
    let mut decoder = Decoder { bytes, position: 0 };
    let version = decoder.u16()?;
    if version != RECORD_VERSION {
        return Err(StoreError::UnsupportedRecordVersion(version));
    }
    let record = match decoder.u8()? {
        INITIALIZE => Record::Initialize {
            limits: StoreLimits {
                max_command_bytes: decoder.u32()?,
                max_commands: decoder.u32()?,
                max_total_command_bytes: decoder.u64()?,
            },
        },
        INTENT => {
            let generation = decoder.u64()?;
            let key = CommandKey::new(decoder.array_32()?);
            let length = decoder.u32()? as usize;
            let canonical_bytes = decoder.take(length)?.to_vec();
            Record::Intent {
                generation,
                key,
                canonical_bytes,
            }
        }
        APPLIED => Record::Applied {
            generation: decoder.u64()?,
            key: CommandKey::new(decoder.array_32()?),
            intent_generation: decoder.u64()?,
        },
        REJECTED => Record::Rejected {
            generation: decoder.u64()?,
            key: CommandKey::new(decoder.array_32()?),
            intent_generation: decoder.u64()?,
        },
        kind => {
            return Err(StoreError::CorruptJournal(format!(
                "unknown record kind {kind}"
            )));
        }
    };
    if decoder.position != bytes.len() {
        return Err(StoreError::CorruptJournal(
            "record contains trailing bytes".into(),
        ));
    }
    Ok(record)
}

fn put_u8(output: &mut Vec<u8>, value: u8) {
    output.push(value);
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_le_bytes());
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl Decoder<'_> {
    fn take(&mut self, length: usize) -> Result<&[u8], StoreError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| StoreError::CorruptJournal("record offset overflow".into()))?;
        if end > self.bytes.len() {
            return Err(StoreError::CorruptJournal(
                "truncated record payload".into(),
            ));
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        let bytes: [u8; 2] = self.take(2)?.try_into().expect("fixed length");
        Ok(u16::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        let bytes: [u8; 4] = self.take(4)?.try_into().expect("fixed length");
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        let bytes: [u8; 8] = self.take(8)?.try_into().expect("fixed length");
        Ok(u64::from_le_bytes(bytes))
    }

    fn array_32(&mut self) -> Result<[u8; 32], StoreError> {
        Ok(self.take(32)?.try_into().expect("fixed length"))
    }
}
