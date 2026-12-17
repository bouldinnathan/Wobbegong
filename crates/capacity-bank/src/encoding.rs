use crate::{CapacityBankError, MAX_CANONICAL_BYTES};

#[derive(Default)]
pub(crate) struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    pub(crate) fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub(crate) fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn u128(&mut self, value: u128) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub(crate) fn fixed(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    pub(crate) fn bytes(&mut self, value: &[u8]) -> Result<(), CapacityBankError> {
        let length =
            u32::try_from(value.len()).map_err(|_| CapacityBankError::CanonicalValueTooLarge)?;
        self.u32(length);
        self.fixed(value);
        Ok(())
    }

    pub(crate) fn string(&mut self, value: &str) -> Result<(), CapacityBankError> {
        self.bytes(value.as_bytes())
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }

    pub(crate) fn finish_bounded(self) -> Result<Vec<u8>, CapacityBankError> {
        if self.bytes.len() > MAX_CANONICAL_BYTES {
            Err(CapacityBankError::CanonicalValueTooLarge)
        } else {
            Ok(self.bytes)
        }
    }
}
