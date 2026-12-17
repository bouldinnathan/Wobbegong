//! Minimal, deterministic wire encoding used for all security-sensitive hashes.
//!
//! The encoding is deliberately independent of Serde and JSON.  Integers are
//! big-endian, enum variants have fixed one-byte discriminants, and variable
//! byte strings are prefixed by an unsigned 32-bit length.

#[derive(Debug, Default, Clone)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn fixed(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }

    /// Writes a length-prefixed byte string.
    ///
    /// # Panics
    ///
    /// Panics if `value` is larger than the canonical `u32` length field can
    /// represent.
    pub fn bytes(&mut self, value: &[u8]) {
        let length = u32::try_from(value.len()).expect("canonical value length exceeds u32");
        self.u32(length);
        self.fixed(value);
    }

    pub fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    pub fn item<T: CanonicalEncode + ?Sized>(&mut self, value: &T) {
        value.encode(self);
    }

    /// Writes a length-prefixed sequence of canonically encoded values.
    ///
    /// # Panics
    ///
    /// Panics if the sequence has more than `u32::MAX` elements.
    pub fn sequence<T: CanonicalEncode>(&mut self, values: &[T]) {
        let length = u32::try_from(values.len()).expect("canonical sequence length exceeds u32");
        self.u32(length);
        for value in values {
            value.encode(self);
        }
    }

    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub trait CanonicalEncode {
    fn encode(&self, encoder: &mut Encoder);

    fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        self.encode(&mut encoder);
        encoder.finish()
    }
}
