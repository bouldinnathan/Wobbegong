//! Shared non-recursive deterministic-CBOR primitives for endpoint evidence.
use std::error::Error;
use std::fmt::{Display, Formatter};

/// Bounded, content-free wire rejection categories; not authorization results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndpointWireErrorCode {
    /// Caller limits are zero or above the schema hard ceiling.
    InvalidLimits,
    /// The complete input exceeds the caller or hard ceiling.
    ObjectLimit,
    /// Wrong shape, type, key, or truncated input.
    MalformedEncoding,
    /// An integer or length is not minimally and definitely encoded.
    NonCanonicalEncoding,
    /// The selected schema is not supported by this decoder.
    UnsupportedSchema,
    /// The selected profile is not supported by this decoder.
    UnsupportedProfile,
    /// A field violates its shape or length bound.
    InvalidField,
    /// Bytes follow the complete object.
    TrailingBytes,
}

/// Error contains no input, identifiers, ciphertext, plaintext, or parser offsets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EndpointWireError {
    code: EndpointWireErrorCode,
}

impl EndpointWireError {
    pub(super) const fn new(code: EndpointWireErrorCode) -> Self {
        Self { code }
    }
    /// Returns the content-free rejection category.
    #[must_use]
    pub const fn code(self) -> EndpointWireErrorCode {
        self.code
    }
}
impl Display for EndpointWireError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "endpoint wire rejected: {:?}", self.code)
    }
}
impl Error for EndpointWireError {}

pub(super) fn check_input(
    bytes: &[u8],
    limit: usize,
    hard: usize,
) -> Result<(), EndpointWireError> {
    if limit == 0 || limit > hard {
        return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidLimits));
    }
    if bytes.len() > limit {
        return Err(EndpointWireError::new(EndpointWireErrorCode::ObjectLimit));
    }
    Ok(())
}

pub(super) struct Decoder<'a> {
    bytes: &'a [u8],
    pub(super) position: usize,
}

impl<'a> Decoder<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(super) fn take(&mut self, length: usize) -> Result<&'a [u8], EndpointWireError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| EndpointWireError::new(EndpointWireErrorCode::MalformedEncoding))?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| EndpointWireError::new(EndpointWireErrorCode::MalformedEncoding))?;
        self.position = end;
        Ok(value)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], EndpointWireError> {
        self.take(N)?
            .try_into()
            .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::MalformedEncoding))
    }

    pub(super) fn head(&mut self, expected_major: u8) -> Result<u64, EndpointWireError> {
        let head = self.array::<1>()?[0];
        if head >> 5 != expected_major {
            return Err(EndpointWireError::new(
                EndpointWireErrorCode::MalformedEncoding,
            ));
        }
        let (value, minimum) = match head & 0x1f {
            small @ 0..=23 => return Ok(u64::from(small)),
            24 => (u64::from(self.array::<1>()?[0]), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 256),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 65_536),
            27 => (u64::from_be_bytes(self.array()?), 4_294_967_296),
            _ => {
                return Err(EndpointWireError::new(
                    EndpointWireErrorCode::NonCanonicalEncoding,
                ));
            }
        };
        if value < minimum {
            return Err(EndpointWireError::new(
                EndpointWireErrorCode::NonCanonicalEncoding,
            ));
        }
        Ok(value)
    }

    pub(super) fn key(&mut self, expected: u64) -> Result<(), EndpointWireError> {
        if self.head(0)? != expected {
            return Err(EndpointWireError::new(
                EndpointWireErrorCode::MalformedEncoding,
            ));
        }
        Ok(())
    }

    pub(super) fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], EndpointWireError> {
        if self.head(2)? != N as u64 {
            return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
        }
        self.array()
    }
}

impl<'a> Decoder<'a> {
    pub(super) fn bounded_bytes(&mut self, maximum: usize) -> Result<&'a [u8], EndpointWireError> {
        let len = self.head(2)?;
        if len > maximum as u64 {
            return Err(EndpointWireError::new(EndpointWireErrorCode::InvalidField));
        }
        self.take(
            usize::try_from(len)
                .map_err(|_| EndpointWireError::new(EndpointWireErrorCode::InvalidField))?,
        )
    }
    pub(super) fn finish(&self) -> Result<(), EndpointWireError> {
        if self.position != self.bytes.len() {
            return Err(EndpointWireError::new(EndpointWireErrorCode::TrailingBytes));
        }
        Ok(())
    }
}
