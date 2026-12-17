//! `WBG0` suite framing, `CryptoTyped<T>`, canonical string helpers, and CBOR codecs.

use std::fmt;
use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroize;

use crate::error::{CryptoError, Result};

/// Four-character cryptographic suite tag (`"WBG0"`).
pub const SUITE_TAG: [u8; 4] = *b"WBG0";

/// Canonical string prefix for `WBG0`-encoded tokens and identifiers.
pub const SUITE_STR_PREFIX: &str = "WBG0:";

/// Fill `dest` from the OS CSPRNG (`getrandom`).
pub(crate) fn fill_random(dest: &mut [u8]) -> Result<()> {
    getrandom::getrandom(dest).map_err(|_| CryptoError::EntropyUnavailable)
}

/// Generate a random fixed-size byte array from the OS CSPRNG.
pub(crate) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Encode raw bytes as canonical `"WBG0:<base64url_no_pad>"`.
#[must_use]
pub fn encode_wbg0_string(bytes: &[u8]) -> String {
    let encoded_len = bytes.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(SUITE_STR_PREFIX.len() + encoded_len);
    out.push_str(SUITE_STR_PREFIX);
    URL_SAFE_NO_PAD.encode_string(bytes, &mut out);
    out
}

/// Decode a canonical `"WBG0:<base64url_no_pad>"` string into raw bytes.
///
/// Rejects strings without the exact `"WBG0:"` prefix, padded base64 (`=`),
/// standard alphabet characters (`+`, `/`), or non-canonical trailing bits.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`] if the `"WBG0:"` prefix is missing,
/// or [`CryptoError::Base64Decode`] if the payload is not canonical unpadded `base64url`.
pub fn decode_wbg0_string(encoded: &str) -> Result<Vec<u8>> {
    let body = encoded
        .strip_prefix(SUITE_STR_PREFIX)
        .ok_or(CryptoError::InvalidSuitePrefix)?;
    URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| CryptoError::Base64Decode)
}

/// Decode a canonical `"WBG0:<base64url_no_pad>"` string into a fixed-size `[u8; N]`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
/// [`CryptoError::InvalidLength`] if the decoded byte count differs from `N`.
pub fn decode_wbg0_fixed<const N: usize>(encoded: &str) -> Result<[u8; N]> {
    let raw = decode_wbg0_string(encoded)?;
    let actual = raw.len();
    raw.try_into().map_err(|_| CryptoError::InvalidLength {
        expected: N,
        actual,
    })
}

/// Prefix raw fixed-width or opaque payload bytes with the 4-byte `WBG0` binary tag.
#[must_use]
pub fn encode_wbg0_bytes(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUITE_TAG.len() + payload.len());
    out.extend_from_slice(&SUITE_TAG);
    out.extend_from_slice(payload);
    out
}

/// Validate and strip the 4-byte `WBG0` binary tag from a byte slice.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`] if `frame` does not start with `b"WBG0"`.
pub fn decode_wbg0_bytes(frame: &[u8]) -> Result<&[u8]> {
    frame
        .strip_prefix(&SUITE_TAG)
        .ok_or(CryptoError::InvalidSuitePrefix)
}

/// Encode a `Serialize` value into a binary `WBG0` + CBOR frame (`b"WBG0" || cbor_bytes`).
///
/// # Errors
///
/// Returns [`CryptoError::CborEncode`] if CBOR serialization fails.
pub fn encode_wbg0_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&SUITE_TAG);
    ciborium::into_writer(value, &mut out)
        .map_err(|err| CryptoError::CborEncode(err.to_string()))?;
    Ok(out)
}

/// Decode a binary `WBG0` + CBOR frame, rejecting wrong suite tags and trailing bytes.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`] if the `WBG0` header is missing, or
/// [`CryptoError::CborDecode`] if CBOR parsing fails or trailing bytes remain.
pub fn decode_wbg0_cbor<T: DeserializeOwned>(frame: &[u8]) -> Result<T> {
    let payload = decode_wbg0_bytes(frame)?;
    let mut cursor = Cursor::new(payload);
    let value: T = ciborium::from_reader(&mut cursor)
        .map_err(|err| CryptoError::CborDecode(err.to_string()))?;
    let consumed = usize::try_from(cursor.position())
        .map_err(|_| CryptoError::CborDecode("cursor position overflow".to_owned()))?;
    if consumed != payload.len() {
        return Err(CryptoError::CborDecode(format!(
            "unexpected trailing bytes: {} remaining",
            payload.len() - consumed
        )));
    }
    Ok(value)
}

/// Encode a `Serialize` value as CBOR inside a `"WBG0:<base64url_no_pad>"` string.
///
/// Note: the binary payload inside base64url is the raw CBOR body because the
/// `"WBG0:"` string prefix already binds the suite tag.
///
/// # Errors
///
/// Returns [`CryptoError::CborEncode`] if CBOR serialization fails.
pub fn encode_wbg0_cbor_string<T: Serialize>(value: &T) -> Result<String> {
    let mut cbor = Vec::with_capacity(64);
    ciborium::into_writer(value, &mut cbor)
        .map_err(|err| CryptoError::CborEncode(err.to_string()))?;
    Ok(encode_wbg0_string(&cbor))
}

/// Decode a `"WBG0:<base64url_no_pad>"` string whose body is CBOR-encoded.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
/// [`CryptoError::CborDecode`] if decoding fails or trailing bytes remain.
pub fn decode_wbg0_cbor_string<T: DeserializeOwned>(encoded: &str) -> Result<T> {
    let cbor = decode_wbg0_string(encoded)?;
    let mut cursor = Cursor::new(cbor.as_slice());
    let value: T = ciborium::from_reader(&mut cursor)
        .map_err(|err| CryptoError::CborDecode(err.to_string()))?;
    let consumed = usize::try_from(cursor.position())
        .map_err(|_| CryptoError::CborDecode("cursor position overflow".to_owned()))?;
    if consumed != cbor.len() {
        return Err(CryptoError::CborDecode(format!(
            "unexpected trailing bytes: {} remaining",
            cbor.len() - consumed
        )));
    }
    Ok(value)
}

/// Veilid-inspired `FourCC` suite-tagged wrapper (`WBG0`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CryptoTyped<T> {
    /// Four-byte suite identifier (must equal [`SUITE_TAG`]).
    pub suite: [u8; 4],
    /// Wrapped cryptographic value.
    pub value: T,
}

impl<T> CryptoTyped<T> {
    /// Wrap `value` with the canonical [`SUITE_TAG`] (`*b"WBG0"`).
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            suite: SUITE_TAG,
            value,
        }
    }

    /// Verify that `self.suite == SUITE_TAG`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] if `suite != *b"WBG0"`.
    pub fn verify_suite(&self) -> Result<()> {
        if self.suite == SUITE_TAG {
            Ok(())
        } else {
            Err(CryptoError::InvalidSuitePrefix)
        }
    }
}

impl<T: fmt::Debug> fmt::Debug for CryptoTyped<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoTyped")
            .field(
                "suite",
                &core::str::from_utf8(&self.suite).unwrap_or("????"),
            )
            .field("value", &self.value)
            .finish()
    }
}

impl<T: Zeroize> Zeroize for CryptoTyped<T> {
    fn zeroize(&mut self) {
        self.suite.zeroize();
        self.value.zeroize();
    }
}

impl<T: Serialize> CryptoTyped<T> {
    /// Encode as a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborEncode`].
    pub fn to_wbg0_cbor(&self) -> Result<Vec<u8>> {
        self.verify_suite()?;
        encode_wbg0_cbor(&self.value)
    }

    /// Encode as a canonical `"WBG0:<base64url_no_pad>"` CBOR string.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborEncode`].
    pub fn to_wbg0_string(&self) -> Result<String> {
        self.verify_suite()?;
        encode_wbg0_cbor_string(&self.value)
    }
}

impl<T: DeserializeOwned> CryptoTyped<T> {
    /// Decode from a binary `WBG0` + CBOR frame.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] or [`CryptoError::CborDecode`].
    pub fn from_wbg0_cbor(frame: &[u8]) -> Result<Self> {
        let value = decode_wbg0_cbor(frame)?;
        Ok(Self::new(value))
    }

    /// Decode from a canonical `"WBG0:<base64url_no_pad>"` CBOR string.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
    /// [`CryptoError::CborDecode`].
    pub fn from_wbg0_string(encoded: &str) -> Result<Self> {
        let value = decode_wbg0_cbor_string(encoded)?;
        Ok(Self::new(value))
    }
}

impl<const N: usize> CryptoTyped<[u8; N]> {
    /// Encode fixed-width raw bytes directly as `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`] if `self.suite != SUITE_TAG`.
    pub fn to_fixed_string(&self) -> Result<String> {
        self.verify_suite()?;
        Ok(encode_wbg0_string(&self.value))
    }

    /// Decode fixed-width raw bytes directly from `"WBG0:<base64url_no_pad>"`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSuitePrefix`], [`CryptoError::Base64Decode`], or
    /// [`CryptoError::InvalidLength`].
    pub fn from_fixed_string(encoded: &str) -> Result<Self> {
        let arr = decode_wbg0_fixed::<N>(encoded)?;
        Ok(Self::new(arr))
    }
}

impl<T: Serialize> Serialize for CryptoTyped<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        (&self.suite, &self.value).serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for CryptoTyped<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let (suite, value) = <([u8; 4], T)>::deserialize(deserializer)?;
        if suite != SUITE_TAG {
            return Err(serde::de::Error::custom(
                "unsupported suite tag (expected WBG0)",
            ));
        }
        Ok(Self { suite, value })
    }
}

/// Serde helper for `[u8; 64]` `Ed25519` signatures across both CBOR and JSON.
pub(crate) mod serde_sig64 {
    use serde::de::{Error as _, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        sig: &[u8; 64],
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&hex::encode(sig))
        } else {
            serializer.serialize_bytes(sig)
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<[u8; 64], D::Error> {
        struct Sig64Visitor;

        impl<'de> Visitor<'de> for Sig64Visitor {
            type Value = [u8; 64];

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_bytes<E: serde::de::Error>(
                self,
                v: &[u8],
            ) -> std::result::Result<[u8; 64], E> {
                v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
            }

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<[u8; 64], E> {
                let bytes = hex::decode(v).map_err(E::custom)?;
                bytes
                    .try_into()
                    .map_err(|vec: Vec<u8>| E::invalid_length(vec.len(), &self))
            }

            fn visit_seq<A: SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<[u8; 64], A::Error> {
                let mut out = [0u8; 64];
                for (idx, slot) in out.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| A::Error::invalid_length(idx, &self))?;
                }
                if seq.next_element::<u8>()?.is_some() {
                    return Err(A::Error::invalid_length(65, &self));
                }
                Ok(out)
            }
        }

        if deserializer.is_human_readable() {
            deserializer.deserialize_any(Sig64Visitor)
        } else {
            deserializer.deserialize_bytes(Sig64Visitor)
        }
    }
}
