//! Self-certifying `OpaqueRecordId`, redacted `RecordSecret`, and `RecordCapability` tokens.

use std::fmt;
use std::io::Cursor;
use std::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::SUITE_TAG;
use crate::error::{DhtError, Result};
use crate::schema::DhtSchema;

/// Canonical string prefix for `WBG0` typed identifiers and capabilities.
pub const SUITE_PREFIX: &str = "WBG0:";

/// Domain-separation context for deriving `OpaqueRecordId` digests.
pub const DHT_ID_DOMAIN: &str = "wbg.v0.dht-id";

/// Binary header inside base64url capability tokens to prevent type confusion.
const CAPABILITY_BINARY_MAGIC: &[u8; 8] = b"WBG0CAP\0";

/// Maximum encoded capability token byte length accepted by decoders.
const MAX_CAPABILITY_TOKEN_LEN: usize = 96 * 1024;

/// Opaque 32-byte DHT record address derived from `(owner_ed25519_pk, canonical_schema_cbor)`.
///
/// Safe to share with untrusted carriers, blind relays, and DHT storage nodes;
/// reveals neither [`RecordSecret`] nor plaintext subkey contents.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OpaqueRecordId(pub [u8; 32]);

impl OpaqueRecordId {
    /// Derives the self-certifying `OpaqueRecordId` for `(owner_pk, schema)` via
    /// `BLAKE3::derive_key("wbg.v0.dht-id", &(owner_pk || canonical_schema_cbor))`.
    ///
    /// # Errors
    ///
    /// Propagates schema validation or canonical CBOR serialization errors.
    pub fn derive(owner_pk: &[u8; 32], schema: &DhtSchema) -> Result<Self> {
        let schema_cbor = schema.to_canonical_cbor()?;
        let mut material = Vec::with_capacity(32 + schema_cbor.len());
        material.extend_from_slice(owner_pk);
        material.extend_from_slice(&schema_cbor);
        Ok(Self(blake3::derive_key(DHT_ID_DOMAIN, &material)))
    }

    /// Wraps raw 32-byte digest bytes into an `OpaqueRecordId`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the underlying 32-byte record digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns the underlying 32-byte record digest by value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Encodes the record identifier in canonical `"WBG0:<b64url>"` string form.
    #[must_use]
    pub fn encode_wbg0(&self) -> String {
        let mut out = String::with_capacity(SUITE_PREFIX.len() + 43);
        out.push_str(SUITE_PREFIX);
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }

    /// Decodes a canonical `"WBG0:<b64url>"` string into an `OpaqueRecordId`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidSuitePrefix`] if the `"WBG0:"` prefix is absent, or
    /// [`DhtError::InvalidEncoding`] if base64url decoding does not yield 32 bytes.
    pub fn decode_wbg0(encoded: &str) -> Result<Self> {
        let b64 = encoded
            .strip_prefix(SUITE_PREFIX)
            .ok_or(DhtError::InvalidSuitePrefix)?;
        if b64.len() != 43 {
            return Err(DhtError::InvalidEncoding(
                "OpaqueRecordId base64url payload must be 43 characters",
            ));
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| DhtError::InvalidEncoding("invalid base64url in OpaqueRecordId"))?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| {
            DhtError::InvalidEncoding("OpaqueRecordId decoded length must be 32 bytes")
        })?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for OpaqueRecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode_wbg0())
    }
}

impl fmt::Debug for OpaqueRecordId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpaqueRecordId({self})")
    }
}

impl FromStr for OpaqueRecordId {
    type Err = DhtError;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode_wbg0(s)
    }
}

/// Endpoint-only 256-bit symmetric secret used to derive per-subkey AEAD keys.
///
/// Never transmitted to DHT storage nodes or blind relays. Automatically zeroized
/// on drop and redacted in [`fmt::Debug`].
#[derive(Clone, Zeroize, ZeroizeOnDrop, Serialize, Deserialize)]
pub struct RecordSecret([u8; 32]);

impl RecordSecret {
    /// Generates a fresh 256-bit `RecordSecret` from the operating system CSPRNG.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Constructs a `RecordSecret` from 32 raw secret bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Borrows the 32 secret bytes for endpoint key derivation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl PartialEq for RecordSecret {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for RecordSecret {}

impl fmt::Debug for RecordSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecordSecret([REDACTED])")
    }
}

/// Endpoint-held capability bundling `OpaqueRecordId`, `RecordSecret`, descriptor metadata,
/// and an optional delegated `Ed25519` writer secret key seed (`writer_secret`).
///
/// Used locally by endpoints and encoded as `"WBG0:<b64url>"` capability tokens for
/// 1-shot contact invitations and serverless Space invitations.
#[derive(Clone, Serialize, Deserialize)]
pub struct RecordCapability {
    /// Self-certifying public record address.
    pub record_id: OpaqueRecordId,
    /// Endpoint-only encryption secret for opening/sealing subkeys.
    pub secret: RecordSecret,
    /// Record owner's `Ed25519` public key.
    pub owner_pk: [u8; 32],
    /// Subkey authorization schema bound to `record_id`.
    pub schema: DhtSchema,
    /// Optional 32-byte `Ed25519` signing key seed for delegated slot writers (such as 1-shot invitees).
    pub writer_secret: Option<[u8; 32]>,
}

impl RecordCapability {
    /// Constructs a validated `RecordCapability`, deriving `record_id` from `(owner_pk, schema)`.
    ///
    /// # Errors
    ///
    /// Propagates schema validation errors from [`OpaqueRecordId::derive`].
    pub fn new(
        owner_pk: [u8; 32],
        schema: DhtSchema,
        secret: RecordSecret,
        writer_secret: Option<[u8; 32]>,
    ) -> Result<Self> {
        let record_id = OpaqueRecordId::derive(&owner_pk, &schema)?;
        Ok(Self {
            record_id,
            secret,
            owner_pk,
            schema,
            writer_secret,
        })
    }

    /// Constructs a deterministic `RecordCapability` from `(owner_pk, schema)` and a 32-byte `seed`.
    ///
    /// # Errors
    ///
    /// Propagates schema validation errors from [`Self::new`].
    pub fn from_deterministic_seed(
        owner_pk: [u8; 32],
        schema: DhtSchema,
        seed: &[u8; 32],
    ) -> Result<Self> {
        Self::new(owner_pk, schema, RecordSecret::from_bytes(*seed), None)
    }

    /// Verifies that `self.record_id` matches `BLAKE3::derive_key("wbg.v0.dht-id", owner_pk || schema)`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::DescriptorMismatch`] if `record_id` does not match `(owner_pk, schema)`,
    /// or schema errors if `schema` is invalid.
    pub fn validate(&self) -> Result<()> {
        let expected = OpaqueRecordId::derive(&self.owner_pk, &self.schema)?;
        if self.record_id != expected {
            return Err(DhtError::DescriptorMismatch {
                record_id: self.record_id,
            });
        }
        Ok(())
    }

    /// Reconstructs the `Ed25519` [`SigningKey`] if `writer_secret` is present.
    #[must_use]
    pub fn writer_signing_key(&self) -> Option<SigningKey> {
        self.writer_secret.as_ref().map(SigningKey::from_bytes)
    }

    /// Returns a cloned capability without `writer_secret` (read-only / non-delegated capability).
    #[must_use]
    pub fn without_writer_secret(&self) -> Self {
        Self {
            record_id: self.record_id,
            secret: self.secret.clone(),
            owner_pk: self.owner_pk,
            schema: self.schema.clone(),
            writer_secret: None,
        }
    }

    /// Encodes the capability into a canonical `"WBG0:<b64url>"` invitation/capability token.
    ///
    /// # Errors
    ///
    /// Returns an error if validation or CBOR serialization fails.
    pub fn encode_token(&self) -> Result<String> {
        self.validate()?;
        let mut raw = Zeroizing::new(Vec::with_capacity(256));
        raw.extend_from_slice(CAPABILITY_BINARY_MAGIC);
        ciborium::into_writer(self, &mut *raw)
            .map_err(|_| DhtError::InvalidEncoding("failed to serialize capability CBOR"))?;

        let mut token = String::with_capacity(SUITE_PREFIX.len() + (raw.len() * 4).div_ceil(3));
        token.push_str(SUITE_PREFIX);
        URL_SAFE_NO_PAD.encode_string(&*raw, &mut token);
        Ok(token)
    }

    /// Decodes and validates a `"WBG0:<b64url>"` capability token, rejecting tampered descriptors.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidSuitePrefix`], [`DhtError::InvalidEncoding`], or
    /// [`DhtError::DescriptorMismatch`] if the token is malformed or inconsistent.
    pub fn decode_token(token: &str) -> Result<Self> {
        if token.len() > MAX_CAPABILITY_TOKEN_LEN {
            return Err(DhtError::InvalidEncoding(
                "capability token exceeds max size",
            ));
        }
        let b64 = token
            .strip_prefix(SUITE_PREFIX)
            .ok_or(DhtError::InvalidSuitePrefix)?;
        if b64.is_empty() {
            return Err(DhtError::InvalidEncoding("empty capability token body"));
        }

        let raw = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(b64)
                .map_err(|_| DhtError::InvalidEncoding("invalid base64url in capability token"))?,
        );
        if raw.len() <= CAPABILITY_BINARY_MAGIC.len()
            || &raw[..4] != SUITE_TAG.as_slice()
            || &raw[..CAPABILITY_BINARY_MAGIC.len()] != CAPABILITY_BINARY_MAGIC
        {
            return Err(DhtError::InvalidEncoding(
                "invalid binary header in capability token",
            ));
        }

        let payload = &raw[CAPABILITY_BINARY_MAGIC.len()..];
        let mut cursor = Cursor::new(payload);
        let cap: Self = ciborium::from_reader(&mut cursor)
            .map_err(|_| DhtError::InvalidEncoding("malformed capability CBOR payload"))?;
        if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != payload.len() {
            return Err(DhtError::InvalidEncoding(
                "trailing bytes in capability CBOR payload",
            ));
        }
        cap.validate()?;
        Ok(cap)
    }
}

impl PartialEq for RecordCapability {
    fn eq(&self, other: &Self) -> bool {
        let writer_eq = match (&self.writer_secret, &other.writer_secret) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(b)),
            (None, None) => true,
            _ => false,
        };
        self.record_id == other.record_id
            && self.secret == other.secret
            && bool::from(self.owner_pk.ct_eq(&other.owner_pk))
            && self.schema == other.schema
            && writer_eq
    }
}

impl Eq for RecordCapability {}

impl Zeroize for RecordCapability {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        if let Some(ref mut ws) = self.writer_secret {
            ws.zeroize();
        }
        self.writer_secret = None;
    }
}

impl Drop for RecordCapability {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for RecordCapability {}

impl FromStr for RecordCapability {
    type Err = DhtError;

    fn from_str(s: &str) -> Result<Self> {
        Self::decode_token(s)
    }
}

impl fmt::Debug for RecordCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordCapability")
            .field("record_id", &self.record_id)
            .field("secret", &"[REDACTED]")
            .field("owner_pk_prefix", &&self.owner_pk[..4])
            .field("schema", &self.schema)
            .field(
                "writer_secret",
                &self.writer_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}
