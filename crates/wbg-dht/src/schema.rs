//! Subkey authorization schemas (`SingleOwner` and `SlotRoster`) for `wbg-dht`.

use std::io::Cursor;

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::error::{DhtError, Result};

/// Maximum total subkeys permitted in a single DHT record schema.
pub const MAX_SCHEMA_SUBKEYS: u16 = 1024;

/// Maximum serialized CBOR byte size accepted when decoding a `DhtSchema`.
pub const MAX_SCHEMA_CBOR_BYTES: usize = 48 * 1024;

/// Zero-knowledge subkey write-authorization schema bound into `OpaqueRecordId`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DhtSchema {
    /// Owner-controlled record where subkeys `0..subkey_count` must be signed by `owner_pk`.
    SingleOwner {
        /// Number of subkey slots (`1..=MAX_SCHEMA_SUBKEYS`).
        subkey_count: u16,
    },
    /// Multi-writer roster where `0..owner_slots` require `owner_pk` and
    /// subkey `owner_slots + i` requires `member_writers[i]`.
    SlotRoster {
        /// Number of leading slots reserved for `owner_pk`.
        owner_slots: u16,
        /// Per-slot delegated `Ed25519` writer public keys for slots `owner_slots..`.
        member_writers: Vec<[u8; 32]>,
    },
    /// First-claimant-pinned record where each subkey `0..subkey_count` accepts any valid
    /// `Ed25519` `writer_pk` on its initial claim and pins all subsequent updates to that exact
    /// first claimant's `writer_pk`.
    FirstClaimant {
        /// Number of subkey slots (`1..=MAX_SCHEMA_SUBKEYS`).
        subkey_count: u16,
    },
}

impl DhtSchema {
    /// Validates structural bounds and ensures total subkeys fall within `1..=MAX_SCHEMA_SUBKEYS`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidSchema`] if total subkeys is zero, or
    /// [`DhtError::SchemaTooLarge`] if total subkeys exceed [`MAX_SCHEMA_SUBKEYS`].
    pub fn validate(&self) -> Result<u16> {
        let total = match self {
            Self::SingleOwner { subkey_count } | Self::FirstClaimant { subkey_count } => {
                usize::from(*subkey_count)
            }
            Self::SlotRoster {
                owner_slots,
                member_writers,
            } => usize::from(*owner_slots).saturating_add(member_writers.len()),
        };

        if total == 0 {
            return Err(DhtError::InvalidSchema(
                "schema must define at least one subkey",
            ));
        }
        if total > usize::from(MAX_SCHEMA_SUBKEYS) {
            return Err(DhtError::SchemaTooLarge {
                total_subkeys: total,
                max_subkeys: MAX_SCHEMA_SUBKEYS,
            });
        }
        u16::try_from(total).map_err(|_| DhtError::SchemaTooLarge {
            total_subkeys: total,
            max_subkeys: MAX_SCHEMA_SUBKEYS,
        })
    }

    /// Returns the total number of subkeys if valid.
    ///
    /// # Errors
    ///
    /// Propagates schema validation errors from [`Self::validate`].
    pub fn subkey_count(&self) -> Result<u16> {
        self.validate()
    }

    /// Returns the `Ed25519` public key authorized to sign writes to `subkey`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidSchema`] / [`DhtError::SchemaTooLarge`] if the schema
    /// is invalid, or [`DhtError::SubkeyOutOfBounds`] if `subkey` is outside `[0, subkey_count)`.
    pub fn authorized_writer<'a>(
        &'a self,
        owner_pk: &'a [u8; 32],
        subkey: u16,
    ) -> Result<&'a [u8; 32]> {
        let subkey_count = self.validate()?;
        if subkey >= subkey_count {
            return Err(DhtError::SubkeyOutOfBounds {
                subkey,
                subkey_count,
            });
        }

        match self {
            Self::SingleOwner { .. } => Ok(owner_pk),
            Self::FirstClaimant { .. } => Err(DhtError::UnauthorizedWriter { subkey }),
            Self::SlotRoster {
                owner_slots,
                member_writers,
            } => {
                if subkey < *owner_slots {
                    Ok(owner_pk)
                } else {
                    let member_idx = usize::from(subkey - *owner_slots);
                    member_writers
                        .get(member_idx)
                        .ok_or(DhtError::SubkeyOutOfBounds {
                            subkey,
                            subkey_count,
                        })
                }
            }
        }
    }

    /// Verifies that `writer_pk` is authorized to sign writes to `subkey` under `owner_pk`.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::SubkeyOutOfBounds`] if `subkey` is out of range, or
    /// [`DhtError::UnauthorizedWriter`] if `writer_pk` does not match the slot's expected key.
    pub fn verify_writer(
        &self,
        owner_pk: &[u8; 32],
        subkey: u16,
        writer_pk: &[u8; 32],
    ) -> Result<()> {
        self.verify_writer_with_existing(owner_pk, subkey, writer_pk, None)
    }

    /// Verifies that `writer_pk` is authorized to sign writes to `subkey`, additionally enforcing
    /// first-claimant pinning against `existing_writer_pk` for [`Self::FirstClaimant`] records.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::SubkeyOutOfBounds`] if `subkey` is out of range, or
    /// [`DhtError::UnauthorizedWriter`] if `writer_pk` is unauthorized or violates first-claimant pinning.
    pub fn verify_writer_with_existing(
        &self,
        owner_pk: &[u8; 32],
        subkey: u16,
        writer_pk: &[u8; 32],
        existing_writer_pk: Option<&[u8; 32]>,
    ) -> Result<()> {
        let subkey_count = self.validate()?;
        if subkey >= subkey_count {
            return Err(DhtError::SubkeyOutOfBounds {
                subkey,
                subkey_count,
            });
        }
        match self {
            Self::FirstClaimant { .. } => {
                if let Some(pinned) = existing_writer_pk
                    && !bool::from(pinned.ct_eq(writer_pk))
                {
                    return Err(DhtError::UnauthorizedWriter { subkey });
                }
                Ok(())
            }
            Self::SingleOwner { .. } | Self::SlotRoster { .. } => {
                let expected = self.authorized_writer(owner_pk, subkey)?;
                if bool::from(expected.ct_eq(writer_pk)) {
                    Ok(())
                } else {
                    Err(DhtError::UnauthorizedWriter { subkey })
                }
            }
        }
    }

    /// Returns the first delegated member slot index (`owner_slots + i`) assigned to `member_pk`.
    #[must_use]
    pub fn member_subkey_index(&self, member_pk: &[u8; 32]) -> Option<u16> {
        match self {
            Self::SingleOwner { .. } | Self::FirstClaimant { .. } => None,
            Self::SlotRoster {
                owner_slots,
                member_writers,
            } => member_writers
                .iter()
                .position(|pk| bool::from(pk.ct_eq(member_pk)))
                .and_then(|idx| {
                    let offset = u16::try_from(idx).ok()?;
                    owner_slots.checked_add(offset)
                }),
        }
    }

    /// Encodes the validated schema into deterministic canonical CBOR bytes.
    ///
    /// # Errors
    ///
    /// Returns an error if schema validation or CBOR serialization fails.
    pub fn to_canonical_cbor(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut buf = Vec::with_capacity(64);
        ciborium::into_writer(self, &mut buf)
            .map_err(|_| DhtError::InvalidEncoding("failed to serialize schema CBOR"))?;
        Ok(buf)
    }

    /// Decodes and validates a `DhtSchema` from canonical CBOR bytes, rejecting trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DhtError::InvalidEncoding`] on malformed/oversized/trailing CBOR, or
    /// schema validation errors if bounds are violated.
    pub fn from_canonical_cbor(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SCHEMA_CBOR_BYTES {
            return Err(DhtError::InvalidEncoding("invalid schema CBOR length"));
        }
        let mut cursor = Cursor::new(bytes);
        let schema: Self = ciborium::from_reader(&mut cursor)
            .map_err(|_| DhtError::InvalidEncoding("malformed schema CBOR"))?;
        if usize::try_from(cursor.position()).unwrap_or(usize::MAX) != bytes.len() {
            return Err(DhtError::InvalidEncoding(
                "trailing bytes after schema CBOR",
            ));
        }
        schema.validate()?;
        Ok(schema)
    }
}
