//! Veilid-inspired zero-knowledge encrypted subkey DHT engine (`WBG0`).
//!
//! Endpoints derive self-certifying [`OpaqueRecordId`] addresses from `(owner_pk, schema)`
//! while keeping [`RecordSecret`] strictly local (or inside out-of-band [`RecordCapability`]
//! tokens). Untrusted carriers and blind relays run [`DhtEngine`] to validate schema bounds,
//! slot writer public keys, `Ed25519` signatures, and strict `seq > existing_seq` monotonic
//! progression without ever possessing `RecordSecret` or decrypting subkey ciphertexts.

#![forbid(unsafe_code)]

pub mod engine;
pub mod error;
pub mod records;
pub mod schema;
pub mod subkey;
pub mod types;

#[cfg(test)]
mod tests;

pub use wbg_crypto::SUITE_TAG;

/// Maximum serialized subkey ciphertext payload accepted by DHT storage nodes (32 KiB).
pub const MAX_SUBKEY_CIPHERTEXT_BYTES: usize = 32 * 1024;

pub use engine::{DEFAULT_WATCH_CHANNEL_CAPACITY, DhtEngine, WatchEvent};
pub use error::{DhtError, Result};
pub use records::{
    ContactInviteBundle, DEFAULT_DIRECTORY_SUBKEY_COUNT, DEFAULT_SPACE_OWNER_SLOTS,
    DIRECTORY_DESCRIPTOR_SUBKEY, HANDLE_DIRECTORY_CAP_DOMAIN, HANDLE_DIRECTORY_SUBKEY,
    HANDLE_INDEX_SK_DOMAIN, INVITE_OFFER_SUBKEY, INVITE_RESPONSE_SUBKEY, SPACE_EPOCH_BUNDLE_SUBKEY,
    SPACE_HISTORY_SUBKEY, SPACE_METADATA_SUBKEY, SpaceManifestBundle, contact_directory_schema,
    contact_invite_schema, create_contact_directory, create_contact_directory_with_secret,
    create_contact_invite, create_contact_invite_with_keys, create_space_manifest,
    create_space_manifest_with_secret, derive_handle_lookup_capability, open_invite_offer,
    open_invite_response, seal_invite_offer, seal_invite_response, space_manifest_schema,
};
pub use schema::{DhtSchema, MAX_SCHEMA_CBOR_BYTES, MAX_SCHEMA_SUBKEYS};
pub use subkey::{
    AEAD_TAG_BYTES, DHT_SUBKEY_KDF_DOMAIN, MAX_SUBKEY_PLAINTEXT_BYTES, SignedSubkey,
    build_signing_transcript, build_subkey_aad, derive_subkey_aead_key, open_subkey, seal_subkey,
    seal_subkey_with_nonce, verify_subkey_signature,
};
pub use types::{DHT_ID_DOMAIN, OpaqueRecordId, RecordCapability, RecordSecret, SUITE_PREFIX};
