//! High-level protocol record constructors and sealing helpers for:
//! 1. 2-slot `SlotRoster` 1-shot Contact Invites,
//! 2. `SingleOwner` Contact/Prekey Directories, and
//! 3. `SlotRoster` Space/Channel Manifests.

use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use zeroize::Zeroizing;

use crate::error::{DhtError, Result};
use crate::schema::DhtSchema;
use crate::subkey::SignedSubkey;
use crate::types::{OpaqueRecordId, RecordCapability, RecordSecret};

/// Slot `0` of a 1-shot Contact Invite record: inviter's offer (`PreKeyBundle` + `PrivateRoute`).
pub const INVITE_OFFER_SUBKEY: u16 = 0;

/// Slot `1` of a 1-shot Contact Invite record: invitee's handshake response signed by ephemeral key.
pub const INVITE_RESPONSE_SUBKEY: u16 = 1;

/// Slot `0` of a `SingleOwner` Contact/Prekey Directory record: signed descriptor + route.
pub const DIRECTORY_DESCRIPTOR_SUBKEY: u16 = 0;

/// Default subkey count for a `SingleOwner` Contact/Prekey Directory record.
pub const DEFAULT_DIRECTORY_SUBKEY_COUNT: u16 = 16;

/// Slot `0` of a `FirstClaimant` self-certifying `user@domain` Handle Directory record.
pub const HANDLE_DIRECTORY_SUBKEY: u16 = 0;

/// Domain-separation context for deriving the outer lookup `owner_pk` of `user@domain`.
pub const HANDLE_INDEX_SK_DOMAIN: &str = "wbg.v0.handle-index-sk-v1";

/// Domain-separation context for deriving the `RecordSecret` of `user@domain`.
pub const HANDLE_DIRECTORY_CAP_DOMAIN: &str = "wbg.v0.handle-directory-cap-v1";

/// Slot `0` of a Space/Channel manifest record: metadata, channel directory, and active `epoch`.
pub const SPACE_METADATA_SUBKEY: u16 = 0;

/// Slot `1` of a Space/Channel manifest record: KEM-wrapped `SpaceEpochBundle` / role policy.
pub const SPACE_EPOCH_BUNDLE_SUBKEY: u16 = 1;

/// Logical subkey index constant for encrypted Space channel history pointers.
pub const SPACE_HISTORY_SUBKEY: u16 = 2;

/// Default owner-reserved slot count for Space/Channel manifest records.
pub const DEFAULT_SPACE_OWNER_SLOTS: u16 = 2;

/// Bundle returned when creating a 2-slot `SlotRoster` 1-shot Contact Invite record.
#[derive(Debug, Clone)]
pub struct ContactInviteBundle {
    /// Self-certifying public record address to register on DHT / relay nodes.
    pub record_id: OpaqueRecordId,
    /// 2-slot `SlotRoster` schema (`owner_slots: 1`, `member_writers: [invitee_writer_pk]`).
    pub schema: DhtSchema,
    /// Ephemeral `Ed25519` public key assigned to slot `1` (invitee response slot).
    pub invitee_writer_pk: [u8; 32],
    /// Inviter's local capability (`writer_secret: None`; reads slot `1`, seals slot `0` with owner key).
    pub inviter_capability: RecordCapability,
    /// Invitee's capability (`writer_secret: Some(...)`; encode via [`RecordCapability::encode_token`]).
    pub invitee_capability: RecordCapability,
}

impl ContactInviteBundle {
    /// Seals the inviter's offer payload into slot `0` (`INVITE_OFFER_SUBKEY`).
    ///
    /// # Errors
    ///
    /// Returns an error if `owner_sk` does not match `owner_pk` or sealing fails.
    pub fn seal_offer(
        &self,
        owner_sk: &SigningKey,
        seq: u64,
        offer_plaintext: &[u8],
    ) -> Result<SignedSubkey> {
        seal_invite_offer(&self.inviter_capability, owner_sk, seq, offer_plaintext)
    }

    /// Verifies and decrypts the invitee's response from slot `1` (`INVITE_RESPONSE_SUBKEY`).
    ///
    /// # Errors
    ///
    /// Returns an error if `entry.subkey != 1`, signature/writer check fails, or decryption fails.
    pub fn open_response(&self, entry: &SignedSubkey) -> Result<Vec<u8>> {
        open_invite_response(&self.inviter_capability, entry)
    }
}

/// Builds the canonical 2-slot `SlotRoster` schema for a 1-shot Contact Invite.
#[must_use]
pub fn contact_invite_schema(invitee_writer_pk: [u8; 32]) -> DhtSchema {
    DhtSchema::SlotRoster {
        owner_slots: 1,
        member_writers: vec![invitee_writer_pk],
    }
}

/// Creates a fresh 2-slot `SlotRoster` 1-shot Contact Invite record with a random
/// [`RecordSecret`] and fresh ephemeral invitee `Ed25519` writer keypair.
///
/// # Errors
///
/// Propagates schema/addressing errors (infallible for valid 2-slot parameters).
pub fn create_contact_invite(owner_pk: [u8; 32]) -> Result<ContactInviteBundle> {
    let secret = RecordSecret::random();
    let invitee_sk = SigningKey::generate(&mut OsRng);
    create_contact_invite_with_keys(owner_pk, secret, &invitee_sk)
}

/// Deterministic-key constructor for a 2-slot `SlotRoster` 1-shot Contact Invite record.
///
/// # Errors
///
/// Propagates schema/addressing errors from [`RecordCapability::new`].
pub fn create_contact_invite_with_keys(
    owner_pk: [u8; 32],
    secret: RecordSecret,
    ephemeral_writer_signer: &SigningKey,
) -> Result<ContactInviteBundle> {
    let invitee_writer_pk = ephemeral_writer_signer.verifying_key().to_bytes();
    let schema = contact_invite_schema(invitee_writer_pk);
    let host_cap = RecordCapability::new(owner_pk, schema.clone(), secret.clone(), None)?;
    let guest_cap = RecordCapability::new(
        owner_pk,
        schema.clone(),
        secret,
        Some(ephemeral_writer_signer.to_bytes()),
    )?;

    Ok(ContactInviteBundle {
        record_id: host_cap.record_id,
        schema,
        invitee_writer_pk,
        inviter_capability: host_cap,
        invitee_capability: guest_cap,
    })
}

/// Seals the inviter's offer into slot `0` (`INVITE_OFFER_SUBKEY`) signed by `owner_sk`.
///
/// # Errors
///
/// Returns an error if `owner_sk` does not match `inviter_cap.owner_pk` or sealing fails.
pub fn seal_invite_offer(
    inviter_cap: &RecordCapability,
    owner_sk: &SigningKey,
    seq: u64,
    offer_plaintext: &[u8],
) -> Result<SignedSubkey> {
    inviter_cap.seal_subkey(INVITE_OFFER_SUBKEY, seq, owner_sk, offer_plaintext)
}

/// Verifies and opens the inviter's offer in slot `0` (`INVITE_OFFER_SUBKEY`) using the invitee capability.
///
/// # Errors
///
/// Returns [`DhtError::SubkeyOutOfBounds`] / [`DhtError::UnauthorizedWriter`] if `entry.subkey != 0`,
/// or verification/decryption errors.
pub fn open_invite_offer(invitee_cap: &RecordCapability, entry: &SignedSubkey) -> Result<Vec<u8>> {
    if entry.subkey != INVITE_OFFER_SUBKEY {
        return Err(DhtError::UnauthorizedWriter {
            subkey: entry.subkey,
        });
    }
    invitee_cap.open_subkey(entry)
}

/// Seals the invitee's handshake response into slot `1` (`INVITE_RESPONSE_SUBKEY`) using
/// `invitee_cap.writer_secret`.
///
/// # Errors
///
/// Returns [`DhtError::MissingWriterSecret`] if `invitee_cap` has no `writer_secret`, or sealing errors.
pub fn seal_invite_response(
    invitee_cap: &RecordCapability,
    seq: u64,
    response_plaintext: &[u8],
) -> Result<SignedSubkey> {
    invitee_cap.seal_delegated_subkey(INVITE_RESPONSE_SUBKEY, seq, response_plaintext)
}

/// Verifies and opens the invitee's handshake response in slot `1` (`INVITE_RESPONSE_SUBKEY`).
///
/// # Errors
///
/// Returns [`DhtError::UnauthorizedWriter`] if `entry.subkey != 1`, or verification/decryption errors.
pub fn open_invite_response(
    inviter_cap: &RecordCapability,
    entry: &SignedSubkey,
) -> Result<Vec<u8>> {
    if entry.subkey != INVITE_RESPONSE_SUBKEY {
        return Err(DhtError::UnauthorizedWriter {
            subkey: entry.subkey,
        });
    }
    inviter_cap.open_subkey(entry)
}

/// Builds a validated `SingleOwner` Contact/Prekey Directory schema.
///
/// # Errors
///
/// Returns [`DhtError::InvalidSchema`] or [`DhtError::SchemaTooLarge`] if `subkey_count` is invalid.
pub fn contact_directory_schema(subkey_count: u16) -> Result<DhtSchema> {
    let schema = DhtSchema::SingleOwner { subkey_count };
    schema.validate()?;
    Ok(schema)
}

/// Creates a `SingleOwner` Contact/Prekey Directory capability with a fresh [`RecordSecret`].
///
/// # Errors
///
/// Returns [`DhtError::InvalidSchema`] or [`DhtError::SchemaTooLarge`] if `subkey_count` is invalid.
pub fn create_contact_directory(owner_pk: [u8; 32], subkey_count: u16) -> Result<RecordCapability> {
    create_contact_directory_with_secret(owner_pk, subkey_count, RecordSecret::random())
}

/// Deterministic-secret constructor for a `SingleOwner` Contact/Prekey Directory capability.
///
/// # Errors
///
/// Propagates schema validation errors.
pub fn create_contact_directory_with_secret(
    owner_pk: [u8; 32],
    subkey_count: u16,
    secret: RecordSecret,
) -> Result<RecordCapability> {
    let schema = contact_directory_schema(subkey_count)?;
    RecordCapability::new(owner_pk, schema, secret, None)
}

/// Bundle returned when creating a `SlotRoster` Space or Channel manifest record.
#[derive(Debug, Clone)]
pub struct SpaceManifestBundle {
    /// Self-certifying public record address.
    pub record_id: OpaqueRecordId,
    /// `SlotRoster` schema reserving `owner_slots` for `owner_pk` and `1` slot per member writer.
    pub schema: DhtSchema,
    /// Owner's capability (`writer_secret: None`; signs `0..owner_slots` with owner's `SigningKey`).
    pub owner_capability: RecordCapability,
}

impl SpaceManifestBundle {
    /// Builds a member capability sharing `record_id`, `secret`, `owner_pk`, and `schema`,
    /// optionally attaching the member's delegated `writer_secret` for token export.
    #[must_use]
    pub fn member_capability(&self, writer_secret: Option<[u8; 32]>) -> RecordCapability {
        RecordCapability {
            record_id: self.record_id,
            secret: self.owner_capability.secret.clone(),
            owner_pk: self.owner_capability.owner_pk,
            schema: self.schema.clone(),
            writer_secret,
        }
    }

    /// Looks up the delegated subkey slot index (`owner_slots + i`) for `member_pk`.
    #[must_use]
    pub fn member_slot(&self, member_pk: &[u8; 32]) -> Option<u16> {
        self.schema.member_subkey_index(member_pk)
    }
}

/// Builds a validated `SlotRoster` schema for a serverless Space or Channel manifest record.
///
/// Requires `owner_slots >= 1` so slot `0` is always reserved for owner-signed metadata/epoch state.
///
/// # Errors
///
/// Returns [`DhtError::InvalidSchema`] if `owner_slots == 0` or [`DhtError::SchemaTooLarge`]
/// if total slots exceed [`crate::schema::MAX_SCHEMA_SUBKEYS`].
pub fn space_manifest_schema(owner_slots: u16, member_writers: Vec<[u8; 32]>) -> Result<DhtSchema> {
    if owner_slots == 0 {
        return Err(DhtError::InvalidSchema(
            "Space/Channel manifest requires at least 1 owner slot",
        ));
    }
    let schema = DhtSchema::SlotRoster {
        owner_slots,
        member_writers,
    };
    schema.validate()?;
    Ok(schema)
}

/// Creates a `SlotRoster` Space/Channel manifest record with a fresh [`RecordSecret`].
///
/// # Errors
///
/// Propagates schema validation errors from [`space_manifest_schema`].
pub fn create_space_manifest(
    owner_pk: [u8; 32],
    owner_slots: u16,
    member_writers: Vec<[u8; 32]>,
) -> Result<SpaceManifestBundle> {
    create_space_manifest_with_secret(
        owner_pk,
        owner_slots,
        member_writers,
        RecordSecret::random(),
    )
}

/// Deterministic-secret constructor for a `SlotRoster` Space/Channel manifest record.
///
/// # Errors
///
/// Propagates schema validation errors from [`space_manifest_schema`].
pub fn create_space_manifest_with_secret(
    owner_pk: [u8; 32],
    owner_slots: u16,
    member_writers: Vec<[u8; 32]>,
    secret: RecordSecret,
) -> Result<SpaceManifestBundle> {
    let schema = space_manifest_schema(owner_slots, member_writers)?;
    let owner_capability = RecordCapability::new(owner_pk, schema.clone(), secret, None)?;
    Ok(SpaceManifestBundle {
        record_id: owner_capability.record_id,
        schema,
        owner_capability,
    })
}

/// Derives the deterministic 1-slot [`DhtSchema::FirstClaimant`] lookup [`RecordCapability`]
/// for a canonical `user@domain` address without exposing `canonical_address` to blind relays.
///
/// # Errors
///
/// Returns [`DhtError::InvalidSchema`] if `canonical_address` is empty.
pub fn derive_handle_lookup_capability(canonical_address: &str) -> Result<RecordCapability> {
    if canonical_address.is_empty() {
        return Err(DhtError::InvalidSchema(
            "canonical handle address must not be empty",
        ));
    }
    let index_seed = Zeroizing::new(blake3::derive_key(
        HANDLE_INDEX_SK_DOMAIN,
        canonical_address.as_bytes(),
    ));
    let lookup_sk = SigningKey::from_bytes(&index_seed);
    let owner_pk = lookup_sk.verifying_key().to_bytes();
    drop(lookup_sk);

    let cap_seed = Zeroizing::new(blake3::derive_key(
        HANDLE_DIRECTORY_CAP_DOMAIN,
        canonical_address.as_bytes(),
    ));
    let schema = DhtSchema::FirstClaimant { subkey_count: 1 };
    RecordCapability::from_deterministic_seed(owner_pk, schema, &cap_seed)
}
