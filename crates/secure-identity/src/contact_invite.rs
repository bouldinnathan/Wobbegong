//! Schema-6 ceremony semantics; legacy `ContactInvite` remains unchanged.
use super::{IdentityError, IdentityRoot, SafetyCode, VerifiedContact, verify_signature};
use core::fmt;

const DOMAIN: &[u8] = b"wobbegong.secure-v1.expiring-contact-invite\0";

/// Signed ceremony direction. A response cannot be reflected as a fresh offer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InviteDirectionV1 {
    /// Initial contact invitation.
    Offer,
    /// Response in the opposite ceremony direction.
    Response,
}
impl InviteDirectionV1 {
    /// Parses only registered schema-6 direction values.
    /// # Errors
    /// Refuses any value other than zero or one.
    pub const fn from_wire(value: u8) -> Result<Self, IdentityError> {
        match value {
            0 => Ok(Self::Offer),
            1 => Ok(Self::Response),
            _ => Err(IdentityError::ContactMismatch),
        }
    }
    /// Returns the registered direction integer.
    #[must_use]
    pub const fn wire_value(self) -> u8 {
        match self {
            Self::Offer => 0,
            Self::Response => 1,
        }
    }
}

/// Signed but unverified expiring invite. This is not a membership capability.
///
/// Freshness requires a caller-supplied current bucket; this object is not a
/// trusted clock or a persisted single-use/revocation ledger. Public material
/// is intentionally redacted from diagnostics and must not enter discovery.
#[derive(Clone, Eq, PartialEq)]
pub struct ExpiringContactInviteV1 {
    root: IdentityRoot,
    material: [u8; 32],
    expiry: u64,
    direction: InviteDirectionV1,
    signature: [u8; 64],
}
impl ExpiringContactInviteV1 {
    /// Constructs a shape-checked, not authenticated, schema-6 invite.
    /// # Errors
    /// Refuses zero material, expiry or signature.
    pub fn from_signed_parts(
        root: IdentityRoot,
        material: [u8; 32],
        expiry_bucket: u64,
        direction: InviteDirectionV1,
        signature: [u8; 64],
    ) -> Result<Self, IdentityError> {
        check_fields(material, expiry_bucket)?;
        if signature == [0; 64] {
            return Err(IdentityError::InvalidInviteSignature);
        }
        Ok(Self {
            root,
            material,
            expiry: expiry_bucket,
            direction,
            signature,
        })
    }
    /// Returns the unverified root claimed by the invite.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.root
    }
    /// Copies the public ceremony material; never a private key.
    #[must_use]
    pub const fn material(&self) -> [u8; 32] {
        self.material
    }
    /// Returns the signed expiry bucket.
    #[must_use]
    pub const fn expiry_bucket(&self) -> u64 {
        self.expiry
    }
    /// Returns the signed ceremony direction.
    #[must_use]
    pub const fn direction(&self) -> InviteDirectionV1 {
        self.direction
    }
    /// Copies the public root signature.
    #[must_use]
    pub const fn signature(&self) -> [u8; 64] {
        self.signature
    }

    /// Checks the root signature without establishing contact trust.
    ///
    /// This permits preparing an untrusted comparison candidate. It does not
    /// compare a safety code, check direction/expiry, or return `VerifiedContact`.
    /// Canonical wire validation and a separate trusted comparison are required.
    /// # Errors
    /// Refuses an invalid root signature over the exact schema-6 statement.
    pub fn check_signature(&self) -> Result<(), IdentityError> {
        verify_signature(
            self.root.to_bytes(),
            &expiring_contact_invite_statement_v1(
                self.root,
                self.material,
                self.expiry,
                self.direction,
            )?,
            self.signature,
            IdentityError::InvalidInviteSignature,
        )
    }
}
impl fmt::Debug for ExpiringContactInviteV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ExpiringContactInviteV1([redacted])")
    }
}
fn check_fields(material: [u8; 32], expiry: u64) -> Result<(), IdentityError> {
    if material == [0; 32] {
        return Err(IdentityError::InviteMaterialBounds);
    }
    if expiry == 0 {
        return Err(IdentityError::InvalidInviteLifetime);
    }
    Ok(())
}

/// Exact schema-6/profile-4 statement, distinct from the legacy invite domain.
///
/// Domain || be16(6) || be16(4) || root32 || material32 || be64(expiry) || direction8.
/// This helper is not a signer and exports no key or native owner authority.
/// # Errors
/// Refuses zero material or expiry.
pub fn expiring_contact_invite_statement_v1(
    root: IdentityRoot,
    material: [u8; 32],
    expiry_bucket: u64,
    direction: InviteDirectionV1,
) -> Result<Vec<u8>, IdentityError> {
    check_fields(material, expiry_bucket)?;
    let mut bytes = Vec::with_capacity(DOMAIN.len() + 77);
    bytes.extend_from_slice(DOMAIN);
    bytes.extend_from_slice(&6_u16.to_be_bytes());
    bytes.extend_from_slice(&4_u16.to_be_bytes());
    bytes.extend_from_slice(&root.to_bytes());
    bytes.extend_from_slice(&material);
    bytes.extend_from_slice(&expiry_bucket.to_be_bytes());
    bytes.push(direction.wire_value());
    Ok(bytes)
}

/// Verifies an explicitly compared full safety code, direction, expiry and signature.
///
/// The caller must obtain the expected root/code from its explicit out-of-band
/// ceremony, not automatically derive trust from received bytes. Verification
/// identifies a contact only; it grants no route, room, bot or storage permission.
/// Canonical wire must be validated before using decoded fields here.
/// # Errors
/// Refuses mismatched root/code/direction, zero current time, expired invites,
/// and invalid signatures. No repository, replay ledger or membership is changed.
pub fn verify_expiring_contact_v1(
    expected_root: IdentityRoot,
    compared_safety_code: SafetyCode,
    invite: &ExpiringContactInviteV1,
    expected_direction: InviteDirectionV1,
    current_bucket: u64,
) -> Result<VerifiedContact, IdentityError> {
    if expected_root != invite.root
        || expected_root.safety_code() != compared_safety_code
        || invite.direction != expected_direction
    {
        return Err(IdentityError::ContactMismatch);
    }
    if current_bucket == 0 || invite.expiry <= current_bucket {
        return Err(IdentityError::InvalidInviteLifetime);
    }
    invite.check_signature()?;
    Ok(VerifiedContact {
        identity_root: expected_root,
    })
}
