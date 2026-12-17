//! Public synthetic-key checks of expiring invites, not identity creation.
//! The signing projection below is independent of the implementation helper.

use ed25519_dalek::{Signer, SigningKey};
use wobbegong_secure_identity::{
    ContactInvite, ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, SafetyCode,
    expiring_contact_invite_statement_v1, verify_contact, verify_expiring_contact_v1,
};

const MATERIAL: [u8; 32] = [0xab; 32];
const DOMAIN: &[u8] = b"wobbegong.secure-v1.expiring-contact-invite\0";

#[test]
fn signature_inspection_is_separate_from_expiry_direction_and_compared_trust() {
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        let invite = signed(900, direction);
        assert!(invite.check_signature().is_ok());
        assert!(
            verify_expiring_contact_v1(
                root(51),
                SafetyCode::from_bytes([9; 32]),
                &invite,
                direction,
                800
            )
            .is_err()
        );
        assert!(
            verify_expiring_contact_v1(root(51), root(51).safety_code(), &invite, direction, 900)
                .is_err()
        );
        let opposite = if direction == InviteDirectionV1::Offer {
            InviteDirectionV1::Response
        } else {
            InviteDirectionV1::Offer
        };
        assert!(
            verify_expiring_contact_v1(root(51), root(51).safety_code(), &invite, opposite, 800)
                .is_err()
        );
    }
}

#[test]
fn signature_inspection_rejects_each_modified_signed_field() {
    let original = signed(900, InviteDirectionV1::Offer);
    for changed in [
        ExpiringContactInviteV1::from_signed_parts(
            root(52),
            MATERIAL,
            900,
            InviteDirectionV1::Offer,
            original.signature(),
        ),
        ExpiringContactInviteV1::from_signed_parts(
            root(51),
            [0xac; 32],
            900,
            InviteDirectionV1::Offer,
            original.signature(),
        ),
        ExpiringContactInviteV1::from_signed_parts(
            root(51),
            MATERIAL,
            901,
            InviteDirectionV1::Offer,
            original.signature(),
        ),
        ExpiringContactInviteV1::from_signed_parts(
            root(51),
            MATERIAL,
            900,
            InviteDirectionV1::Response,
            original.signature(),
        ),
        ExpiringContactInviteV1::from_signed_parts(
            root(51),
            MATERIAL,
            900,
            InviteDirectionV1::Offer,
            [1; 64],
        ),
    ] {
        assert!(changed.unwrap().check_signature().is_err());
    }
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn root(seed: u8) -> IdentityRoot {
    IdentityRoot::from_bytes(key(seed).verifying_key().to_bytes()).unwrap()
}

fn projection(
    identity: IdentityRoot,
    material: [u8; 32],
    expiry: u64,
    direction: InviteDirectionV1,
) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.extend_from_slice(&[0, 6, 0, 4]);
    bytes.extend_from_slice(&identity.to_bytes());
    bytes.extend_from_slice(&material);
    bytes.extend_from_slice(&expiry.to_be_bytes());
    bytes.push(match direction {
        InviteDirectionV1::Offer => 0,
        InviteDirectionV1::Response => 1,
    });
    bytes
}

fn signed(expiry: u64, direction: InviteDirectionV1) -> ExpiringContactInviteV1 {
    let signature = key(51)
        .sign(&projection(root(51), MATERIAL, expiry, direction))
        .to_bytes();
    ExpiringContactInviteV1::from_signed_parts(root(51), MATERIAL, expiry, direction, signature)
        .unwrap()
}

fn authenticated(invite: &ExpiringContactInviteV1, current: u64) -> bool {
    let identity = invite.identity_root();
    verify_expiring_contact_v1(
        identity,
        identity.safety_code(),
        invite,
        invite.direction(),
        current,
    )
    .is_ok()
}

#[test]
fn direction_tags_are_exact_and_every_other_byte_is_refused() {
    assert_eq!(InviteDirectionV1::Offer.wire_value(), 0);
    assert_eq!(InviteDirectionV1::Response.wire_value(), 1);
    assert!(matches!(
        InviteDirectionV1::from_wire(0).unwrap(),
        InviteDirectionV1::Offer
    ));
    assert!(matches!(
        InviteDirectionV1::from_wire(1).unwrap(),
        InviteDirectionV1::Response
    ));
    for value in 2..=u8::MAX {
        assert!(InviteDirectionV1::from_wire(value).is_err());
    }
}

#[test]
fn exact_statement_and_public_getters_match_independent_projection() {
    for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
        for expiry in [2, 900, u64::MAX] {
            let invite = signed(expiry, direction);
            let statement =
                expiring_contact_invite_statement_v1(root(51), MATERIAL, expiry, direction)
                    .unwrap();
            assert_eq!(statement, projection(root(51), MATERIAL, expiry, direction));
            assert_eq!(statement.len(), DOMAIN.len() + 77);
            assert_eq!(invite.identity_root(), root(51));
            assert_eq!(invite.material(), MATERIAL);
            assert_eq!(invite.expiry_bucket(), expiry);
            assert_eq!(invite.direction().wire_value(), direction.wire_value());
            assert_eq!(invite.signature(), key(51).sign(&statement).to_bytes());
            let verified =
                verify_expiring_contact_v1(root(51), root(51).safety_code(), &invite, direction, 1)
                    .unwrap();
            assert_eq!(verified.identity_root(), root(51));
        }
    }
}

#[test]
fn zero_material_expiry_or_signature_is_not_constructible() {
    for (material, expiry, signature) in [
        ([0; 32], 900, [1; 64]),
        (MATERIAL, 0, [1; 64]),
        (MATERIAL, 900, [0; 64]),
    ] {
        assert!(
            ExpiringContactInviteV1::from_signed_parts(
                root(51),
                material,
                expiry,
                InviteDirectionV1::Offer,
                signature,
            )
            .is_err()
        );
    }
    for (material, expiry) in [([0; 32], 900), (MATERIAL, 0)] {
        assert!(
            expiring_contact_invite_statement_v1(
                root(51),
                material,
                expiry,
                InviteDirectionV1::Offer,
            )
            .is_err()
        );
    }
    assert!(authenticated(&signed(900, InviteDirectionV1::Offer), 1));
}

#[test]
fn full_root_safety_code_and_expected_direction_are_required() {
    let invite = signed(900, InviteDirectionV1::Offer);
    assert!(
        verify_expiring_contact_v1(
            root(52),
            root(52).safety_code(),
            &invite,
            InviteDirectionV1::Offer,
            1,
        )
        .is_err()
    );
    let code = root(51).safety_code().to_bytes();
    for index in 0..code.len() {
        let mut wrong = code;
        wrong[index] ^= 1;
        assert!(
            verify_expiring_contact_v1(
                root(51),
                SafetyCode::from_bytes(wrong),
                &invite,
                InviteDirectionV1::Offer,
                1,
            )
            .is_err()
        );
    }
    assert!(
        verify_expiring_contact_v1(
            root(51),
            root(51).safety_code(),
            &invite,
            InviteDirectionV1::Response,
            1,
        )
        .is_err()
    );
    assert!(authenticated(&invite, 1));
    assert!(authenticated(&signed(900, InviteDirectionV1::Response), 1));
}

#[test]
fn expiry_boundary_and_zero_current_fail_without_integer_wraparound() {
    let invite = signed(900, InviteDirectionV1::Offer);
    for current in [0, 900, 901, u64::MAX] {
        assert!(!authenticated(&invite, current));
    }
    assert!(authenticated(&invite, 899));
    let maximum = signed(u64::MAX, InviteDirectionV1::Response);
    assert!(authenticated(&maximum, u64::MAX - 1));
    assert!(!authenticated(&maximum, u64::MAX));
    assert!(!authenticated(&signed(1, InviteDirectionV1::Offer), 1));
}

#[test]
fn signed_root_material_expiry_and_direction_cannot_be_substituted() {
    let invite = signed(900, InviteDirectionV1::Offer);
    let rebuild = |identity, material, expiry, direction| {
        ExpiringContactInviteV1::from_signed_parts(
            identity,
            material,
            expiry,
            direction,
            invite.signature(),
        )
        .unwrap()
    };
    // Verification uses each substituted claim's own root/direction, so these
    // controls cannot pass merely because caller expectations mismatch.
    assert!(!authenticated(
        &rebuild(root(52), MATERIAL, 900, InviteDirectionV1::Offer),
        1,
    ));
    for index in 0..MATERIAL.len() {
        let mut material = MATERIAL;
        material[index] ^= 1;
        assert!(!authenticated(
            &rebuild(root(51), material, 900, InviteDirectionV1::Offer),
            1,
        ));
    }
    assert!(!authenticated(
        &rebuild(root(51), MATERIAL, 901, InviteDirectionV1::Offer),
        1,
    ));
    assert!(!authenticated(
        &rebuild(root(51), MATERIAL, 900, InviteDirectionV1::Response),
        1,
    ));
    assert!(authenticated(&invite, 1));
}

#[test]
fn every_signature_byte_wrong_signer_and_noncanonical_scalar_are_refused() {
    let invite = signed(900, InviteDirectionV1::Offer);
    let check = |signature| {
        let changed = ExpiringContactInviteV1::from_signed_parts(
            root(51),
            MATERIAL,
            900,
            InviteDirectionV1::Offer,
            signature,
        )
        .unwrap();
        assert!(!authenticated(&changed, 1));
    };
    for index in 0..64 {
        let mut signature = invite.signature();
        signature[index] ^= 1;
        check(signature);
    }
    check(
        key(52)
            .sign(&projection(
                root(51),
                MATERIAL,
                900,
                InviteDirectionV1::Offer,
            ))
            .to_bytes(),
    );
    let mut noncanonical = invite.signature();
    noncanonical[63] |= 0x80;
    check(noncanonical);
    assert!(authenticated(&invite, 1));
}

#[test]
fn domain_schema_and_profile_are_cryptographically_bound() {
    let original = projection(root(51), MATERIAL, 900, InviteDirectionV1::Offer);
    for offset in [0, DOMAIN.len() - 1, DOMAIN.len() + 1, DOMAIN.len() + 3] {
        let mut wrong_statement = original.clone();
        wrong_statement[offset] ^= 1;
        let invite = ExpiringContactInviteV1::from_signed_parts(
            root(51),
            MATERIAL,
            900,
            InviteDirectionV1::Offer,
            key(51).sign(&wrong_statement).to_bytes(),
        )
        .unwrap();
        assert!(!authenticated(&invite, 1));
    }
    assert!(authenticated(&signed(900, InviteDirectionV1::Offer), 1));
}

#[test]
fn legacy_material_bounds_and_signatures_stay_separate_in_both_directions() {
    for length in [16_usize, 32, 64] {
        let material = vec![0xab; length];
        let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
        statement.extend_from_slice(&root(51).to_bytes());
        statement.extend_from_slice(&u16::try_from(length).unwrap().to_be_bytes());
        statement.extend_from_slice(&material);
        let signature = key(51).sign(&statement).to_bytes();
        let legacy = ContactInvite::from_signed_parts(root(51), material, signature).unwrap();
        assert!(verify_contact(root(51), root(51).safety_code(), &legacy).is_ok());
        if length == 32 {
            let wrong_domain = ExpiringContactInviteV1::from_signed_parts(
                root(51),
                MATERIAL,
                900,
                InviteDirectionV1::Offer,
                signature,
            )
            .unwrap();
            assert!(!authenticated(&wrong_domain, 1));
        }
    }
    for length in [15, 65] {
        assert!(ContactInvite::from_signed_parts(root(51), vec![0xab; length], [1; 64]).is_err());
    }
    let current = signed(900, InviteDirectionV1::Offer);
    let wrong_domain =
        ContactInvite::from_signed_parts(root(51), MATERIAL.to_vec(), current.signature()).unwrap();
    assert!(verify_contact(root(51), root(51).safety_code(), &wrong_domain).is_err());
    assert!(authenticated(&current, 1));
}

#[test]
fn diagnostics_are_bounded_and_do_not_print_public_invite_material() {
    let invite = signed(900, InviteDirectionV1::Offer);
    let debug = format!("{invite:?}");
    assert!(debug.len() <= 256);
    assert!(debug.to_ascii_lowercase().contains("[redacted]"));
    for field in [
        format!("{:?}", invite.material()),
        format!("{:?}", invite.signature()),
        format!("{:?}", invite.identity_root().to_bytes()),
    ] {
        assert!(!debug.contains(&field));
    }
    let rejected = verify_expiring_contact_v1(
        root(51),
        root(51).safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        900,
    )
    .unwrap_err();
    for rendered in [format!("{rejected}"), format!("{rejected:?}")] {
        assert!(rendered.len() <= 128);
        assert!(!rendered.contains(&format!("{MATERIAL:?}")));
        assert!(!rendered.contains(&format!("{:?}", invite.signature())));
    }
}
