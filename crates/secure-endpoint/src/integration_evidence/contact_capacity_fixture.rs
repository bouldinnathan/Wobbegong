//! Fully authenticated long history fixtures, with no custody or human authority.
use super::tests::{append_public_keys, identity_fixture, signing};
use ed25519_dalek::{Signer, SigningKey};
use vodozemac::olm::Account;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceCredential, DeviceId, DevicePublicKeys, DeviceTransitionV3,
    ExpiringContactInviteV1, InviteDirectionV1, MAX_MANIFEST_DEVICES_V1, TransitionAction,
    apply_device_transition_v3, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3, expiring_contact_invite_statement_v1,
};

pub(super) fn credential(index: usize) -> DeviceCredential {
    // Distinct role/index domains avoid the small seed helper's overlapping
    // authorization and route-signing keys as the manifest fills all 64 slots.
    let seed = |role| {
        let mut seed = [0; 32];
        seed[0] = role;
        seed[1] = u8::try_from(index).unwrap();
        seed
    };
    let authorization = SigningKey::from_bytes(&seed(201));
    let route = SigningKey::from_bytes(&seed(202));
    let account = Account::new();
    let device = DeviceId::from_bytes([u8::try_from(72 + index).unwrap(); 32]);
    let keys = DevicePublicKeys::from_bytes(
        authorization.verifying_key().to_bytes(),
        account.curve25519_key().to_bytes(),
        *account.ed25519_key().as_bytes(),
        route.verifying_key().to_bytes(),
        seed(203),
    )
    .unwrap();
    let mut statement = b"wobbegong.secure-v1.device-credential\0".to_vec();
    statement.extend_from_slice(&device.to_bytes());
    append_public_keys(&mut statement, &keys);
    DeviceCredential::from_signed_parts(device, keys, authorization.sign(&statement).to_bytes())
        .unwrap()
}
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_IDENTITY_HISTORY_TRANSITIONS_V2, encode_identity_history_v2,
};

pub(super) fn histories() -> (CanonicalIdentityHistoryV2, CanonicalIdentityHistoryV2) {
    histories_for_root(61)
}

pub(super) fn histories_for_root(
    root_seed: u8,
) -> (CanonicalIdentityHistoryV2, CanonicalIdentityHistoryV2) {
    let first = identity_fixture(root_seed, 62, 63, 71, [81; 32]);
    let genesis = DeviceBoundManifestV1::from_genesis(&first.manifest).unwrap();
    let mut current = genesis.clone();
    let mut transitions = Vec::new();
    for index in 0..MAX_IDENTITY_HISTORY_TRANSITIONS_V2 {
        let action = if index < MAX_MANIFEST_DEVICES_V1 - 1 {
            TransitionAction::Enroll(Box::new(credential(index)))
        } else {
            // The original author remains capable throughout; toggle another
            // enrolled device so every step is a valid predecessor extension.
            TransitionAction::SetRecoveryCapable {
                device_id: wobbegong_secure_identity::DeviceId::from_bytes([72; 32]),
                capable: index % 2 == 0,
            }
        };
        let manifest = current.manifest();
        let unsigned = DeviceTransitionV3::from_signed_parts(
            manifest.identity_root(),
            manifest.generation() + 1,
            manifest.manifest_hash(),
            first.device_id,
            action,
            [0; 64],
            [0; 64],
        );
        let recovery = first
            .recovery
            .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
            .to_bytes();
        let partial = DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            unsigned.generation(),
            unsigned.predecessor(),
            unsigned.authorizing_device(),
            unsigned.action().clone(),
            recovery,
            [0; 64],
        );
        let author = first
            .authorization
            .sign(&device_transition_author_signing_bytes_v3(&partial))
            .to_bytes();
        let signed = DeviceTransitionV3::from_signed_parts(
            unsigned.identity_root(),
            unsigned.generation(),
            unsigned.predecessor(),
            unsigned.authorizing_device(),
            unsigned.action().clone(),
            recovery,
            author,
        );
        current = apply_device_transition_v3(&current, &signed).unwrap();
        transitions.push(signed);
    }
    let prior =
        encode_identity_history_v2(&genesis, &transitions[..transitions.len() - 1]).unwrap();
    let candidate = encode_identity_history_v2(&genesis, &transitions).unwrap();
    assert_eq!(
        candidate.transitions().len(),
        MAX_IDENTITY_HISTORY_TRANSITIONS_V2
    );
    assert_eq!(
        candidate.current_manifest().manifest().devices().count(),
        MAX_MANIFEST_DEVICES_V1
    );
    assert!(candidate.as_bytes().len() > 2 * 32 * 1024);
    (prior, candidate)
}

pub(super) fn invite(history: &CanonicalIdentityHistoryV2, expiry: u64) -> Vec<u8> {
    let root = history.current_manifest().manifest().identity_root();
    let direction = InviteDirectionV1::Offer;
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], expiry, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        expiry,
        direction,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    super::encode_canonical_contact_invite_v1(&invite)
        .as_bytes()
        .to_vec()
}
