//! Genuine restored first-device keys; controlled peers, not native/independent acceptance.
use super::*;
use crate::integration_evidence::{
    AuthenticatedRouteBundleV1, EncodedRouteBundleV1, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1,
    PRODUCTION_ROUTE_BUNDLES_ENABLED, RouteBundlePeerV1, decode_canonical_route_bundle_v1,
    open_route_bundle_for_evidence_v1, route_bundle_wire as wire,
    seal_route_bundle_for_evidence_v1,
};
use hpke::{OpModeS, setup_receiver};

fn peer(source: &Source) -> RouteBundlePeerV1<'_> {
    RouteBundlePeerV1::new(
        verified(&source.owner),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
    )
    .unwrap()
}
fn issue(case: &Case, bootstrap: bool) -> EncodedRouteBundleV1 {
    let Owner::First(receiver) = &case.owner else {
        panic!("first-device fixture");
    };
    let target = RouteBundlePeerV1::new(
        verified(receiver),
        receiver.identity_history().unwrap(),
        receiver.local_device().unwrap(),
    )
    .unwrap();
    let held = case.peer.owner.unlocked.as_ref().unwrap();
    seal_route_bundle_for_evidence_v1(
        &held.history,
        held.roles.device,
        &held.roles.authorization,
        &target,
        &case.route,
        bootstrap.then_some(&case.bundle),
        ExpiryBucket::new(800).unwrap(),
    )
    .unwrap()
}
fn open(
    case: &Case,
    bytes: &[u8],
    current: u64,
) -> Result<AuthenticatedRouteBundleV1, crate::integration_evidence::RouteBundleError> {
    let Owner::First(receiver) = &case.owner else {
        panic!("first-device fixture");
    };
    let held = receiver.unlocked.as_ref().unwrap();
    let secret = Zeroizing::new(held.roles.route.to_bytes().as_slice().try_into().unwrap());
    open_route_bundle_for_evidence_v1(
        bytes,
        &held.history,
        held.roles.device,
        &secret,
        &peer(&case.peer),
        ExpiryBucket::new(current).unwrap(),
    )
}
#[test]
fn signed_route_roundtrip_optional_bootstrap_and_reencryption_preserve_commitment() {
    assert!(!std::hint::black_box(PRODUCTION_ROUTE_BUNDLES_ENABLED));
    let mut case = Case::new(Kind::First, true);
    for (bootstrap, direction) in [
        (false, RouteDirection::Outbound),
        (true, RouteDirection::Outbound),
        (false, RouteDirection::Inbound),
        (true, RouteDirection::Inbound),
    ] {
        case.route.direction = direction;
        let first = issue(&case, bootstrap);
        let second = issue(&case, bootstrap);
        assert_ne!(first.as_bytes(), second.as_bytes());
        let parsed =
            decode_canonical_route_bundle_v1(first.as_bytes(), MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1)
                .unwrap();
        assert_eq!(parsed.as_bytes().as_ptr(), first.as_bytes().as_ptr());
        let opened = open(&case, first.as_bytes(), 800).unwrap();
        assert_eq!(opened.route(), &case.route);
        assert_eq!(opened.bootstrap_prekey(), bootstrap.then_some(&case.bundle));
        assert_eq!(
            opened.issuer_identity(),
            case.peer.owner.manifest().unwrap().identity_root()
        );
        assert_eq!(
            opened.recipient_identity(),
            case.owner.manifest().identity_root()
        );
        assert_eq!(opened.recipient_device(), case.owner.device());
        assert_eq!(
            opened.issuer_manifest(),
            case.peer.owner.manifest().unwrap().manifest_hash()
        );
        assert_eq!(
            opened.recipient_manifest(),
            case.owner.manifest().manifest_hash()
        );
        assert_eq!(
            opened.commitment(),
            open(&case, second.as_bytes(), 800).unwrap().commitment()
        );
        assert_eq!(
            opened.commitment(),
            open(&case, first.as_bytes(), 800).unwrap().commitment()
        );
        for text in [
            format!("{opened:?}"),
            format!("{first:?}"),
            format!("{parsed:?}"),
            format!("{:?}", peer(&case.peer)),
        ] {
            assert!(text.contains("redacted"));
            assert!(!text.contains("route_handle"));
        }
    }
}

#[test]
fn route_bundle_rejects_every_ciphertext_byte_mutation_truncation_and_expiry() {
    let case = Case::new(Kind::First, true);
    let bundle = issue(&case, true);
    // Every byte, including header, encapsulation, ciphertext and tag, is covered.
    for index in 0..bundle.as_bytes().len() {
        let mut changed = bundle.as_bytes().to_vec();
        changed[index] ^= 1;
        assert!(open(&case, &changed, 800).is_err(), "mutation must refuse");
        assert!(
            open(&case, &bundle.as_bytes()[..index], 800).is_err(),
            "truncation must refuse"
        );
    }
    assert!(open(&case, bundle.as_bytes(), case.route.expiry().get()).is_err());
    let mut trailing = bundle.as_bytes().to_vec();
    trailing.push(0);
    assert!(open(&case, &trailing, 800).is_err());
}

#[test]
fn wrong_recipient_key_contact_device_and_changed_manifest_refuse() {
    let mut case = Case::new(Kind::First, true);
    let bundle = issue(&case, true);
    let other = Case::new(Kind::First, true);
    assert!(open(&other, bundle.as_bytes(), 800).is_err());
    let Owner::First(receiver) = &case.owner else {
        unreachable!();
    };
    let held = receiver.unlocked.as_ref().unwrap();
    assert!(
        open_route_bundle_for_evidence_v1(
            bundle.as_bytes(),
            &held.history,
            held.roles.device,
            &[5; 32],
            &peer(&case.peer),
            ExpiryBucket::new(800).unwrap()
        )
        .is_err()
    );
    assert!(
        RouteBundlePeerV1::new(
            verified(&other.peer.owner),
            &held.history,
            held.roles.device
        )
        .is_err()
    );
    assert!(
        RouteBundlePeerV1::new(
            verified(receiver),
            &held.history,
            DeviceId::from_bytes([77; 32])
        )
        .is_err()
    );
    // Genuine signed peer enrollment replaces the manifest; the original bundle
    // must not silently acquire this later membership context.
    case.peer.live(242, "route history transition", true);
    let (_, offer, selection) = target();
    case.peer.export(&offer, &selection);
    assert!(open(&case, bundle.as_bytes(), 800).is_err());
}

#[test]
fn route_issuance_rejects_wrong_signer_route_and_bootstrap() {
    let case = Case::new(Kind::First, true);
    let Owner::First(receiver) = &case.owner else {
        unreachable!();
    };
    let held = case.peer.owner.unlocked.as_ref().unwrap();
    let recipient = RouteBundlePeerV1::new(
        verified(receiver),
        receiver.identity_history().unwrap(),
        receiver.local_device().unwrap(),
    )
    .unwrap();
    let wrong = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
    assert!(
        seal_route_bundle_for_evidence_v1(
            &held.history,
            held.roles.device,
            &wrong,
            &recipient,
            &case.route,
            None,
            ExpiryBucket::new(800).unwrap()
        )
        .is_err()
    );
    let mut bad = case.bundle.clone();
    bad.authorization_signature[0] ^= 1;
    assert!(
        seal_route_bundle_for_evidence_v1(
            &held.history,
            held.roles.device,
            &held.roles.authorization,
            &recipient,
            &case.route,
            Some(&bad),
            ExpiryBucket::new(800).unwrap()
        )
        .is_err()
    );
    let mut bad_route = case.route.clone();
    bad_route.recipient_device = receiver.local_device().unwrap();
    assert!(
        seal_route_bundle_for_evidence_v1(
            &held.history,
            held.roles.device,
            &held.roles.authorization,
            &recipient,
            &bad_route,
            None,
            ExpiryBucket::new(800).unwrap()
        )
        .is_err()
    );
    assert!(
        seal_route_bundle_for_evidence_v1(
            &held.history,
            held.roles.device,
            &held.roles.authorization,
            &peer(&case.peer),
            &case.route,
            None,
            ExpiryBucket::new(800).unwrap()
        )
        .is_err()
    );
}

#[test]
fn authenticated_route_supplies_actual_olm_and_hpke_dm_inputs() {
    let mut case = Case::new(Kind::First, true);
    let encrypted = issue(&case, true);
    let authenticated = open(&case, encrypted.as_bytes(), 800).unwrap();
    let mut plan = case.plan(243, "authenticated route input", true);
    plan.routes = vec![authenticated.route().clone()];
    plan.bootstrap = vec![authenticated.bootstrap_prekey().unwrap().clone()];
    let committed = case.apply(&plan).unwrap();
    case.decrypt_and_verify(&committed, &plan);
    assert_eq!(versions(&case.model), [1]);
    // The portable seam remains explicit: no native resolver, persisted epoch
    // selection, ordinary client admission or transport follows this result.
}

fn context(h: &wire::Header) -> Vec<u8> {
    let mut out = b"wobbegong/route-bundle/info/v1\0".to_vec();
    for id in [9u16, 32, 1, 4, 0x20, 1, 1] {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out.push(0xa6);
    out.extend_from_slice(&wire::header_fields(h));
    out
}
fn aad(h: &wire::Header, enc: &[u8; 32]) -> Vec<u8> {
    let mut out = b"wobbegong/route-bundle/aad/v1\0".to_vec();
    out.push(0xa6);
    out.extend_from_slice(&wire::header_fields(h));
    out.extend_from_slice(enc);
    out
}
#[test]
fn valid_hpke_with_forged_device_signature_never_authenticates_a_route() {
    let case = Case::new(Kind::First, true);
    let bundle = issue(&case, true);
    let outer = wire::decode_outer(bundle.as_bytes(), MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).unwrap();
    let Owner::First(receiver) = &case.owner else {
        unreachable!();
    };
    let held = receiver.unlocked.as_ref().unwrap();
    let enc: [u8; 32] = outer.combined[..32].try_into().unwrap();
    let encapsulated = <RouteKem as KemTrait>::EncappedKey::from_bytes(&enc).unwrap();
    let mut opener = setup_receiver::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &held.roles.route,
        &encapsulated,
        &context(&outer.header),
    )
    .unwrap();
    let mut plain = Zeroizing::new(
        opener
            .open(&outer.combined[32..], &aad(&outer.header, &enc))
            .unwrap(),
    );
    let last = plain.len() - 1;
    plain[last] ^= 1;
    // A party knowing only the public key can produce valid Base HPKE. Rewrap
    // with unchanged encapsulation context through an explicit fresh sender.
    let public = RouteKem::sk_to_pk(&held.roles.route);
    let (new_enc, mut sender) = hpke::setup_sender::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public,
        &context(&outer.header),
    )
    .unwrap();
    let new_enc: [u8; 32] = new_enc.to_bytes().as_slice().try_into().unwrap();
    let encrypted = sender.seal(&plain, &aad(&outer.header, &new_enc)).unwrap();
    let mut combined = new_enc.to_vec();
    combined.extend_from_slice(&encrypted);
    let forged = wire::encode_outer(&outer.header, &combined);
    assert!(decode_canonical_route_bundle_v1(&forged, MAX_ENCRYPTED_ROUTE_BUNDLE_BYTES_V1).is_ok());
    assert!(open(&case, &forged, 800).is_err());
}
