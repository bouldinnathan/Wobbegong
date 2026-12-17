use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, encode_canonical_contact_invite_v1,
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use std::time::Duration;
use wobbegong_secure_identity::{DeviceBoundManifestV1, expiring_contact_invite_statement_v1};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;

fn sample(wall: u64, boot: u64) -> Sample {
    Sample {
        wall,
        before: boot,
        after: boot,
    }
}
fn signed(expiry: u64, direction: InviteDirectionV1) -> ExpiringContactInviteV1 {
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], expiry, direction).unwrap();
    ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        expiry,
        direction,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap()
}
fn candidate(expiry: u64) -> ClientContactCandidateV1 {
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    ClientContactCandidateV1::from_canonical(
        encode_canonical_contact_invite_v1(&signed(expiry, InviteDirectionV1::Offer)).as_bytes(),
        history.as_bytes(),
    )
    .unwrap()
}

#[test]
fn native_contact_time_five_minute_boundary_is_exclusive() {
    let start = sample(800 * BUCKET - 1, 40 * SECOND);
    let mut time = Timeline::new(start).unwrap();
    let candidate = candidate(800);
    let before = time.observe(start).unwrap();
    assert_eq!(before, 799);
    candidate
        .check_context(InviteDirectionV1::Offer, before)
        .unwrap();
    let at = time.observe(sample(800 * BUCKET, 40 * SECOND + 1)).unwrap();
    assert_eq!(at, 800);
    assert!(
        candidate
            .check_context(InviteDirectionV1::Offer, at)
            .is_err()
    );
    assert_eq!(
        time.observe(sample(800 * BUCKET + 1, 40 * SECOND + 2))
            .unwrap(),
        800
    );
}

#[test]
fn native_contact_time_observed_rollback_and_restoration_are_permanent_refusal() {
    let first = sample(800 * BUCKET, 50 * SECOND);
    for mutation in 0..4 {
        let mut time = Timeline::new(first).unwrap();
        let good = sample(first.wall + SECOND, first.before + SECOND);
        time.observe(good).unwrap();
        let mut bad = sample(good.wall + SECOND, good.before + SECOND);
        match mutation {
            0 => bad.wall = good.wall - 1,
            1 => bad.before = good.after - 1,
            2 => bad.after = bad.before - 1,
            _ => bad.wall = BUCKET - 1,
        }
        assert!(time.observe(bad).is_err());
        assert!(
            time.observe(sample(good.wall + SECOND, good.before + SECOND))
                .is_err()
        );
    }
}

#[test]
fn native_contact_time_drift_is_bounded_against_original_not_renewed_samples() {
    let first = sample(800 * BUCKET, 50 * SECOND);
    for fast in [false, true] {
        let mut time = Timeline::new(first).unwrap();
        let at_limit = sample(
            first.wall + 5 * SECOND + if fast { DRIFT } else { 0 },
            first.before + 5 * SECOND + if fast { 0 } else { DRIFT },
        );
        time.observe(at_limit).unwrap();
        let exceeded = sample(
            at_limit.wall + SECOND + u64::from(fast),
            at_limit.before + SECOND + u64::from(!fast),
        );
        assert!(time.observe(exceeded).is_err());
        assert!(
            time.observe(sample(first.wall + 10 * SECOND, first.before + 10 * SECOND))
                .is_err()
        );
    }
}

#[test]
fn native_contact_time_sampling_intervals_and_suspend_elapsed_are_accounted() {
    let first = Sample {
        wall: 800 * BUCKET,
        before: SECOND,
        after: 3 * SECOND,
    };
    let mut time = Timeline::new(first).unwrap();
    let delayed = Sample {
        wall: first.wall + 7 * SECOND,
        before: 7 * SECOND,
        after: 11 * SECOND,
    };
    time.observe(delayed).unwrap();
    // Equal realtime/BOOTTIME advancement, including suspend, is not drift.
    time.observe(Sample {
        wall: delayed.wall + 90 * SECOND,
        before: delayed.before + 90 * SECOND,
        after: delayed.after + 90 * SECOND,
    })
    .unwrap();
    assert!(Timeline::new(sample(0, SECOND)).is_err());
    let mut overflow = Timeline::new(sample(BUCKET, 0)).unwrap();
    assert!(overflow.observe(sample(u64::MAX, u64::MAX)).is_err());
}

#[test]
fn native_contact_time_actual_sampler_issues_fixed_lifetime_and_checks_exact_signed_reply() {
    for mismatch in 0..3 {
        let mut time = ContactTime::new(Instant::now() + Duration::from_secs(5)).unwrap();
        let request = time.invitation(InviteDirectionV1::Offer).unwrap();
        assert_eq!(
            request.expiry_bucket().get() - request.current_bucket().get(),
            12
        );
        let valid = signed(request.expiry_bucket().get(), request.direction());
        time.check_issued(&valid, request).unwrap();
        let wrong = match mismatch {
            0 => signed(request.expiry_bucket().get() + 1, request.direction()),
            1 => signed(request.expiry_bucket().get(), InviteDirectionV1::Response),
            _ => ExpiringContactInviteV1::from_signed_parts(
                valid.identity_root(),
                [0x71; 32],
                valid.expiry_bucket(),
                valid.direction(),
                [7; 64],
            )
            .unwrap(),
        };
        assert!(time.check_issued(&wrong, request).is_err());
        assert!(time.check_issued(&valid, request).is_err());
    }
}

#[test]
fn native_contact_time_expired_candidate_and_original_clock_cannot_be_revived() {
    let mut time = ContactTime::new(Instant::now() + Duration::from_secs(5)).unwrap();
    let request = time.invitation(InviteDirectionV1::Offer).unwrap();
    assert!(
        time.check_candidate(
            &candidate(request.current_bucket().get()),
            request.direction()
        )
        .is_err()
    );
    assert!(
        time.check_candidate(
            &candidate(request.expiry_bucket().get()),
            request.direction()
        )
        .is_err()
    );
    let mut time = ContactTime::new(Instant::now() + Duration::from_secs(5)).unwrap();
    time.clock.expire_fixture();
    assert!(time.invitation(InviteDirectionV1::Offer).is_err());
    assert!(time.invitation(InviteDirectionV1::Offer).is_err());
    assert!(ContactTime::new(Instant::now().checked_sub(Duration::from_secs(1)).unwrap()).is_err());
}
