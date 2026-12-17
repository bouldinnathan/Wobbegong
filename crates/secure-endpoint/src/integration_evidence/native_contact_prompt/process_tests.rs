use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, client_contact,
    device_bound_history::seal_pinned_history_record_v2_for_import,
    encode_canonical_contact_invite_v1, initialize_first_device_v1,
    tests::{identity_fixture, repository, signing, storage_keys},
};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
};
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, ExpiringContactInviteV1, expiring_contact_invite_statement_v1,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::{RepositoryMutation, RepositoryTransaction};

fn comparison(seed: u8, previous: bool) -> ClientContactComparisonV1 {
    let peer = identity_fixture(seed, seed + 1, seed + 2, seed + 10, [seed + 20; 32]);
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let root = peer.manifest.identity_root();
    let statement =
        expiring_contact_invite_statement_v1(root, [71; 32], 900, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [71; 32],
        900,
        InviteDirectionV1::Offer,
        signing(seed).sign(&statement).to_bytes(),
    )
    .unwrap();
    let encoded = encode_canonical_contact_invite_v1(&invite);
    let candidate =
        ClientContactCandidateV1::from_canonical(encoded.as_bytes(), history.as_bytes()).unwrap();
    let mut model = repository();
    let anchor = model.anchor();
    initialize_first_device_v1(&mut model, anchor, &storage_keys()).unwrap();
    if previous {
        // Private synthetic repository setup, never out-of-band contact authority.
        let record = seal_pinned_history_record_v2_for_import(&history, &storage_keys()).unwrap();
        let transaction = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![
                RepositoryMutation::ClaimStateAeadNonce(record.history_nonce()),
                RepositoryMutation::PutPinnedContactHistory {
                    expected_history_digest: None,
                    record,
                },
            ],
        )
        .unwrap();
        model.transact(transaction).unwrap();
    }
    let current = client_contact::inspect(
        &model,
        model.anchor(),
        &candidate,
        InviteDirectionV1::Offer,
        800,
        &storage_keys(),
    )
    .unwrap();
    ClientContactComparisonV1::from_current(candidate, current)
}

#[test]
fn comparison_projection_binds_actual_invite_complete_history_and_prior_presence() {
    let snapshot = comparison(51, false);
    let configuration =
        Configuration::from_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer).unwrap();
    let same =
        Configuration::from_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer).unwrap();
    assert!(same == configuration);
    assert!(
        Configuration::from_comparison(&snapshot, [1; 32], InviteDirectionV1::Response).is_err()
    );
    assert!(Configuration::from_comparison(&snapshot, [0; 32], InviteDirectionV1::Offer).is_err());
    for different in [comparison(61, false), comparison(51, true)] {
        let other =
            Configuration::from_comparison(&different, [1; 32], InviteDirectionV1::Offer).unwrap();
        assert!(other != configuration);
    }
}

#[test]
fn synthetic_observation_rejects_wrong_scope_target_direction_and_original_expiry() {
    for fault in 0..5 {
        let snapshot = comparison(51, false);
        let clock = Clock::new(Instant::now() + Duration::from_secs(30)).unwrap();
        let mut observation = NativeContactComparisonCheckV1 {
            context: [9; 32], // Synthetic rejection fixture, never prompt evidence.
            configuration: Configuration::from_comparison(
                &snapshot,
                [1; 32],
                InviteDirectionV1::Offer,
            )
            .unwrap(),
            clock: Some(clock),
        };
        observation
            .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
            .unwrap();
        let other = comparison(61, false);
        if fault == 4 {
            observation.clock = None;
        }
        let result = observation.check_comparison(
            if fault == 0 { &other } else { &snapshot },
            if fault == 1 { [2; 32] } else { [1; 32] },
            if fault == 2 {
                InviteDirectionV1::Response
            } else {
                InviteDirectionV1::Offer
            },
        );
        if fault == 3 {
            assert!(result.is_ok());
            observation.clock.as_mut().unwrap().expire_fixture();
            assert!(
                observation
                    .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
                    .is_err()
            );
        } else {
            assert!(result.is_err());
        }
        assert!(observation.clock.is_none());
        assert!(
            observation
                .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
                .is_err()
        );
    }
}

fn artifact(path: &std::path::Path) -> LinuxClientExecutableV1 {
    let mut file = File::open(path).unwrap();
    let mut hash = Sha256::new();
    let mut bytes = [0; 8192];
    loop {
        let n = file.read(&mut bytes).unwrap();
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    file.seek(SeekFrom::Start(0)).unwrap();
    LinuxClientExecutableV1::stage_authorized_local_build(file, hash.finalize().into()).unwrap()
}
fn fixture() -> LinuxClientExecutableV1 {
    let path = std::env::var_os("WOBBEGONG_CONTACT_PROMPT_PEER")
        .expect("explicit isolated fixture artifact required");
    artifact(std::path::Path::new(&path))
}
fn spawn(snapshot: &ClientContactComparisonV1) -> NativeContactPromptProcessV1 {
    let display = std::env::var("WOBBEGONG_CONTACT_PROMPT_DISPLAY")
        .unwrap_or_else(|_| "/tmp/wobbegong-contact-prompt-fixture".into());
    NativeContactPromptProcessV1::spawn_authorized(
        fixture(),
        &TrustedDesktopWaylandV1::new(&display).unwrap(),
        snapshot,
        [1; 32],
        InviteDirectionV1::Offer,
        Instant::now() + Duration::from_secs(30),
    )
    .unwrap()
}
fn finish(owner: &mut NativeContactPromptProcessV1) {
    let started = Instant::now();
    loop {
        match owner.poll_once() {
            Ok(Progress::Reaped) => break,
            Ok(_) => (),
            Err(_) => {
                let phase = owner.progress;
                let status = owner.child.poll_exit().unwrap().and_then(|s| s.code());
                let cleanup = owner.shutdown();
                panic!(
                    "fixed fixture failed: phase={phase:?}, exit={status:?}, cleanup={cleanup:?}"
                );
            }
        }
        assert!(started.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
#[ignore = "requires explicitly built isolated contact prompt peer; no human/GTK acceptance"]
fn actual_child_exchange_reaps_before_one_use_comparison_observation() {
    for prior in [false, true] {
        let snapshot = comparison(51, prior);
        let mut owner = spawn(&snapshot);
        assert!(owner.take_check().unwrap().is_none());
        finish(&mut owner);
        let mut observation = owner.take_check().unwrap().unwrap();
        observation
            .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
            .unwrap();
        assert!(owner.take_check().is_err());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
        observation
            .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
            .unwrap();
    }
}

#[test]
#[ignore = "requires explicitly built isolated contact prompt peer; no human/GTK acceptance"]
fn collected_receipt_preserves_original_clock_after_child_retirement_ceiling() {
    let snapshot = comparison(51, false);
    let mut owner = spawn(&snapshot);
    finish(&mut owner);
    let ceiling = owner.retirement_ceiling.unwrap();
    let mut observation = owner.take_check().unwrap().unwrap();
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    std::thread::sleep(Duration::from_millis(2100));
    assert!(
        observation
            .clock
            .as_mut()
            .unwrap()
            .check_before(ceiling)
            .is_err()
    );
    observation
        .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
        .unwrap();
    observation.clock.as_mut().unwrap().expire_fixture();
    assert!(
        observation
            .check_comparison(&snapshot, [1; 32], InviteDirectionV1::Offer)
            .is_err()
    );
    assert!(observation.clock.is_none());
}

#[test]
#[ignore = "requires explicitly built isolated contact prompt peer; no human/GTK acceptance"]
fn uncollected_receipt_cannot_outlive_child_retirement_or_restore_after_refusal() {
    let snapshot = comparison(51, false);
    let mut owner = spawn(&snapshot);
    finish(&mut owner);
    let ceiling = owner.retirement_ceiling.unwrap();
    std::thread::sleep(Duration::from_millis(2100));
    assert!(owner.take_check().is_err());
    assert!(owner.failed);
    assert_eq!(owner.retirement_ceiling, Some(ceiling));
    assert!(owner.take_check().is_err());
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
#[ignore = "requires explicitly built isolated contact prompt peer; no human/GTK acceptance"]
fn actual_child_cancellation_and_original_expiry_keep_checked_cleanup_ownership() {
    for expired in [false, true] {
        let snapshot = comparison(51, false);
        let mut owner = spawn(&snapshot);
        if expired {
            owner.clock.as_mut().unwrap().expire_fixture();
        } else {
            owner.cancel();
        }
        assert!(owner.poll_once().is_err());
        assert!(owner.take_check().is_err());
        assert!(owner.failed);
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    }
}

#[test]
#[ignore = "executes sealed local true/false fixtures in isolated child processes"]
fn early_zero_or_failed_child_exit_never_produces_an_observation() {
    let snapshot = comparison(51, false);
    for path in ["/usr/bin/true", "/usr/bin/false"] {
        let mut owner = NativeContactPromptProcessV1::spawn_authorized(
            artifact(std::path::Path::new(path)),
            &TrustedDesktopWaylandV1::new("/tmp/wobbegong-contact-prompt-fixture").unwrap(),
            &snapshot,
            [1; 32],
            InviteDirectionV1::Offer,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        let started = Instant::now();
        while owner.poll_once().is_ok() {
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(owner.take_check().is_err());
        assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    }
}

#[test]
#[ignore = "requires explicitly built rejecting GTK contact fixture on a private desktop"]
fn mapped_prompt_refusal_never_returns_a_check() {
    let snapshot = comparison(51, false);
    let mut owner = spawn(&snapshot);
    let started = Instant::now();
    let mut compared = false;
    while let Ok(progress) = owner.poll_once() {
        assert_ne!(
            progress,
            Progress::Reaped,
            "rejecting fixture must not complete a successful comparison"
        );
        compared |= progress == Progress::Comparing;
        assert!(started.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(
        compared,
        "fixture must reach encrypted comparison before refusal"
    );
    assert!(owner.take_check().is_err());
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
}
