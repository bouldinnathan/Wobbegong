use super::*;
use crate::integration_evidence::restored_roles;
use crate::integration_evidence::tests::{repository, storage_keys};
use std::{
    future::Future,
    task::{Context, Waker},
};

#[test]
fn pending_input_bounds_and_owners_fit_existing_workspace() {
    restored_roles::check_recovery_offer().unwrap();
    assert!(restored_roles::check_pending_offer(restored_roles::MAX_PRIVATE_BYTES, 61).is_ok());
    for size in [restored_roles::MAX_PRIVATE_BYTES + 1, usize::MAX] {
        assert!(restored_roles::check_pending_offer(size, 61).is_err());
    }
    for size in [0, 60, 62, usize::MAX] {
        assert!(restored_roles::check_pending_offer(1024, size).is_err());
    }
    assert!(std::mem::size_of::<Prepared>() < 32 * 1024);
    assert!(std::mem::size_of::<Committed>() < 32 * 1024);
}

#[test]
#[allow(clippy::too_many_lines)] // One process owns the real fixed workspace throughout this case.
fn actual_offer_capacity_commit_and_cleanup_in_isolated_process() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_OFFER_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_offer_capacity_commit_and_cleanup_in_isolated_process"
        );
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                name.strip_prefix("wobbegong_secure_endpoint::").unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(output.status.success(), "isolated offer admission failed");
        assert!(String::from_utf8_lossy(&output.stdout).contains("actual offer admission passed"));
        return;
    }
    let mut model = repository();
    let anchor = model.anchor();
    let keys = storage_keys();
    let occupied = native_role_admission::working().unwrap();
    assert!(matches!(
        prepare(&model, anchor, 500, 1000, &keys),
        Err(EndpointError::RecoveryBounds)
    ));
    assert_eq!(model.anchor(), anchor);
    assert!(model.has_no_records());
    drop(occupied);
    assert!(prepare(&model, anchor, 500, 500, &keys).is_err());
    assert!(native_role_admission::working().is_ok());

    let prepared = prepare(&model, anchor, 500, 1000, &keys).unwrap();
    let unpolled = async move { drop(prepared) };
    assert!(native_role_admission::working().is_err());
    drop(unpolled);
    assert!(native_role_admission::working().is_ok());

    let prepared = prepare(&model, anchor, 500, 1000, &keys).unwrap();
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        drop(prepared);
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    assert!(native_role_admission::working().is_ok());

    let prepared = prepare(&model, anchor, 500, 1000, &keys).unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(prepared);
    });
    ready_rx.recv().unwrap();
    assert!(native_role_admission::working().is_err());
    release_tx.send(()).unwrap();
    worker.join().unwrap();
    assert!(native_role_admission::working().is_ok());

    // Real model persistence and private-role restoration establish compatibility.
    // This fixture does not execute native SQL/custody commit or its cancellation.
    let prepared = prepare(&model, anchor, 500, 1000, &keys).unwrap();
    let working = prepared.working;
    let prepared = prepared.value;
    prepared
        .transaction
        .check_backing_limit_v1(restored_roles::WORKING_BYTES)
        .unwrap();
    let contract_commit = model.transact(prepared.transaction).unwrap();
    let committed = Committed {
        value: RegisteredRecoveryOfferCommit {
            contract_commit,
            offer: prepared.offer,
        },
        working,
    };
    assert!(native_role_admission::working().is_err());
    let restored = super::super::open_registered_target_secrets(
        model.pending_recovery_offer().unwrap(),
        committed.offer(),
        &keys,
    )
    .unwrap();
    assert_eq!(
        &restored.credential,
        committed.offer().offer().pending_credential()
    );
    drop(restored);
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        committed.finish()
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    assert!(native_role_admission::working().is_ok());
    let mut fresh = repository();
    let prepared = prepare(&fresh, fresh.anchor(), 500, 1000, &keys).unwrap();
    let working = prepared.working;
    let value = prepared.value;
    let committed = Committed {
        value: RegisteredRecoveryOfferCommit {
            contract_commit: fresh.transact(value.transaction).unwrap(),
            offer: value.offer,
        },
        working,
    };
    let receipt = committed.finish().unwrap();
    assert!(native_role_admission::working().is_ok());
    assert!(
        super::super::open_registered_target_secrets(
            fresh.pending_recovery_offer().unwrap(),
            receipt.offer(),
            &keys,
        )
        .is_ok()
    );
    println!("actual offer admission passed");
}

#[test]
fn authenticated_expanded_account_exceeds_pending_limit_without_changing_identity() {
    use super::super::{
        REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN, REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN,
        aead_open, aead_seal, encode_registered_target_secrets, open_registered_target_secrets,
        register_recovery_offer_v1, registered_pending_aad, sealed_state,
    };
    use wobbegong_secure_repository::PendingRecoveryOfferRecord;
    use zeroize::Zeroizing;
    let mut model = repository();
    let anchor = model.anchor();
    let keys = storage_keys();
    let committed = register_recovery_offer_v1(&mut model, anchor, 500, 1000, &keys).unwrap();
    let original = model.pending_recovery_offer().unwrap();
    let mut roles = open_registered_target_secrets(original, committed.offer(), &keys).unwrap();
    roles.olm_account.generate_one_time_keys(100);
    assert_eq!(
        roles.olm_account.curve25519_key().to_bytes(),
        roles.credential.keys().olm_curve25519()
    );
    assert_eq!(
        *roles.olm_account.ed25519_key().as_bytes(),
        roles.credential.keys().olm_ed25519()
    );
    let plaintext = Zeroizing::new(encode_registered_target_secrets(&roles, &keys).unwrap());
    assert!(plaintext.len() > restored_roles::MAX_PRIVATE_BYTES);
    let aad = |domain| {
        registered_pending_aad(
            domain,
            original.claim(),
            original.target_store_commitment(),
            original.expiry_bucket(),
        )
    };
    let key = Zeroizing::new(
        aead_open(
            keys.ratchet,
            original.wrapped_target_secret_key().as_bytes(),
            &aad(REGISTERED_RECOVERY_TARGET_KEY_AAD_DOMAIN),
        )
        .unwrap(),
    );
    let key: Zeroizing<[u8; 32]> = Zeroizing::new(key.as_slice().try_into().unwrap());
    let ciphertext = sealed_state(
        &aead_seal(
            &key,
            original.target_secrets_nonce().as_bytes(),
            &plaintext,
            &aad(REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN),
        )
        .unwrap(),
    )
    .unwrap();
    let opened = Zeroizing::new(
        aead_open(
            &key,
            ciphertext.as_bytes(),
            &aad(REGISTERED_RECOVERY_TARGET_SECRETS_AAD_DOMAIN),
        )
        .unwrap(),
    );
    assert_eq!(opened.as_slice(), plaintext.as_slice());
    let pending = PendingRecoveryOfferRecord::new(
        original.claim(),
        original.recipient_key(),
        original.challenge(),
        original.target_store_commitment(),
        original.expiry_bucket(),
        ciphertext,
        original.wrapped_target_secret_key().clone(),
        original.target_secrets_nonce(),
        original.wrapped_key_nonce(),
    )
    .unwrap();
    assert!(matches!(
        open_registered_target_secrets(&pending, committed.offer(), &keys),
        Err(EndpointError::RecoveryTransferRejected)
    ));
    assert!(open_registered_target_secrets(original, committed.offer(), &keys).is_ok());
}

#[test]
fn common_pending_open_rejects_oversized_ciphertexts_with_valid_metadata() {
    use super::super::{open_registered_target_secrets, register_recovery_offer_v1};
    use wobbegong_secure_repository::{PendingRecoveryOfferRecord, SealedState};
    let mut model = repository();
    let anchor = model.anchor();
    let keys = storage_keys();
    let committed = register_recovery_offer_v1(&mut model, anchor, 500, 1000, &keys).unwrap();
    let original = model.pending_recovery_offer().unwrap();
    assert!(open_registered_target_secrets(original, committed.offer(), &keys).is_ok());
    for enlarge_secret in [true, false] {
        let mut secret = original.sealed_target_secrets().as_bytes().to_vec();
        let mut wrapped = original.wrapped_target_secret_key().as_bytes().to_vec();
        if enlarge_secret {
            secret.resize(restored_roles::MAX_PRIVATE_BYTES + 1, 7);
        } else {
            wrapped.push(7);
        }
        let pending = PendingRecoveryOfferRecord::new(
            original.claim(),
            original.recipient_key(),
            original.challenge(),
            original.target_store_commitment(),
            original.expiry_bucket(),
            SealedState::from_owned_sealed_bytes(secret).unwrap(),
            SealedState::from_owned_sealed_bytes(wrapped).unwrap(),
            original.target_secrets_nonce(),
            original.wrapped_key_nonce(),
        )
        .unwrap();
        assert!(matches!(
            open_registered_target_secrets(&pending, committed.offer(), &keys),
            Err(EndpointError::RecoveryTransferRejected)
        ));
    }
    assert!(open_registered_target_secrets(original, committed.offer(), &keys).is_ok());
}
