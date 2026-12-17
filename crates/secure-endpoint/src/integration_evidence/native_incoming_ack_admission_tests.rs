//! Real ACK cryptography and process-wide admission; no SQL/custody claim.
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_ack_admission::{IncomingPrepared, Working},
    native_role_admission,
};
use std::{
    future::Future,
    task::{Context, Waker},
};

fn prepare(case: &Case, intent: &Intent) -> Result<IncomingPrepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = intent.request()?;
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_ack_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_incoming_ack::prepare_native(
                &case.model,
                case.model.anchor(),
                &request,
                &keys,
                &OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )?
        }
        Kind::Recovered => recovered_device::prepare_native_incoming_ack_for_test(
            &case.model,
            &request,
            &keys,
            &working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    working.bind_incoming(value)
}

pub(super) fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let roles = native_custody::restore_ack_roles(
                &case.model,
                case.model.anchor(),
                &case.kind.keys(),
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(roles);
        }
        Owner::Recovered(owner) => recovered_device::install_native_ack_for_test(
            owner,
            &case.model,
            &case.kind.keys(),
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    }
    Ok(())
}

pub(super) fn available() {
    assert!(native_role_admission::working().is_ok());
}

pub(super) fn cancellation<T: Send + 'static>(prepare: impl Fn() -> Result<T, EndpointError>) {
    let occupied = native_role_admission::working().unwrap();
    assert!(prepare().is_err());
    drop(occupied);
    let value = prepare().unwrap();
    assert!(native_role_admission::working().is_err());
    let unpolled = async move { drop(value) };
    drop(unpolled);
    available();
    let value = prepare().unwrap();
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        drop(value);
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    available();
    let value = prepare().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(value);
    });
    ready_rx.recv().unwrap();
    assert!(native_role_admission::working().is_err());
    release_tx.send(()).unwrap();
    worker.join().unwrap();
    available();
}

pub(super) fn isolated(variable: &str, name: &str, marker: &str) -> bool {
    if std::env::var_os(variable).is_some() {
        return false;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name.strip_prefix("wobbegong_secure_endpoint::").unwrap(),
            "--nocapture",
        ])
        .env(variable, "1")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "isolated ACK admission failed: {} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains(marker));
    true
}

#[test]
fn incoming_ack_keeps_work_through_ciphertext_publication_retry_and_cancellation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_INCOMING_ACK_WORK_CHILD",
        concat!(
            module_path!(),
            "::incoming_ack_keeps_work_through_ciphertext_publication_retry_and_cancellation"
        ),
        "incoming ACK work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, &intent));
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, &intent).is_err());
        available();
        drop(retained.pop());
        assert!(prepare(&case, &intent).unwrap().finish(None).is_err());
        same_snapshot(&case.model, &before);
        available();
        let account = case.model.local_olm_account().cloned();
        let mut prepared = prepare(&case, &intent).unwrap();
        let tx = prepared.take_transaction().unwrap().unwrap();
        let commit = case.model.transact(tx).unwrap();
        assert!(native_role_admission::working().is_err());
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        let committed = prepared.finish(Some(commit)).unwrap();
        assert!(native_role_admission::working().is_err());
        let outcome = committed.publish().unwrap();
        available();
        assert!(!outcome.is_duplicate());
        assert!(!outcome.may_report_local_durable());
        let operation = outcome.submission().durable_operation_id();
        assert_eq!(
            case.model.exact_attempt(operation, 1),
            Some(outcome.submission())
        );
        assert_eq!(case.model.verified_device_ack_count(operation), 0);
        assert_eq!(case.model.local_olm_account(), account.as_ref());
        drop(retained);
        case.reopen();
        let after = snapshot(&case.model);
        cancellation(|| {
            let mut retry = prepare(&case, &intent)?;
            assert!(retry.take_transaction()?.is_none());
            retry.finish(None)
        });
        let mut retry = prepare(&case, &intent).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        let duplicate = retry.finish(None).unwrap().publish().unwrap();
        same_queue(&outcome, &duplicate);
        same_snapshot(&case.model, &after);
        let mut wrong = intent.clone();
        wrong.claim = OpaqueStateHandle::from_opaque_bytes([0x71; 32]).unwrap();
        assert!(prepare(&case, &wrong).is_err());
        same_snapshot(&case.model, &after);
        case.owner.lock();
        available();
    }
    println!("incoming ACK work passed");
}

// Add an authenticated foreign header with oversized malformed pickle bytes.
// Native preparation must reject on admission before typed Olm decoding.
pub(super) fn add_foreign(model: &mut RepositoryContractModel, keys: &EvidenceStorageKeys<'_>) {
    use crate::integration_evidence::{
        RATCHET_AAD_DOMAIN, read_ratchet_state, seal_ratchet_state, sealed_state,
        sealed_value_nonce, tests::identity_fixture, validate_sender_account,
    };
    use wobbegong_secure_repository::{RatchetAdvance, RepositoryMutation, RepositoryTransaction};
    let author = identity_fixture(11, 12, 13, 14, [15; 32]);
    let mut peer = identity_fixture(21, 22, 23, 24, [25; 32]);
    peer.olm_account.generate_one_time_keys(1);
    let session = author
        .olm_account
        .create_outbound_session(
            crate::integration_evidence::SessionConfig::version_1(),
            peer.olm_account.curve25519_key(),
            *peer.olm_account.one_time_keys().values().next().unwrap(),
        )
        .unwrap();
    let handle = OpaqueStateHandle::from_opaque_bytes([0xf1; 32]).unwrap();
    let claim = OpaqueStateHandle::from_opaque_bytes([0xf2; 32]).unwrap();
    let sender =
        validate_sender_account(&author.olm_account, &author.manifest, author.device_id).unwrap();
    let (sealed, _) = seal_ratchet_state(
        handle,
        claim,
        1,
        peer.manifest.generation(),
        peer.manifest.manifest_hash(),
        peer.manifest.identity_root(),
        peer.device_id,
        peer.olm_account.curve25519_key().to_bytes(),
        ExpiryBucket::new(900).unwrap(),
        sender,
        &session,
        keys,
    )
    .unwrap();
    let length = read_ratchet_state(handle, &sealed, keys, |_, pickle| Ok(pickle.len())).unwrap();
    let mut aad = RATCHET_AAD_DOMAIN.to_vec();
    aad.extend_from_slice(&handle.as_bytes());
    let mut plain = Zeroizing::new(aead_open(keys.ratchet, sealed.as_bytes(), &aad).unwrap());
    let header_length = plain.len() - length - 4;
    plain.truncate(header_length);
    plain.extend_from_slice(&(512 * 1024_u32).to_be_bytes());
    plain.extend(std::iter::repeat_n(b'!', 512 * 1024));
    let sealed = sealed_state(&aead_seal(keys.ratchet, [0xf3; 12], &plain, &aad).unwrap()).unwrap();
    let nonce = sealed_value_nonce(&sealed).unwrap();
    model
        .transact(
            RepositoryTransaction::new_canonical(
                model.profile(),
                model.anchor(),
                vec![
                    RepositoryMutation::AdvanceRatchet(
                        RatchetAdvance::new_coupled(handle, 0, 1, sealed, nonce, Some(claim))
                            .unwrap(),
                    ),
                    RepositoryMutation::ClaimStateAeadNonce(nonce),
                    RepositoryMutation::ConsumePrekey(claim),
                ],
            )
            .unwrap(),
        )
        .unwrap();
}

#[test]
fn native_incoming_ack_preflights_foreign_decoder_but_preserves_authenticated_retry() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_INCOMING_ACK_PREFLIGHT_CHILD",
        concat!(
            module_path!(),
            "::native_incoming_ack_preflights_foreign_decoder_but_preserves_authenticated_retry"
        ),
        "incoming ACK preflight passed",
    ) {
        return;
    }
    let (mut fresh, _, _, _, intent) = consumed(Kind::First);
    add_foreign(&mut fresh.model, &storage_keys());
    let before = snapshot(&fresh.model);
    assert!(matches!(
        prepare(&fresh, &intent),
        Err(EndpointError::EnvelopeBounds)
    ));
    same_snapshot(&fresh.model, &before);
    available();
    let (mut retained, _, _, _, intent) = consumed(Kind::First);
    let first = queue(&mut retained, &intent).unwrap();
    add_foreign(&mut retained.model, &storage_keys());
    let before = snapshot(&retained.model);
    let mut retry = prepare(&retained, &intent).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    same_queue(&first, &retry.finish(None).unwrap().publish().unwrap());
    same_snapshot(&retained.model, &before);
    available();
    println!("incoming ACK preflight passed");
}
