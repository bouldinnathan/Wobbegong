//! Private authenticated-record fixtures; not a public import or native permit.

use super::*;
use crate::integration_evidence::tests::{
    IdentityFixture, identity_fixture, repository, storage_keys,
};
use crate::integration_evidence::{
    OpaqueStateHandle, RatchetAdvance, RepositoryMutation, RepositoryTransaction, RestoredRatchet,
    SealedState, SenderBinding, Session, SessionConfig, StateAeadNonce, clone_session,
    seal_ratchet_state,
};
use wobbegong_secure_identity::{
    DeviceTransitionV3, TransitionAction, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::{decode_snapshot_v1, encode_snapshot_v1};

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn identity(seed: u8) -> IdentityFixture {
    identity_fixture(seed, seed + 1, seed + 2, seed + 10, [seed + 20; 32])
}

fn history(fixture: &IdentityFixture) -> CanonicalIdentityHistoryV2 {
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&fixture.manifest).unwrap(),
        &[],
    )
    .unwrap()
}

fn extend(
    fixture: &IdentityFixture,
    prior: &CanonicalIdentityHistoryV2,
    action: TransitionAction,
) -> CanonicalIdentityHistoryV2 {
    let current = prior.current_manifest().manifest();
    let unsigned = DeviceTransitionV3::from_signed_parts(
        current.identity_root(),
        current.generation() + 1,
        current.manifest_hash(),
        fixture.device_id,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery = fixture
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let recovery_signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let authorization = fixture
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&recovery_signed))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        authorization,
    );
    let mut transitions = prior.transitions().to_vec();
    transitions.push(signed);
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(prior.genesis_manifest()).unwrap(),
        &transitions,
    )
    .unwrap()
}

fn enroll(
    fixture: &IdentityFixture,
    prior: &CanonicalIdentityHistoryV2,
    added: &IdentityFixture,
) -> CanonicalIdentityHistoryV2 {
    extend(
        fixture,
        prior,
        TransitionAction::Enroll(Box::new(
            added
                .manifest
                .device(added.device_id)
                .unwrap()
                .credential()
                .clone(),
        )),
    )
}

struct Fixture {
    author: IdentityFixture,
    recipient: IdentityFixture,
    author_history: CanonicalIdentityHistoryV2,
    peer_history: CanonicalIdentityHistoryV2,
    session: Session,
}

impl Fixture {
    fn new() -> Self {
        let author = identity(11);
        let mut recipient = identity(41);
        recipient.olm_account.generate_one_time_keys(1);
        let session = author
            .olm_account
            .create_outbound_session(
                SessionConfig::version_1(),
                recipient.olm_account.curve25519_key(),
                *recipient
                    .olm_account
                    .one_time_keys()
                    .values()
                    .next()
                    .unwrap(),
            )
            .unwrap();
        let author_history = history(&author);
        let peer_history = history(&recipient);
        Self {
            author,
            recipient,
            author_history,
            peer_history,
            session,
        }
    }

    fn sender(&self) -> OwnedSender<'_> {
        OwnedSender {
            account: &self.author.olm_account,
            authorization: &self.author.authorization,
            history: &self.author_history,
            device: self.author.device_id,
        }
    }

    fn record(&self) -> RestoredRatchet {
        let sender = validate_sender_account(
            &self.author.olm_account,
            &self.author.manifest,
            self.author.device_id,
        )
        .unwrap();
        RestoredRatchet {
            sender_identity: sender.identity_root,
            sender_device: sender.device_id,
            sender_olm_identity_key: sender.olm_identity_key,
            sender_olm_fingerprint_key: sender.olm_fingerprint_key,
            sender_manifest_generation: sender.manifest_generation,
            sender_manifest_hash: sender.manifest_hash,
            recipient_identity: self.recipient.manifest.identity_root(),
            device_id: self.recipient.device_id,
            recipient_olm_identity_key: self.recipient.olm_account.curve25519_key().to_bytes(),
            prekey_expiry: ExpiryBucket::new(1000).unwrap(),
            prekey_claim: handle(81),
            version: 1,
            manifest_generation: self.recipient.manifest.generation(),
            manifest_hash: self.recipient.manifest.manifest_hash(),
            session: clone_session(&self.session, storage_keys().pickle).unwrap(),
        }
    }
}

#[derive(Clone, Copy)]
enum Coupling {
    Valid,
    Absent,
    WrongNonce,
    WrongPrekey,
}

fn store(
    repository: &mut RepositoryContractModel,
    record: &RestoredRatchet,
    slot: u8,
    coupling: Coupling,
) {
    let sender = SenderBinding {
        identity_root: record.sender_identity,
        device_id: record.sender_device,
        olm_identity_key: record.sender_olm_identity_key,
        olm_fingerprint_key: record.sender_olm_fingerprint_key,
        manifest_generation: record.sender_manifest_generation,
        manifest_hash: record.sender_manifest_hash,
    };
    let (sealed, nonce) = seal_ratchet_state(
        handle(slot),
        record.prekey_claim,
        record.version,
        record.manifest_generation,
        record.manifest_hash,
        record.recipient_identity,
        record.device_id,
        record.recipient_olm_identity_key,
        record.prekey_expiry,
        sender,
        &record.session,
        &storage_keys(),
    )
    .unwrap();
    // Prove these negative metadata fixtures are still authenticated ciphertext.
    assert_eq!(
        open_ratchet_state(handle(slot), &sealed, &storage_keys())
            .unwrap()
            .version,
        record.version
    );
    let mutations = if matches!(coupling, Coupling::Absent) {
        vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new(handle(slot), 0, 1, sealed).unwrap(),
        )]
    } else {
        let nonce = if matches!(coupling, Coupling::WrongNonce) {
            StateAeadNonce::from_opaque_bytes([slot; 12]).unwrap()
        } else {
            nonce
        };
        let prekey = if matches!(coupling, Coupling::WrongPrekey) {
            handle(241)
        } else {
            record.prekey_claim
        };
        vec![
            RepositoryMutation::AdvanceRatchet(
                RatchetAdvance::new_coupled(handle(slot), 0, 1, sealed, nonce, Some(prekey))
                    .unwrap(),
            ),
            RepositoryMutation::ClaimStateAeadNonce(nonce),
            RepositoryMutation::ConsumePrekey(prekey),
        ]
    };
    repository
        .transact(
            RepositoryTransaction::new_canonical(
                repository.profile(),
                repository.anchor(),
                mutations,
            )
            .unwrap(),
        )
        .unwrap();
}

fn refused_without_writes(repository: &RepositoryContractModel, fixture: &Fixture) {
    let snapshot = encode_snapshot_v1(repository).unwrap();
    assert!(
        discover(
            repository,
            &fixture.sender(),
            &fixture.peer_history,
            &storage_keys()
        )
        .is_err()
    );
    assert_eq!(
        snapshot.as_bytes(),
        encode_snapshot_v1(repository).unwrap().as_bytes()
    );
}

#[test]
fn authenticated_discovery_survives_snapshot_and_multiple_signed_transitions() {
    let mut fixture = Fixture::new();
    let mut repository = repository();
    store(&mut repository, &fixture.record(), 71, Coupling::Valid);
    fixture.author_history = enroll(&fixture.author, &fixture.author_history, &identity(91));
    fixture.author_history = enroll(&fixture.author, &fixture.author_history, &identity(111));
    fixture.peer_history = enroll(&fixture.recipient, &fixture.peer_history, &identity(131));
    fixture.peer_history = enroll(&fixture.recipient, &fixture.peer_history, &identity(151));
    let snapshot = encode_snapshot_v1(&repository).unwrap();
    let reopened = decode_snapshot_v1(snapshot.as_bytes(), repository.profile()).unwrap();
    let endpoint = discover(
        &reopened,
        &fixture.sender(),
        &fixture.peer_history,
        &storage_keys(),
    )
    .unwrap();
    assert_eq!(endpoint.sessions.len(), 1);
    let restored = endpoint.sessions.get(&fixture.recipient.device_id).unwrap();
    assert_eq!(restored.ratchet_handle, handle(71));
    assert_eq!(restored.version, 1);
    assert_eq!(restored.manifest_generation, 3);
    assert_eq!(
        restored.manifest_hash,
        fixture
            .peer_history
            .current_manifest()
            .manifest()
            .manifest_hash()
    );
    assert_eq!(
        snapshot.as_bytes(),
        encode_snapshot_v1(&reopened).unwrap().as_bytes()
    );
}

#[test]
fn discovery_rejects_each_authenticated_sender_or_recipient_binding_mismatch() {
    let fixture = Fixture::new();
    for field in 0..11 {
        let mut record = fixture.record();
        match field {
            0 => record.sender_identity = identity(91).manifest.identity_root(),
            1 => record.sender_device = DeviceId::from_bytes([91; 32]),
            2 => record.sender_olm_identity_key = [91; 32],
            3 => record.sender_olm_fingerprint_key = [91; 32],
            4 => record.sender_manifest_generation = 2,
            5 => record.sender_manifest_hash = ManifestHash::from_bytes([91; 32]),
            6 => record.device_id = DeviceId::from_bytes([91; 32]),
            7 => record.recipient_olm_identity_key = [91; 32],
            8 => record.manifest_generation = 2,
            9 => record.manifest_hash = ManifestHash::from_bytes([91; 32]),
            10 => record.version = 2,
            _ => unreachable!(),
        }
        let mut repository = repository();
        store(&mut repository, &record, 71, Coupling::Valid);
        refused_without_writes(&repository, &fixture);
    }
}

#[test]
fn discovery_requires_exact_nonce_prekey_and_repository_coupling() {
    let fixture = Fixture::new();
    for coupling in [
        Coupling::Absent,
        Coupling::WrongNonce,
        Coupling::WrongPrekey,
    ] {
        let mut repository = repository();
        store(&mut repository, &fixture.record(), 71, coupling);
        refused_without_writes(&repository, &fixture);
    }
}

#[test]
fn discovery_never_chooses_arbitrarily_between_duplicate_active_sessions() {
    let fixture = Fixture::new();
    let mut repository = repository();
    store(&mut repository, &fixture.record(), 71, Coupling::Valid);
    let mut duplicate = fixture.record();
    duplicate.prekey_claim = handle(82);
    store(&mut repository, &duplicate, 72, Coupling::Valid);
    refused_without_writes(&repository, &fixture);
}

#[test]
fn revoked_peer_session_is_retained_but_not_reused() {
    let mut fixture = Fixture::new();
    let mut repository = repository();
    let mut added = identity(91);
    fixture.peer_history = enroll(&fixture.recipient, &fixture.peer_history, &added);
    added.olm_account.generate_one_time_keys(1);
    let mut record = fixture.record();
    record.device_id = added.device_id;
    record.recipient_olm_identity_key = added.olm_account.curve25519_key().to_bytes();
    record.manifest_generation = 2;
    record.manifest_hash = fixture
        .peer_history
        .current_manifest()
        .manifest()
        .manifest_hash();
    record.session = fixture
        .author
        .olm_account
        .create_outbound_session(
            SessionConfig::version_1(),
            added.olm_account.curve25519_key(),
            *added.olm_account.one_time_keys().values().next().unwrap(),
        )
        .unwrap();
    store(&mut repository, &record, 71, Coupling::Valid);
    fixture.peer_history = extend(
        &fixture.recipient,
        &fixture.peer_history,
        TransitionAction::Revoke(added.device_id),
    );
    let endpoint = discover(
        &repository,
        &fixture.sender(),
        &fixture.peer_history,
        &storage_keys(),
    )
    .unwrap();
    assert!(endpoint.sessions.is_empty());
    assert_eq!(repository.ratchet_version(handle(71)), Some(1));
    assert_eq!(repository.ratchet_handles().len(), 1);
}

#[test]
fn unrelated_peer_session_is_ignored_only_after_sender_authentication() {
    let mut fixture = Fixture::new();
    let mut repository = repository();
    store(&mut repository, &fixture.record(), 71, Coupling::Valid);
    fixture.peer_history = history(&identity(91));
    assert!(
        discover(
            &repository,
            &fixture.sender(),
            &fixture.peer_history,
            &storage_keys()
        )
        .unwrap()
        .sessions
        .is_empty()
    );
    let mut foreign = fixture.record();
    foreign.prekey_claim = handle(82);
    foreign.sender_device = DeviceId::from_bytes([231; 32]);
    store(&mut repository, &foreign, 72, Coupling::Valid);
    refused_without_writes(&repository, &fixture);
}

#[test]
fn discovery_budget_is_checked_before_decrypt_and_never_truncates() {
    let fixture = Fixture::new();
    let mut repository = repository();
    for slot in 1..=17 {
        let mutations = vec![RepositoryMutation::AdvanceRatchet(
            RatchetAdvance::new(
                handle(slot),
                0,
                1,
                SealedState::from_sealed_bytes(&vec![0; 1024 * 1024]).unwrap(),
            )
            .unwrap(),
        )];
        repository
            .transact(
                RepositoryTransaction::new_canonical(
                    repository.profile(),
                    repository.anchor(),
                    mutations,
                )
                .unwrap(),
            )
            .unwrap();
    }
    assert!(matches!(
        discover(
            &repository,
            &fixture.sender(),
            &fixture.peer_history,
            &storage_keys()
        ),
        Err(EndpointError::EnvelopeBounds)
    ));
}

#[test]
fn history_prefix_and_compose_generation_reject_forks_rollbacks_and_wrong_hashes() {
    let fixture = Fixture::new();
    let second = enroll(&fixture.author, &fixture.author_history, &identity(91));
    let third = enroll(&fixture.author, &second, &identity(111));
    let fork = enroll(&fixture.author, &fixture.author_history, &identity(131));
    let device = fixture.author.device_id;
    assert!(require_continuation(&second, device, &third, device).is_ok());
    assert!(require_continuation(&third, device, &second, device).is_err());
    assert!(require_continuation(&second, device, &fork, device).is_err());
    assert!(require_continuation(&second, device, &third, DeviceId::from_bytes([99; 32])).is_err());
    for prefix in [&fixture.author_history, &second, &third] {
        let manifest = prefix.current_manifest().manifest();
        assert!(history_contains(
            &third,
            manifest.generation(),
            manifest.manifest_hash()
        ));
        assert_eq!(
            &historical_manifest(&third, manifest.generation()).unwrap(),
            manifest
        );
        assert!(!history_contains(
            &third,
            manifest.generation(),
            ManifestHash::from_bytes([99; 32])
        ));
    }
    assert!(!history_contains(
        &third,
        2,
        fork.current_manifest().manifest().manifest_hash()
    ));
    for generation in [0, 4, u64::MAX] {
        assert!(historical_manifest(&third, generation).is_err());
        assert!(!history_contains(
            &third,
            generation,
            third.current_manifest().manifest().manifest_hash()
        ));
    }
}

#[cfg(feature = "native-linux-integration-evidence")]
fn queue_inputs(fixture: &Fixture) -> (VerifiedContact, Vec<RecipientRoute>) {
    use crate::integration_evidence::tests::signing;
    use wobbegong_secure_identity::{ContactInvite, verify_contact};

    let root = fixture.recipient.manifest.identity_root();
    let material = vec![0x91; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite =
        ContactInvite::from_signed_parts(root, material, signing(41).sign(&statement).to_bytes())
            .unwrap();
    let peer = verify_contact(root, root.safety_code(), &invite).unwrap();
    let routes = vec![
        RecipientRoute::from_parts(
            fixture.recipient.device_id,
            fixture
                .recipient
                .manifest
                .device(fixture.recipient.device_id)
                .unwrap()
                .credential()
                .keys()
                .route_prekey_x25519(),
            1,
            crate::RouteDirection::Outbound,
            crate::OpaqueRouteHandle::from_bytes([71; 32]),
            crate::Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap(),
    ];
    (peer, routes)
}

#[cfg(feature = "native-linux-integration-evidence")]
#[test]
fn queued_intent_owns_a_protected_bounded_copy_and_preserves_exact_inputs() {
    let fixture = Fixture::new();
    let (peer, routes) = queue_inputs(&fixture);
    let body = String::from("public queued fixture");
    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([42; 32]),
        1,
        &body,
        peer,
        ExpiryBucket::new(800).unwrap(),
        &routes,
        &[],
        800,
    )
    .unwrap();
    let queued = QueuedOwnedDm::copy_request(&request);
    let _: &zeroize::Zeroizing<String> = &queued.body;
    assert!(std::mem::needs_drop::<QueuedOwnedDm>());
    assert_ne!(queued.body.as_ptr(), body.as_ptr());
    let borrowed = queued.borrow();
    assert_eq!(borrowed.body, body);
    assert_eq!(borrowed.conversation, request.conversation);
    assert_eq!(borrowed.event, request.event);
    assert_eq!(borrowed.author_generation, request.author_generation);
    assert_eq!(borrowed.peer, peer.identity_root());
    assert_eq!(borrowed.current, request.current);
    assert_eq!(borrowed.routes.len(), 1);
    assert_eq!(borrowed.bootstrap.len(), 0);
    assert_eq!(borrowed.retained_bucket, 800);
}

#[cfg(all(feature = "native-linux-integration-evidence", target_os = "linux"))]
#[tokio::test(flavor = "current_thread")]
async fn locked_native_owners_and_blocked_lifecycle_never_implicitly_unlock_for_dm() {
    use crate::integration_evidence::{
        FirstDeviceError, FirstDeviceUnlockStateV1, NativeFirstDeviceError,
        NativeFirstDeviceSessionV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
        NativeLifecycleObservationV1, NativeRecoveredDeviceError, NativeRecoveredDeviceSessionV1,
        NativeRecoveredLifecycleControllerV1, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    };
    let fixture = Fixture::new();
    let (peer, routes) = queue_inputs(&fixture);
    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([42; 32]),
        1,
        "public no implicit unlock",
        peer,
        ExpiryBucket::new(800).unwrap(),
        &routes,
        &[],
        800,
    )
    .unwrap();
    let mut first = NativeFirstDeviceSessionV1::locked();
    let mut recovered = NativeRecoveredDeviceSessionV1::locked();
    drop(first.prepare_and_commit_dm_v1(&request));
    drop(recovered.prepare_and_commit_dm_v1(&request));
    assert_eq!(first.state(), FirstDeviceUnlockStateV1::Locked);
    assert_eq!(recovered.state(), RecoveredDeviceUnlockStateV1::Locked);
    assert!(first.prepare_and_commit_dm_v1(&request).await.is_err());
    assert!(recovered.prepare_and_commit_dm_v1(&request).await.is_err());
    assert_eq!(first.state(), FirstDeviceUnlockStateV1::Locked);
    assert_eq!(recovered.state(), RecoveredDeviceUnlockStateV1::Locked);
    let local = tokio::task::LocalSet::new();
    let (first, first_observer) =
        NativeLifecycleControllerV1::start_in(&local, std::time::Duration::from_secs(30)).unwrap();
    let (recovered, recovered_observer) =
        NativeRecoveredLifecycleControllerV1::start_in(&local, std::time::Duration::from_secs(30))
            .unwrap();
    assert!(matches!(
        first.prepare_and_commit_dm_v1(&request).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    assert!(matches!(
        recovered.prepare_and_commit_dm_v1(&request).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    local
        .run_until(async {
            // Active is an OS observation, not an implicit session unlock.
            first_observer.observe(NativeLifecycleObservationV1::Active);
            recovered_observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            assert!(matches!(
                first.prepare_and_commit_dm_v1(&request).await,
                Err(NativeLifecycleErrorV1::Session(
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
                ))
            ));
            assert!(matches!(
                recovered.prepare_and_commit_dm_v1(&request).await,
                Err(NativeLifecycleErrorV1::RecoveredSession(
                    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
                ))
            ));
            assert_eq!(first.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(recovered.state(), RecoveredDeviceUnlockStateV1::Locked);
            drop((first_observer, recovered_observer));
            first.shutdown().await;
            recovered.shutdown().await;
        })
        .await;
}
