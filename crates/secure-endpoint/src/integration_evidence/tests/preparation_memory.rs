//! Real atomic preparation and peer decryption, not native custody acceptance.
//! Fanout uses the reference endpoint's existing manifest fixture, not a new
//! production history or admission path. Owned strong-history regressions run
//! separately through both actual owner roles.
use super::*;
use hpke::{OpModeR, single_shot_open};
use std::mem;
use wobbegong_secure_repository::{decode_snapshot_v1, encode_snapshot_v1};

struct Fanout {
    author: IdentityFixture,
    peers: Vec<IdentityFixture>,
    route_keys: Vec<<RouteKem as KemTrait>::PrivateKey>,
    routes: Vec<RecipientRoute>,
    endpoint: AtomicDmEvidenceEndpoint,
}

impl Fanout {
    fn new(count: usize) -> Self {
        let author = author_fixture();
        let mut peers = Vec::new();
        let mut route_keys = Vec::new();
        let mut routes = Vec::new();
        for index in 0..count {
            let index = u8::try_from(index).unwrap();
            let (private, public) = RouteKem::gen_keypair();
            let public = public.to_bytes().as_slice().try_into().unwrap();
            let mut peer = identity_fixture(61, 62, 100 + 3 * index, 100 + index, public);
            peer.olm_account.generate_one_time_keys(1);
            if index != 0 {
                let (device, authorization) = enroll_fixture_device(
                    &mut peers[0],
                    100 + 3 * index,
                    100 + index,
                    &peer.olm_account,
                    public,
                );
                assert_eq!(device, peer.device_id);
                assert_eq!(
                    authorization.verifying_key(),
                    peer.authorization.verifying_key()
                );
            }
            routes.push(
                RecipientRoute::from_parts(
                    peer.device_id,
                    public,
                    1,
                    RouteDirection::Outbound,
                    crate::OpaqueRouteHandle::from_bytes([200 + index; 32]),
                    Lane::Standard,
                    ExpiryBucket::new(900).unwrap(),
                )
                .unwrap(),
            );
            peers.push(peer);
            route_keys.push(private);
        }
        let mut endpoint = AtomicDmEvidenceEndpoint::new();
        for (peer, route) in peers.iter().zip(&routes) {
            let one_time_key = peer
                .olm_account
                .one_time_keys()
                .values()
                .next()
                .unwrap()
                .to_bytes();
            let bundle = signed_prekey_bundle(
                &peers[0],
                peer.device_id,
                &peer.authorization,
                one_time_key,
                ExpiryBucket::new(1_000).unwrap(),
            );
            endpoint
                .insert_new_outbound_session(
                    &EvidenceSenderAccount::new(
                        &author.olm_account,
                        &author.manifest,
                        author.device_id,
                    ),
                    &EvidenceRecipientBinding::new(
                        &peers[0].manifest,
                        peer.device_id,
                        route.recipient_prekey(),
                    ),
                    &bundle,
                    ExpiryBucket::new(800).unwrap(),
                )
                .unwrap();
        }
        Self {
            author,
            peers,
            route_keys,
            routes,
            endpoint,
        }
    }

    fn request<'a>(
        &'a self,
        repository: &RepositoryContractModel,
        event: &'a DmTextEventV1,
        keys: &'a EvidenceStorageKeys<'a>,
    ) -> AtomicDmEvidenceRequest<'a> {
        AtomicDmEvidenceRequest::new_with_recovery_retention(
            repository.anchor(),
            ExpiryBucket::new(800).unwrap(),
            &self.author.manifest,
            &self.peers[0].manifest,
            event,
            &self.routes,
            keys,
            800,
        )
        .unwrap()
    }

    fn reopen_sessions(
        &mut self,
        repository: &RepositoryContractModel,
        keys: &EvidenceStorageKeys<'_>,
    ) {
        let mut restored = AtomicDmEvidenceEndpoint::new();
        for route in &self.routes {
            let handle = self.endpoint.sessions[&route.recipient_device()].ratchet_handle;
            restored
                .restore_committed_session(
                    repository,
                    repository.anchor(),
                    &EvidenceSenderAccount::new(
                        &self.author.olm_account,
                        &self.author.manifest,
                        self.author.device_id,
                    ),
                    &EvidenceRecipientBinding::new(
                        &self.peers[0].manifest,
                        route.recipient_device(),
                        route.recipient_prekey(),
                    ),
                    handle,
                    keys,
                )
                .unwrap();
        }
        self.endpoint = restored;
    }

    fn decrypt(
        &mut self,
        submissions: &[SealedSubmission],
        inbound: &mut [Option<Session>],
        expected: &[u8],
    ) {
        assert_eq!(submissions.len(), self.routes.len());
        for (index, submission) in submissions.iter().enumerate() {
            let carrier =
                decode_canonical_v1(submission.ciphertext().as_bytes(), DecodeLimits::default())
                    .unwrap();
            let path = decode_canonical_path_hpke_frame_v1(
                carrier.envelope().exact_canonical_ciphertext_bytes(),
                MAX_PATH_HPKE_FRAME_BYTES_V1,
            )
            .unwrap();
            let encapsulated =
                <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
            let inner = single_shot_open::<RouteAead, RouteKdf, RouteKem>(
                &OpModeR::Base,
                &self.route_keys[index],
                &encapsulated,
                &route_info(&self.routes[index]),
                path.ciphertext(),
                &route_aad(submission.durable_operation_id(), &self.routes[index]),
            )
            .unwrap();
            let frame =
                decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1)
                    .unwrap();
            let message =
                OlmMessage::from_parts(frame.message_type(), frame.native_bytes()).unwrap();
            let plaintext = if let Some(session) = inbound[index].as_mut() {
                session.decrypt(&message).unwrap()
            } else {
                let OlmMessage::PreKey(message) = message else {
                    panic!("expected initial prekey message")
                };
                let result = self.peers[index]
                    .olm_account
                    .create_inbound_session(
                        SessionConfig::version_1(),
                        self.author.olm_account.curve25519_key(),
                        &message,
                    )
                    .unwrap();
                inbound[index] = Some(result.session);
                result.plaintext
            };
            assert_eq!(plaintext, expected);
        }
    }
}

#[test]
fn sealed_only_fanout_commits_decrypts_reopens_and_retries_without_staged_sessions() {
    for count in [1, 2, MAX_RECIPIENT_DEVICES] {
        for retention in [
            SessionRetention::InstallAfterCommit,
            SessionRetention::SealedOnly,
        ] {
            let mut fixture = Fanout::new(count);
            let keys = storage_keys();
            let mut repository = repository();
            let mut inbound: Vec<_> = (0..count).map(|_| None).collect();
            for generation in 1..=2 {
                let event = event(
                    &fixture.author,
                    240 + generation,
                    &"x".repeat(MAX_TEXT_BODY_BYTES),
                );
                let before = encode_snapshot_v1(&repository).unwrap();
                let next: Vec<_> = fixture
                    .routes
                    .iter()
                    .map(|r| probe_next(&fixture.endpoint, r.recipient_device(), &event, &keys))
                    .collect();
                let request = fixture.request(&repository, &event, &keys);
                let prepared = match retention {
                    SessionRetention::InstallAfterCommit => {
                        fixture.endpoint.prepare_atomic_dm(&repository, &request)
                    }
                    SessionRetention::SealedOnly => fixture
                        .endpoint
                        .prepare_sealed_atomic_dm(&repository, &request),
                }
                .unwrap();
                let PreparedDmOutcome::New(prepared) = prepared else {
                    panic!("new event")
                };
                match retention {
                    SessionRetention::InstallAfterCommit => {
                        assert_eq!(prepared.staged_sessions.len(), count);
                    }
                    SessionRetention::SealedOnly => {
                        assert!(prepared.staged_sessions.is_empty());
                        assert_eq!(prepared.staged_sessions.capacity(), 0);
                    }
                }
                assert_eq!(
                    encode_snapshot_v1(&repository).unwrap().as_bytes(),
                    before.as_bytes()
                );
                for (route, expected) in fixture.routes.iter().zip(next) {
                    assert_eq!(
                        probe_next(&fixture.endpoint, route.recipient_device(), &event, &keys),
                        expected
                    );
                }
                let PreparedAtomicDm {
                    transaction,
                    submissions,
                    content_handle,
                    canonical_event_digest,
                    staged_sessions,
                    ..
                } = *prepared;
                drop(staged_sessions);
                let committed = repository.transact(transaction).unwrap();
                let reopened = encode_snapshot_v1(&repository).unwrap();
                repository = decode_snapshot_v1(reopened.as_bytes(), repository.profile()).unwrap();
                for route in &fixture.routes {
                    let handle =
                        fixture.endpoint.sessions[&route.recipient_device()].ratchet_handle;
                    assert_eq!(
                        repository.ratchet_version(handle),
                        Some(u64::from(generation))
                    );
                }
                fixture.reopen_sessions(&repository, &keys);
                let retry_request = fixture.request(&repository, &event, &keys);
                let PreparedDmOutcome::Retained(retry) = fixture
                    .endpoint
                    .prepare_sealed_atomic_dm(&repository, &retry_request)
                    .unwrap()
                else {
                    panic!("exact retained retry")
                };
                assert_eq!(retry.contract_commit(), committed);
                assert_eq!(retry.content_handle(), content_handle);
                assert_eq!(retry.canonical_event_digest(), canonical_event_digest);
                assert_eq!(retry.submissions(), submissions);
                assert!(
                    repository
                        .sent_event_ack_context(event_replay_claim(&event).unwrap())
                        .is_some()
                );
                assert_eq!(
                    encode_snapshot_v1(&repository).unwrap().as_bytes(),
                    reopened.as_bytes()
                );
                fixture.decrypt(&submissions, &mut inbound, &encode_dm_text_event(&event));
            }
        }
    }
}

#[test]
fn sealed_only_partial_preparation_failure_leaves_all_live_ratchets_and_store_unchanged() {
    let mut fixture = Fanout::new(2);
    let repository = repository();
    let keys = storage_keys();
    let event = event(&fixture.author, 244, "partial preparation remains inert");
    // The first recipient is actually prepared before the second route expires.
    fixture.routes[1].expiry = ExpiryBucket::new(800).unwrap();
    let before = encode_snapshot_v1(&repository).unwrap();
    let next: Vec<_> = fixture
        .routes
        .iter()
        .map(|r| probe_next(&fixture.endpoint, r.recipient_device(), &event, &keys))
        .collect();
    let request = fixture.request(&repository, &event, &keys);
    assert!(matches!(
        fixture
            .endpoint
            .prepare_sealed_atomic_dm(&repository, &request),
        Err(EndpointError::InvalidExpiry)
    ));
    assert_eq!(
        encode_snapshot_v1(&repository).unwrap().as_bytes(),
        before.as_bytes()
    );
    for (route, expected) in fixture.routes.iter().zip(next) {
        assert_eq!(
            probe_next(&fixture.endpoint, route.recipient_device(), &event, &keys),
            expected
        );
    }
    fixture.routes[1].expiry = ExpiryBucket::new(900).unwrap();
    let request = fixture.request(&repository, &event, &keys);
    assert!(matches!(
        fixture
            .endpoint
            .prepare_sealed_atomic_dm(&repository, &request),
        Ok(PreparedDmOutcome::New(_))
    ));
}

#[test]
fn ack_projection_preserves_original_recipient_identity_device_and_version_refusals() {
    let fixture = Fanout::new(1);
    let repository = repository();
    let keys = storage_keys();
    let event = event(
        &fixture.author,
        245,
        "ACK projection is not a substitute session",
    );
    let request = fixture.request(&repository, &event, &keys);
    let PreparedDmOutcome::New(mut prepared) = fixture
        .endpoint
        .prepare_atomic_dm(&repository, &request)
        .unwrap()
    else {
        panic!("new event")
    };
    let device = prepared.staged_sessions[0].0;
    let session = &mut prepared.staged_sessions[0].1;
    let original_identity = session.recipient_identity;
    let digest = event_request_digest(&encode_dm_text_event(&event), &fixture.routes, Some(800));
    for fault in 0..7 {
        session.recipient_identity = original_identity;
        session.recipient_device = device;
        session.version = 1;
        if fault == 1 {
            session.recipient_device = fixture.author.device_id;
        }
        if fault == 2 {
            session.recipient_identity = fixture.author.manifest.identity_root();
        }
        if fault == 3 {
            session.version = 0;
        }
        let count = if fault == 4 {
            0
        } else if fault == 5 {
            MAX_RECIPIENT_DEVICES + 1
        } else {
            1
        };
        let projected: Vec<_> = (0..count)
            .map(|_| {
                (
                    device,
                    sent_ack_context::SessionCommitment::from_session(session),
                )
            })
            .collect();
        let submissions = vec![prepared.submissions[0].clone(); if fault == 6 { 0 } else { count }];
        let result = sent_ack_context::mutations(
            &repository,
            &request,
            prepared.content_handle,
            digest,
            prepared.canonical_event_digest,
            &projected,
            &submissions,
        );
        assert_eq!(result.is_ok(), fault == 0);
    }
    assert_eq!(repository.generation().get(), 1);
}

#[test]
fn ack_projection_owns_no_heap_or_secret_session_and_is_smaller_than_a_retained_ratchet() {
    use sent_ack_context::SessionCommitment;
    assert!(!mem::needs_drop::<SessionCommitment>());
    assert!(mem::size_of::<SessionCommitment>() <= 192);
    assert!(mem::size_of::<PairwiseSessionRecord>() > 10 * mem::size_of::<SessionCommitment>());
    eprintln!(
        "ACK metadata bytes={}, full session inline bytes={}",
        mem::size_of::<SessionCommitment>(),
        mem::size_of::<PairwiseSessionRecord>()
    );
}
