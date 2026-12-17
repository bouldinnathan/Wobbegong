//! Private native owned-DM fixtures, not remote sending or native receiving.
//! Native bodies require the parent fixture's exact dual opt-ins and private root.
#[path = "native_draft_commit_tests.rs"]
mod draft_commit;
#[path = "native_route_issuance_tests.rs"]
mod route_issuance;
#[path = "native_route_tests.rs"]
mod stored_routes;

use super::*;
use crate::integration_evidence::recovery_faults::{self, Point};
use crate::integration_evidence::{
    AtomicDmEvidenceCommit, DmTextDecodeLimits, MAX_OLM_MESSAGE_FRAME_BYTES_V1,
    MAX_PATH_HPKE_FRAME_BYTES_V1, NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1,
    OlmOneTimePrekeyBundleV1, OwnedDmRequestV1, OwnedPrekeyIssueRequestV1, RecoveredDeviceError,
    RouteAead, RouteKdf, RouteKem, decode_canonical_dm_text_v1,
    decode_canonical_olm_message_frame_v1, decode_canonical_path_hpke_frame_v1, route_aad,
    route_info,
};
use crate::{ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use hpke::{Deserializable, OpModeR, Serializable, kem::Kem as KemTrait, single_shot_open};
use std::future::Future;
use vodozemac::{
    Curve25519PublicKey,
    olm::{OlmMessage, Session, SessionConfig},
};
use wobbegong_carrier_api::SealedSubmission;
use wobbegong_secure_repository::{ContractCommit, StoreAnchor};
use wobbegong_secure_wire::{DecodeLimits as CarrierDecodeLimits, decode_canonical_v1};
use zeroize::Zeroizing;

const ROUNDTRIP: &str = "native-owned-dm-roundtrip.ready";
const CANCELLATION: &str = "native-owned-dm-cancellation.ready";
const PUBLICATION: &str = "native-owned-dm-publication.ready";
const BODY: &str = "public native owned-DM cryptographic fixture";

#[derive(Clone, Copy)]
enum Kind {
    First,
    Recovered,
}

enum Owner {
    First(Box<NativeFirstDeviceSessionV1>),
    Recovered(Box<NativeRecoveredDeviceSessionV1>),
}

impl Owner {
    async fn open(kind: Kind, config: &NativeRepositoryConfig) -> Self {
        match kind {
            Kind::First => {
                let mut owner = NativeFirstDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                Self::First(Box::new(owner))
            }
            Kind::Recovered => {
                let mut owner = NativeRecoveredDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                Self::Recovered(Box::new(owner))
            }
        }
    }

    async fn send(&mut self, request: &OwnedDmRequestV1<'_>) -> Result<AtomicDmEvidenceCommit, ()> {
        match self {
            Self::First(owner) => owner
                .prepare_and_commit_dm_v1(request)
                .await
                .map_err(|_| ()),
            Self::Recovered(owner) => owner
                .prepare_and_commit_dm_v1(request)
                .await
                .map_err(|_| ()),
        }
    }

    fn lock(&mut self) {
        match self {
            Self::First(owner) => owner.lock(),
            Self::Recovered(owner) => owner.lock(),
        }
    }

    fn assert_fenced(&self) {
        match self {
            Self::First(owner) => {
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
                assert_cleared(owner);
            }
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                assert!(owner.test_has_no_held_state());
            }
        }
    }

    async fn assert_sticky(&mut self, config: &NativeRepositoryConfig) {
        self.lock();
        self.assert_fenced();
        match self {
            Self::First(owner) => assert!(owner.unlock(config.clone()).await.is_err()),
            Self::Recovered(owner) => assert!(owner.unlock(config.clone()).await.is_err()),
        }
        self.assert_fenced();
    }

    async fn assert_projection(&mut self, fixture: &Fixture) {
        match self {
            Self::First(owner) => {
                assert_eq!(checked(owner.identity_history().await), fixture.history);
                assert_eq!(owner.roles.local_device(), Some(fixture.device));
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unlocked);
            }
            Self::Recovered(owner) => {
                recovered_projection(owner, &fixture.history, fixture.device).await;
            }
        }
    }
}

struct Peer {
    owner: FirstDeviceUnlockV1,
    routes: [RecipientRoute; 1],
    prekeys: [OlmOneTimePrekeyBundleV1; 1],
    // This is receiver state only; no sender handle/ratchet map survives restart.
    inbound: Option<Session>,
}

impl Peer {
    async fn new(root: &Path, sender_id: u8) -> Self {
        // Each original three-ID DM fixture reserved id+2 for an independent
        // peer. Recovered sender setup uses only id and id+1.
        let id = sender_id.checked_add(2).unwrap();
        let config = configuration(root, id);
        let mut native = NativeFirstDeviceSessionV1::locked();
        checked(native.create(config.clone()).await);
        let request = checked(OwnedPrekeyIssueRequestV1::new(
            1,
            checked(native.manifest().await).generation(),
            1,
            checked(ExpiryBucket::new(1_000)),
            checked(ExpiryBucket::new(500)),
        ));
        let issued = checked(native.issue_prekeys_v1(&request).await);
        assert!(issued.contract_commit().is_some());
        native.lock();
        assert_cleared(&native);
        drop(native);
        released(id).await;

        let mut reopened = NativeFirstDeviceSessionV1::locked();
        checked(reopened.unlock(config).await);
        let retried = checked(reopened.issue_prekeys_v1(&request).await);
        assert!(retried.contract_commit().is_none());
        let same = issued.bundles() == retried.bundles();
        assert!(same, "native DM peer restart changed its persisted prekey");
        let prekey = retried.bundles()[0].clone();
        // Privileged fixture-only receiver control, restored from that exact
        // native store. No production API exposes these private roles. Its
        // later decryption mutates only this disposable control, not disk.
        let owner = std::mem::replace(&mut reopened.roles, FirstDeviceUnlockV1::locked());
        reopened.lock();
        assert_cleared(&reopened);
        drop(reopened);
        released(id).await;
        let held = owner.unlocked.as_ref().unwrap();
        let public = RouteKem::sk_to_pk(&held.roles.route);
        let route = checked(RecipientRoute::from_parts(
            held.roles.device,
            checked(public.to_bytes().as_slice().try_into()),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([171; 32]),
            Lane::Standard,
            checked(ExpiryBucket::new(900)),
        ));
        Self {
            owner,
            routes: [route],
            prekeys: [prekey],
            inbound: None,
        }
    }

    fn request(&self, fixture: &Fixture, event: u8, bootstrap: bool) -> OwnedDmRequestV1<'_> {
        checked(OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            EventId::from_bytes([event; 32]),
            fixture.history.current_manifest().manifest().generation(),
            BODY,
            verified(&self.owner),
            checked(ExpiryBucket::new(800)),
            &self.routes,
            if bootstrap { &self.prekeys } else { &[] },
            800,
        ))
    }

    fn decrypt(&mut self, commit: &AtomicDmEvidenceCommit, fixture: &Fixture, id: u8) {
        assert!(!commit.may_report_local_durable());
        assert_eq!(commit.submissions().len(), 1);
        let submission = &commit.submissions()[0];
        let carrier = checked(decode_canonical_v1(
            submission.ciphertext().as_bytes(),
            CarrierDecodeLimits::default(),
        ));
        let path = checked(decode_canonical_path_hpke_frame_v1(
            carrier.envelope().exact_canonical_ciphertext_bytes(),
            MAX_PATH_HPKE_FRAME_BYTES_V1,
        ));
        let encapsulated = checked(<RouteKem as KemTrait>::EncappedKey::from_bytes(
            &path.encapsulated_key(),
        ));
        let held = self.owner.unlocked.as_mut().unwrap();
        let inner = Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &held.roles.route,
            &encapsulated,
            &route_info(&self.routes[0]),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &self.routes[0]),
        )));
        let frame = checked(decode_canonical_olm_message_frame_v1(
            &inner,
            MAX_OLM_MESSAGE_FRAME_BYTES_V1,
        ));
        let message = checked(OlmMessage::from_parts(
            frame.message_type(),
            frame.native_bytes(),
        ));
        let manifest = fixture.history.current_manifest().manifest();
        let plaintext = if let Some(session) = self.inbound.as_mut() {
            checked(session.decrypt(&message))
        } else {
            let OlmMessage::PreKey(prekey) = message else {
                panic!("first native owned DM did not establish the fixture peer session");
            };
            let sender = manifest.device(fixture.device).unwrap();
            let inbound = checked(held.roles.olm.create_inbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(sender.credential().keys().olm_curve25519()),
                &prekey,
            ));
            self.inbound = Some(inbound.session);
            inbound.plaintext
        };
        let plaintext = Zeroizing::new(plaintext);
        let event = checked(decode_canonical_dm_text_v1(
            &plaintext,
            DmTextDecodeLimits::default(),
        ))
        .to_event();
        assert_eq!(event.conversation_id, ConversationId::from_bytes([41; 32]));
        assert_eq!(event.event_id, EventId::from_bytes([id; 32]));
        assert_eq!(event.author_identity, manifest.identity_root());
        assert_eq!(event.author_device, fixture.device);
        assert_eq!(event.author_manifest_generation, manifest.generation());
        assert_eq!(event.body(), BODY);
        let statement = checked(dm_text_authorization_statement(
            event.conversation_id,
            event.event_id,
            event.author_identity,
            event.author_device,
            event.author_manifest_generation,
            event.body(),
        ));
        checked(verify_device_authorization(
            manifest,
            fixture.device,
            &statement,
            event.authorization_signature,
        ));
        let digest: [u8; 32] = Sha256::digest(&plaintext).into();
        assert_eq!(digest, commit.canonical_event_digest());
        assert_eq!(
            checked(crate::integration_evidence::event_replay_claim(&event)),
            fixture.claim(id)
        );
    }
}

struct Fixture {
    config: NativeRepositoryConfig,
    id: u8,
    history: CanonicalIdentityHistoryV2,
    device: DeviceId,
}

impl Fixture {
    async fn new(root: &Path, id: u8, kind: Kind, peer: &Peer) -> Self {
        let fixture = match kind {
            Kind::First => {
                let config = configuration(root, id);
                let mut owner = NativeFirstDeviceSessionV1::locked();
                checked(owner.create(config.clone()).await);
                let history = checked(owner.identity_history().await);
                let device = owner.roles.local_device().unwrap();
                owner.lock();
                assert_cleared(&owner);
                released(id).await;
                Self {
                    config,
                    id,
                    history,
                    device,
                }
            }
            Kind::Recovered => {
                let (config, history, device, _) =
                    Box::pin(recovered_native_fixture(root, id)).await;
                Self {
                    config,
                    id: id.checked_add(1).unwrap(),
                    history,
                    device,
                }
            }
        };
        fixture.pin(kind, peer).await;
        fixture
    }

    async fn pin(&self, kind: Kind, peer: &Peer) {
        let contact = verified(&peer.owner);
        let history = peer.owner.identity_history().unwrap();
        let request = checked(crate::integration_evidence::OwnedContactPinRequestV1::new(
            contact, history, None,
        ));
        let mut owner = Owner::open(kind, &self.config).await;
        // Setup now uses the same fixed custodied API as an application caller.
        // No raw store or wrapping key is needed to authenticate and retain a peer.
        let (result, retained) = match &mut owner {
            Owner::First(owner) => {
                assert!(checked(owner.pinned_contact_history_v2(contact).await).is_none());
                let result = checked(owner.pin_contact_history_v2(&request).await);
                (
                    result,
                    checked(owner.pinned_contact_history_v2(contact).await),
                )
            }
            Owner::Recovered(owner) => {
                assert!(checked(owner.pinned_contact_history_v2(contact).await).is_none());
                let result = checked(owner.pin_contact_history_v2(&request).await);
                (
                    result,
                    checked(owner.pinned_contact_history_v2(contact).await),
                )
            }
        };
        assert!(result.contract_commit().is_some());
        assert_eq!(retained.as_ref(), Some(history));
        owner.lock();
        released(self.id).await;
    }

    fn claim(&self, id: u8) -> OpaqueStateHandle {
        // Public event identifier lookup only, cross-checked against decoded DM bytes.
        let mut hash = Sha256::new();
        hash.update(crate::integration_evidence::EVENT_REPLAY_DOMAIN);
        hash.update(
            self.history
                .current_manifest()
                .manifest()
                .identity_root()
                .to_bytes(),
        );
        hash.update(EventId::from_bytes([id; 32]).to_bytes());
        checked(OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()))
    }

    async fn stored(&self, id: u8) -> Stored {
        released(self.id).await;
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        checked(repository.verify_secure_state(repository.anchor()).await);
        let model = checked(repository.contract_model());
        let retained = model.event_commit(self.claim(id)).map(|record| {
            let submissions = record
                .operation_ids()
                .iter()
                .map(|operation| {
                    let submission = model
                        .outbox_intent(*operation)
                        .unwrap()
                        .submission()
                        .clone();
                    assert_eq!(model.exact_attempt(*operation, 1), Some(&submission));
                    submission
                })
                .collect();
            assert!(
                model
                    .recovery_catalog_record(record.content_handle())
                    .is_some()
            );
            assert!(model.has_content_material(record.content_handle()));
            Retained {
                commit: record.contract_commit(),
                content: record.content_handle(),
                submissions,
            }
        });
        let result = Stored {
            bytes: snapshot(&repository),
            anchor: repository.anchor().as_store_anchor(),
            versions: model
                .ratchet_handles()
                .map(|handle| model.ratchet_version(handle).unwrap())
                .collect(),
            retained,
        };
        drop(repository);
        released(self.id).await;
        result
    }
}

struct Retained {
    commit: ContractCommit,
    content: OpaqueStateHandle,
    submissions: Vec<SealedSubmission>,
}

impl Retained {
    fn assert_exact(&self, commit: &AtomicDmEvidenceCommit) {
        assert_eq!(self.commit, commit.contract_commit());
        assert_eq!(self.content, commit.content_handle());
        assert_eq!(self.submissions, commit.submissions());
    }
}

struct Stored {
    bytes: Vec<u8>,
    anchor: StoreAnchor,
    versions: Vec<u64>,
    retained: Option<Retained>,
}

fn unchanged(before: &Stored, after: &Stored) {
    let exact = before.bytes == after.bytes;
    assert!(exact, "native owned-DM snapshot changed unexpectedly");
    assert_eq!(before.anchor, after.anchor);
    assert_eq!(before.versions, after.versions);
}

fn exact_commit(left: &AtomicDmEvidenceCommit, right: &AtomicDmEvidenceCommit) {
    assert_eq!(left.contract_commit(), right.contract_commit());
    assert_eq!(left.content_handle(), right.content_handle());
    assert_eq!(
        left.canonical_event_digest(),
        right.canonical_event_digest()
    );
    assert_eq!(left.submissions(), right.submissions());
}

async fn roundtrip_case(root: &Path, id: u8, kind: Kind) {
    let mut peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let before = fixture.stored(201).await;
    assert!(before.versions.is_empty() && before.retained.is_none());
    let mut owner = Owner::open(kind, &fixture.config).await;
    owner.assert_projection(&fixture).await;
    let first = checked(owner.send(&peer.request(&fixture, 201, true)).await);
    peer.decrypt(&first, &fixture, 201);
    owner.lock();
    released(fixture.id).await;
    let committed = fixture.stored(201).await;
    assert_eq!(committed.versions, vec![1]);
    assert_eq!(
        committed.anchor.generation().get(),
        before.anchor.generation().get().checked_add(1).unwrap()
    );
    committed.retained.as_ref().unwrap().assert_exact(&first);

    // A fresh owner receives neither sender handles nor bootstrap material.
    let mut owner = Owner::open(kind, &fixture.config).await;
    owner.assert_projection(&fixture).await;
    let repeated = checked(owner.send(&peer.request(&fixture, 201, false)).await);
    exact_commit(&first, &repeated);
    owner.lock();
    released(fixture.id).await;
    unchanged(&committed, &fixture.stored(201).await);

    let mut owner = Owner::open(kind, &fixture.config).await;
    let second = checked(owner.send(&peer.request(&fixture, 202, false)).await);
    peer.decrypt(&second, &fixture, 202);
    owner.assert_projection(&fixture).await;
    owner.lock();
    released(fixture.id).await;
    let after = fixture.stored(202).await;
    assert_eq!(after.versions, vec![2]);
    assert_eq!(
        after.anchor.generation().get(),
        committed.anchor.generation().get().checked_add(1).unwrap()
    );
    after.retained.as_ref().unwrap().assert_exact(&second);
}

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = recovery_faults::arm(point);
    let mut operation = Box::pin(operation);
    checked(timeout(BOUND, async {
        tokio::select! { biased;
            result = reached => checked(result),
            _ = &mut operation => panic!("native owned-DM operation missed its fixed cancellation cut"),
        }
    }).await);
    drop(operation);
    drop(guard);
}

async fn cancellation_case(root: &Path, id: u8, kind: Kind, point: Point, committed: bool) {
    let mut peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let before = fixture.stored(203).await;
    assert!(before.versions.is_empty() && before.retained.is_none());
    let mut owner = Owner::open(kind, &fixture.config).await;
    Box::pin(cancel_at(
        point,
        owner.send(&peer.request(&fixture, 203, true)),
    ))
    .await;
    owner.assert_fenced();
    released(fixture.id).await;
    assert!(
        owner
            .send(&peer.request(&fixture, 203, true))
            .await
            .is_err()
    );
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored(203).await;
    if committed {
        assert_eq!(interrupted.versions, vec![1]);
        assert!(interrupted.retained.is_some());
        assert_eq!(
            interrupted.anchor.generation().get(),
            before.anchor.generation().get().checked_add(1).unwrap()
        );
    } else {
        unchanged(&before, &interrupted);
        assert!(interrupted.retained.is_none());
    }

    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    let result = checked(fresh.send(&peer.request(&fixture, 203, !committed)).await);
    if let Some(retained) = interrupted.retained.as_ref() {
        retained.assert_exact(&result);
    }
    peer.decrypt(&result, &fixture, 203);
    fresh.lock();
    released(fixture.id).await;
    let after = fixture.stored(203).await;
    assert_eq!(after.versions, vec![1]);
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get().checked_add(1).unwrap()
    );
    after.retained.as_ref().unwrap().assert_exact(&result);
    if committed {
        unchanged(&interrupted, &after);
    }
}

enum Controller {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}

impl Controller {
    fn new(local: &LocalSet, kind: Kind) -> (Self, NativeLifecycleObserverV1) {
        match kind {
            Kind::First => {
                let (owner, observer) = checked(NativeLifecycleControllerV1::start_in(
                    local,
                    Duration::from_secs(60),
                ));
                (Self::First(owner), observer)
            }
            Kind::Recovered => {
                let (owner, observer) = checked(NativeRecoveredLifecycleControllerV1::start_in(
                    local,
                    Duration::from_secs(60),
                ));
                (Self::Recovered(owner), observer)
            }
        }
    }

    async fn unlock(&self, config: &NativeRepositoryConfig) {
        match self {
            Self::First(owner) => checked(owner.unlock(config.clone()).await),
            Self::Recovered(owner) => checked(owner.unlock(config.clone()).await),
        }
    }

    async fn send(
        &self,
        request: &OwnedDmRequestV1<'_>,
    ) -> Result<AtomicDmEvidenceCommit, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.prepare_and_commit_dm_v1(request).await,
            Self::Recovered(owner) => owner.prepare_and_commit_dm_v1(request).await,
        }
    }

    fn assert_locked(&self) {
        match self {
            Self::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked),
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
            }
        }
    }

    async fn shutdown(self) {
        match self {
            Self::First(owner) => owner.shutdown().await,
            Self::Recovered(owner) => owner.shutdown().await,
        }
    }
}

async fn publication_case(root: &Path, id: u8, kind: Kind, local: &LocalSet) {
    let mut peer = Box::pin(Peer::new(root, id)).await;
    let fixture = Box::pin(Fixture::new(root, id, kind, &peer)).await;
    let before = fixture.stored(204).await;
    let (owner, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.config).await;
    let (guard, reached) = recovery_faults::revoke_checked_dm(observer.clone());
    assert!(matches!(
        owner.send(&peer.request(&fixture, 204, true)).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    // Check actual writer release before shutdown, which must not supply proof.
    released(fixture.id).await;
    owner.assert_locked();
    // Manual revocation changes the revision, not the last OS observation.
    // Active therefore admits this request, but the locked native owner must
    // refuse it with its exact role-specific unavailable error, without unlock.
    let refused = owner.send(&peer.request(&fixture, 204, true)).await;
    match kind {
        Kind::First => assert!(matches!(
            refused,
            Err(NativeLifecycleErrorV1::Session(
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
            ))
        )),
        Kind::Recovered => assert!(matches!(
            refused,
            Err(NativeLifecycleErrorV1::RecoveredSession(
                NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
            ))
        )),
    }
    owner.assert_locked();
    owner.shutdown().await;
    let committed = fixture.stored(204).await;
    assert_eq!(committed.versions, vec![1]);
    assert_eq!(
        committed.anchor.generation().get(),
        before.anchor.generation().get().checked_add(1).unwrap()
    );
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    let result = checked(fresh.send(&peer.request(&fixture, 204, false)).await);
    committed.retained.as_ref().unwrap().assert_exact(&result);
    peer.decrypt(&result, &fixture, 204);
    fresh.lock();
    released(fixture.id).await;
    unchanged(&committed, &fixture.stored(204).await);
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_dm_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 100), (Kind::Recovered, 103)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
    }
    complete(&root, ROUNDTRIP, b"native-owned-dm-roundtrip-v1:2\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_dm_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCELLATION) else {
        return;
    };
    let mut completed = 0;
    for (kind, id, point, committed) in [
        (Kind::First, 110, Point::DmBegun, false),
        (Kind::First, 113, Point::DmPrepared, false),
        (Kind::First, 116, Point::DmCommitted, true),
        (Kind::First, 119, Point::DmChecked, true),
        (Kind::Recovered, 122, Point::DmBegun, false),
        (Kind::Recovered, 125, Point::DmPrepared, false),
        (Kind::Recovered, 128, Point::DmCommitted, true),
        (Kind::Recovered, 131, Point::DmChecked, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(cancellation_case(&root, id, kind, point, committed)),
            )
            .await,
        );
        completed += 1;
    }
    assert_eq!(completed, 8);
    complete(&root, CANCELLATION, b"native-owned-dm-cancellation-v1:8\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_dm_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    for (kind, id) in [(Kind::First, 140), (Kind::Recovered, 143)] {
        checked(
            timeout(
                CASE_BOUND,
                local.run_until(Box::pin(publication_case(&root, id, kind, &local))),
            )
            .await,
        );
    }
    complete(&root, PUBLICATION, b"native-owned-dm-publication-v1:2\n");
}
