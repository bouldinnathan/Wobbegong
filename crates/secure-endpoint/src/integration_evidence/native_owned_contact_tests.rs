//! Genuine native contact-owner fixtures, not production trust or remote sending.
//! Live bodies require the parent's exact dual opt-ins and disposable private root.

use super::*;
use crate::integration_evidence::recovery_faults::{self, Point};
use crate::integration_evidence::{
    NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1, OwnedContactPinOutcomeV1,
    OwnedContactPinRequestV1, RecoveredDeviceError,
};
use std::future::Future;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceTransitionV3, TransitionAction,
    device_transition_author_signing_bytes_v3, device_transition_recovery_signing_bytes_v3,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::StoreAnchor;

const ROUNDTRIP: &str = "native-owned-contact-roundtrip.ready";
const CANCELLATION: &str = "native-owned-contact-cancellation.ready";
const PUBLICATION: &str = "native-owned-contact-publication.ready";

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
    async fn compare(
        &mut self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
    ) -> Result<crate::integration_evidence::ClientContactComparisonV1, NativeLifecycleErrorV1>
    {
        let direction = wobbegong_secure_identity::InviteDirectionV1::Offer;
        match self {
            Self::First(owner) => owner
                .prepare_client_contact_comparison_v1(candidate, direction, 800)
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => owner
                .prepare_client_contact_comparison_v1(candidate, direction, 800)
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    fn locked(kind: Kind) -> Self {
        match kind {
            Kind::First => Self::First(Box::new(NativeFirstDeviceSessionV1::locked())),
            Kind::Recovered => Self::Recovered(Box::new(NativeRecoveredDeviceSessionV1::locked())),
        }
    }

    async fn open(kind: Kind, config: &NativeRepositoryConfig) -> Self {
        let mut owner = Self::locked(kind);
        match &mut owner {
            Self::First(owner) => checked(owner.unlock(config.clone()).await),
            Self::Recovered(owner) => checked(owner.unlock(config.clone()).await),
        }
        owner
    }

    async fn pin(
        &mut self,
        request: &OwnedContactPinRequestV1<'_>,
    ) -> Result<OwnedContactPinOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner
                .pin_contact_history_v2(request)
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => owner
                .pin_contact_history_v2(request)
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    async fn read(
        &mut self,
        contact: VerifiedContact,
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner
                .pinned_contact_history_v2(contact)
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => owner
                .pinned_contact_history_v2(contact)
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    fn lock(&mut self) {
        match self {
            Self::First(owner) => owner.lock(),
            Self::Recovered(owner) => owner.lock(),
        }
    }

    fn assert_locked(&self) {
        match self {
            Self::First(owner) => {
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Locked);
                assert_cleared(owner);
            }
            Self::Recovered(owner) => {
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
                assert!(owner.test_has_no_held_state());
            }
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
            Self::First(owner) => assert!(matches!(
                owner.unlock(config.clone()).await,
                Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
            )),
            Self::Recovered(owner) => assert!(matches!(
                owner.unlock(config.clone()).await,
                Err(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced
                ))
            )),
        }
        self.assert_fenced();
    }

    async fn assert_projection(&mut self, fixture: &Fixture) {
        match self {
            Self::First(owner) => {
                same_history(
                    Some(&checked(owner.identity_history().await)),
                    Some(&fixture.history),
                );
                assert_eq!(owner.roles.local_device(), Some(fixture.device));
                assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unlocked);
            }
            Self::Recovered(owner) => {
                recovered_projection(owner, &fixture.history, fixture.device).await;
            }
        }
    }
}

fn assert_unavailable<T>(kind: Kind, result: Result<T, NativeLifecycleErrorV1>) {
    let error = result.err();
    match kind {
        Kind::First => assert!(matches!(
            error,
            Some(NativeLifecycleErrorV1::Session(
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
            ))
        )),
        Kind::Recovered => assert!(matches!(
            error,
            Some(NativeLifecycleErrorV1::RecoveredSession(
                NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Unavailable)
            ))
        )),
    }
}

fn assert_fenced<T>(kind: Kind, result: Result<T, NativeLifecycleErrorV1>) {
    let error = result.err();
    match kind {
        Kind::First => assert!(matches!(
            error,
            Some(NativeLifecycleErrorV1::Session(
                NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
            ))
        )),
        Kind::Recovered => assert!(matches!(
            error,
            Some(NativeLifecycleErrorV1::RecoveredSession(
                NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
            ))
        )),
    }
}

struct Peer {
    owner: FirstDeviceUnlockV1,
    initial: CanonicalIdentityHistoryV2,
}

impl Peer {
    fn comparison_candidate(
        &self,
        history: &CanonicalIdentityHistoryV2,
    ) -> crate::integration_evidence::ClientContactCandidateV1 {
        use crate::integration_evidence::{
            ClientContactCandidateV1, encode_canonical_contact_invite_v1,
        };
        use wobbegong_secure_identity::{
            ExpiringContactInviteV1, InviteDirectionV1, expiring_contact_invite_statement_v1,
        };
        let held = self.owner.unlocked.as_ref().unwrap();
        let root = self.initial.current_manifest().manifest().identity_root();
        let statement = checked(expiring_contact_invite_statement_v1(
            root,
            [0x71; 32],
            900,
            InviteDirectionV1::Offer,
        ));
        let invite = checked(ExpiringContactInviteV1::from_signed_parts(
            root,
            [0x71; 32],
            900,
            InviteDirectionV1::Offer,
            held.roles.root.sign(&statement).to_bytes(),
        ));
        checked(ClientContactCandidateV1::from_canonical(
            encode_canonical_contact_invite_v1(&invite).as_bytes(),
            history.as_bytes(),
        ))
    }

    fn new() -> Self {
        let owner = portable_owner();
        let initial = owner.identity_history().unwrap().clone();
        Self { owner, initial }
    }

    fn contact(&self) -> VerifiedContact {
        verified(&self.owner)
    }

    fn request<'a>(
        &self,
        candidate: &'a CanonicalIdentityHistoryV2,
        expected: Option<&'a CanonicalIdentityHistoryV2>,
    ) -> OwnedContactPinRequestV1<'a> {
        checked(OwnedContactPinRequestV1::new(
            self.contact(),
            candidate,
            expected,
        ))
    }

    fn extension(&self) -> CanonicalIdentityHistoryV2 {
        let added = portable_owner();
        let added_held = added.unlocked.as_ref().unwrap();
        let credential = added_held
            .history
            .current_manifest()
            .manifest()
            .device(added_held.roles.device)
            .unwrap()
            .credential()
            .clone();
        let held = self.owner.unlocked.as_ref().unwrap();
        let manifest = self.initial.current_manifest().manifest();
        let unsigned = DeviceTransitionV3::from_signed_parts(
            manifest.identity_root(),
            manifest.generation().checked_add(1).unwrap(),
            manifest.manifest_hash(),
            held.roles.device,
            TransitionAction::Enroll(Box::new(credential)),
            [0; 64],
            [0; 64],
        );
        let recovery = held
            .roles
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
        let author = held
            .roles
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
            author,
        );
        checked(encode_identity_history_v2(
            &checked(DeviceBoundManifestV1::from_genesis(
                self.initial.genesis_manifest(),
            )),
            &[signed],
        ))
    }
}

struct Fixture {
    config: NativeRepositoryConfig,
    id: u8,
    history: CanonicalIdentityHistoryV2,
    device: DeviceId,
    own_contact: VerifiedContact,
}

impl Fixture {
    async fn new(root: &Path, id: u8, kind: Kind) -> Self {
        match kind {
            Kind::First => {
                let config = configuration(root, id);
                let mut owner = NativeFirstDeviceSessionV1::locked();
                checked(owner.create(config.clone()).await);
                let history = checked(owner.identity_history().await);
                let device = owner.roles.local_device().unwrap();
                let own_contact = verified(&owner.roles);
                owner.lock();
                assert_cleared(&owner);
                released(id).await;
                Self {
                    config,
                    id,
                    history,
                    device,
                    own_contact,
                }
            }
            Kind::Recovered => {
                let (config, history, device, _) =
                    Box::pin(recovered_native_fixture(root, id)).await;
                // The original first-device source legitimately owns the root
                // signing role. No recovered role or private format is widened.
                let mut source = NativeFirstDeviceSessionV1::locked();
                checked(source.unlock(configuration(root, id)).await);
                let own_contact = verified(&source.roles);
                same_history(
                    Some(&checked(source.identity_history().await)),
                    Some(&history),
                );
                source.lock();
                assert_cleared(&source);
                released(id).await;
                Self {
                    config,
                    id: id.checked_add(1).unwrap(),
                    history,
                    device,
                    own_contact,
                }
            }
        }
    }

    async fn stored(&self) -> Stored {
        released(self.id).await;
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        checked(repository.verify_secure_state(repository.anchor()).await);
        let result = Stored {
            bytes: snapshot(&repository),
            anchor: repository.anchor().as_store_anchor(),
        };
        drop(repository);
        released(self.id).await;
        result
    }
}

struct Stored {
    bytes: Vec<u8>,
    anchor: StoreAnchor,
}

fn unchanged(before: &Stored, after: &Stored) {
    assert!(
        before.bytes == after.bytes,
        "native contact snapshot changed unexpectedly"
    );
    assert_eq!(before.anchor, after.anchor);
}

fn advanced_once(before: &Stored, after: &Stored) {
    let changed = before.bytes != after.bytes;
    assert!(changed, "native contact commit did not change its snapshot");
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get().checked_add(1).unwrap()
    );
}

fn same_history(
    actual: Option<&CanonicalIdentityHistoryV2>,
    expected: Option<&CanonicalIdentityHistoryV2>,
) {
    let same = actual == expected;
    assert!(same, "native contact authenticated history mismatch");
}

#[test]
fn portable_native_contact_fixture_has_genuine_signed_extensions() {
    let peer = Peer::new();
    let extension = peer.extension();
    let fork = peer.extension();
    assert_eq!(extension.transitions().len(), 1);
    let same_genesis = extension.genesis_manifest() == peer.initial.genesis_manifest();
    assert!(same_genesis, "contact fixture genesis mismatch");
    let different_branch = extension != fork;
    assert!(
        different_branch,
        "contact fixture branches unexpectedly coincide"
    );
    let _request = peer.request(&extension, Some(&peer.initial));
    assert!(OwnedContactPinRequestV1::new(peer.contact(), &fork, Some(&extension)).is_err());
}

async fn roundtrip_case(root: &Path, id: u8, kind: Kind) {
    let peer = Peer::new();
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let before = fixture.stored().await;
    let mut locked = Owner::locked(kind);
    assert_unavailable(kind, locked.read(peer.contact()).await);
    assert_unavailable(kind, locked.pin(&peer.request(&peer.initial, None)).await);
    locked.assert_locked();
    unchanged(&before, &fixture.stored().await);

    comparison_read(&fixture, &peer, &peer.initial, None, kind, &before).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    owner.assert_projection(&fixture).await;
    assert!(checked(owner.read(peer.contact()).await).is_none());
    let first = checked(owner.pin(&peer.request(&peer.initial, None)).await);
    let commit = first.contract_commit().expect("new pin must commit");
    same_history(
        checked(owner.read(peer.contact()).await).as_ref(),
        Some(&peer.initial),
    );
    owner.lock();
    let pinned = fixture.stored().await;
    advanced_once(&before, &pinned);
    assert_eq!(commit.anchor(), pinned.anchor);

    let mut owner = Owner::open(kind, &fixture.config).await;
    same_history(
        checked(owner.read(peer.contact()).await).as_ref(),
        Some(&peer.initial),
    );
    assert!(
        checked(owner.pin(&peer.request(&peer.initial, None)).await)
            .contract_commit()
            .is_none()
    );
    owner.lock();
    unchanged(&pinned, &fixture.stored().await);

    let extension = peer.extension();
    let prior = Some(&peer.initial);
    comparison_read(&fixture, &peer, &extension, prior, kind, &pinned).await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    let updated = checked(
        owner
            .pin(&peer.request(&extension, Some(&peer.initial)))
            .await,
    );
    let update_commit = updated
        .contract_commit()
        .expect("strict extension must commit");
    owner.assert_projection(&fixture).await;
    owner.lock();
    let extended = fixture.stored().await;
    advanced_once(&pinned, &extended);
    assert_eq!(update_commit.anchor(), extended.anchor);

    let mut owner = Owner::open(kind, &fixture.config).await;
    same_history(
        checked(owner.read(peer.contact()).await).as_ref(),
        Some(&extension),
    );
    // Reconcile the old valid expected prefix, including after native restart.
    assert!(
        checked(
            owner
                .pin(&peer.request(&extension, Some(&peer.initial)))
                .await
        )
        .contract_commit()
        .is_none()
    );
    owner.lock();
    unchanged(&extended, &fixture.stored().await);

    // Signed stale history and a separately valid same-generation branch are
    // denied; each uses a fresh owner and is followed by unchanged-state proof.
    for candidate in [&peer.initial, &peer.extension()] {
        let mut owner = Owner::open(kind, &fixture.config).await;
        assert_fenced(kind, owner.pin(&peer.request(candidate, None)).await);
        owner.assert_fenced();
        owner.assert_sticky(&fixture.config).await;
        unchanged(&extended, &fixture.stored().await);
    }

    let own_request = checked(OwnedContactPinRequestV1::new(
        fixture.own_contact,
        &fixture.history,
        None,
    ));
    let mut owner = Owner::open(kind, &fixture.config).await;
    assert_fenced(kind, owner.pin(&own_request).await);
    owner.assert_fenced();
    unchanged(&extended, &fixture.stored().await);
    let mut owner = Owner::open(kind, &fixture.config).await;
    assert_fenced(kind, owner.read(fixture.own_contact).await);
    owner.assert_fenced();
    unchanged(&extended, &fixture.stored().await);
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    same_history(
        checked(fresh.read(peer.contact()).await).as_ref(),
        Some(&extension),
    );
    fresh.lock();
    unchanged(&extended, &fixture.stored().await);
    comparison_after_update(&fixture, &peer, &extension, kind, &extended).await;
}

async fn comparison_read(
    fixture: &Fixture,
    peer: &Peer,
    history: &CanonicalIdentityHistoryV2,
    previous: Option<&CanonicalIdentityHistoryV2>,
    kind: Kind,
    before: &Stored,
) {
    let mut locked = Owner::locked(kind);
    assert_unavailable(
        kind,
        locked.compare(peer.comparison_candidate(history)).await,
    );
    locked.assert_locked();
    let mut owner = Owner::open(kind, &fixture.config).await;
    let comparison = checked(owner.compare(peer.comparison_candidate(history)).await);
    assert!(
        comparison.local_identity()
            == fixture
                .history
                .current_manifest()
                .manifest()
                .identity_root(),
        "comparison local identity mismatch"
    );
    same_history(comparison.previous_history(), previous);
    same_history(Some(comparison.candidate().history()), Some(history));
    owner.lock();
    unchanged(before, &fixture.stored().await);
}

async fn comparison_after_update(
    fixture: &Fixture,
    peer: &Peer,
    extension: &CanonicalIdentityHistoryV2,
    kind: Kind,
    extended: &Stored,
) {
    // New comparison checks preserve all preceding pin/retry assertions.
    for candidate in [&peer.initial, &peer.extension()] {
        let mut owner = Owner::open(kind, &fixture.config).await;
        assert_fenced(
            kind,
            owner.compare(peer.comparison_candidate(candidate)).await,
        );
        owner.assert_fenced();
        unchanged(extended, &fixture.stored().await);
    }
    let local = LocalSet::new();
    let (controller, observer) = Controller::new(&local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    local
        .run_until(async {
            controller.unlock(&fixture.config).await;
            let comparison = checked(
                controller
                    .compare(peer.comparison_candidate(extension))
                    .await,
            );
            same_history(comparison.previous_history(), Some(extension));
            same_history(Some(comparison.candidate().history()), Some(extension));
            controller.shutdown().await;
        })
        .await;
    unchanged(extended, &fixture.stored().await);
}

// Each original roundtrip fixture also checks the two exact comparison read
// cuts. No fresh profile, writer bypass, pin transaction or timeout relaxation.
async fn comparison_cancellation_cuts(root: &Path, id: u8, kind: Kind) {
    let config = configuration(
        root,
        if matches!(kind, Kind::Recovered) {
            id + 1
        } else {
            id
        },
    );
    let peer = Peer::new();
    for point in [Point::ContactReadBegun, Point::ContactReadChecked] {
        let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
        checked(repository.verify_secure_state(repository.anchor()).await);
        let before = snapshot(&repository);
        let anchor = repository.anchor();
        drop(repository);
        let actual_id = if matches!(kind, Kind::Recovered) {
            id + 1
        } else {
            id
        };
        released(actual_id).await;
        let mut owner = Owner::open(kind, &config).await;
        cancel_at(
            point,
            owner.compare(peer.comparison_candidate(&peer.initial)),
        )
        .await;
        owner.assert_fenced();
        released(actual_id).await;
        assert_fenced(
            kind,
            owner
                .compare(peer.comparison_candidate(&peer.initial))
                .await,
        );
        owner.assert_sticky(&config).await;
        let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
        checked(repository.verify_secure_state(repository.anchor()).await);
        assert!(
            before == snapshot(&repository),
            "comparison cancellation changed storage"
        );
        assert_eq!(repository.anchor(), anchor);
        drop(repository);
        released(actual_id).await;
        let mut fresh = Owner::open(kind, &config).await;
        assert!(
            checked(
                fresh
                    .compare(peer.comparison_candidate(&peer.initial))
                    .await
            )
            .previous_history()
            .is_none()
        );
        fresh.lock();
        released(actual_id).await;
    }
}

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = recovery_faults::arm(point);
    let mut operation = Box::pin(operation);
    checked(timeout(BOUND, async {
        tokio::select! { biased;
            result = reached => checked(result),
            _ = &mut operation => panic!("native contact operation missed its fixed cancellation cut"),
        }
    }).await);
    drop(operation);
    drop(guard);
}

async fn cancellation_case(
    root: &Path,
    id: u8,
    kind: Kind,
    point: Point,
    reading: bool,
    committed: bool,
) {
    let peer = Peer::new();
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    if reading {
        let mut seed = Owner::open(kind, &fixture.config).await;
        assert!(
            checked(seed.pin(&peer.request(&peer.initial, None)).await)
                .contract_commit()
                .is_some()
        );
        seed.lock();
    }
    let before = fixture.stored().await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    if reading {
        cancel_at(point, owner.read(peer.contact())).await;
    } else {
        cancel_at(point, owner.pin(&peer.request(&peer.initial, None))).await;
    }
    owner.assert_fenced();
    released(fixture.id).await;
    assert_fenced(kind, owner.read(peer.contact()).await);
    assert_fenced(kind, owner.pin(&peer.request(&peer.initial, None)).await);
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored().await;
    if committed {
        advanced_once(&before, &interrupted);
    } else {
        unchanged(&before, &interrupted);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    let retained = checked(fresh.read(peer.contact()).await);
    if reading || committed {
        same_history(retained.as_ref(), Some(&peer.initial));
    } else {
        assert!(retained.is_none());
    }
    let result = checked(fresh.pin(&peer.request(&peer.initial, None)).await);
    assert_eq!(result.contract_commit().is_none(), reading || committed);
    same_history(
        checked(fresh.read(peer.contact()).await).as_ref(),
        Some(&peer.initial),
    );
    fresh.lock();
    let after = fixture.stored().await;
    if reading || committed {
        unchanged(&interrupted, &after);
    } else {
        advanced_once(&before, &after);
    }
}

enum Controller {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}

impl Controller {
    async fn compare(
        &self,
        candidate: crate::integration_evidence::ClientContactCandidateV1,
    ) -> Result<crate::integration_evidence::ClientContactComparisonV1, NativeLifecycleErrorV1>
    {
        let direction = wobbegong_secure_identity::InviteDirectionV1::Offer;
        match self {
            Self::First(owner) => {
                owner
                    .prepare_client_contact_comparison_v1(candidate, direction, 800)
                    .await
            }
            Self::Recovered(owner) => {
                owner
                    .prepare_client_contact_comparison_v1(candidate, direction, 800)
                    .await
            }
        }
    }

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

    async fn pin(
        &self,
        request: &OwnedContactPinRequestV1<'_>,
    ) -> Result<OwnedContactPinOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.pin_contact_history_v2(request).await,
            Self::Recovered(owner) => owner.pin_contact_history_v2(request).await,
        }
    }

    async fn read(
        &self,
        contact: VerifiedContact,
    ) -> Result<Option<CanonicalIdentityHistoryV2>, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.pinned_contact_history_v2(contact).await,
            Self::Recovered(owner) => owner.pinned_contact_history_v2(contact).await,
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

#[tokio::test(flavor = "current_thread")]
async fn portable_native_contact_locked_owner_and_queue_never_implicitly_unlock() {
    let peer = Peer::new();
    let request = peer.request(&peer.initial, None);
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_unavailable(kind, owner.read(peer.contact()).await);
        assert_unavailable(kind, owner.pin(&request).await);
        owner.assert_locked();
    }
    let local = LocalSet::new();
    checked(
        timeout(
            BOUND,
            local.run_until(async {
                for kind in [Kind::First, Kind::Recovered] {
                    let (owner, observer) = Controller::new(&local, kind);
                    assert!(matches!(
                        owner.read(peer.contact()).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    assert!(matches!(
                        owner.pin(&request).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    owner.assert_locked();
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_unavailable(kind, owner.read(peer.contact()).await);
                    assert_unavailable(kind, owner.pin(&request).await);
                    owner.assert_locked();
                    owner.shutdown().await;
                }
            }),
        )
        .await,
    );
}

async fn publication_case(root: &Path, id: u8, kind: Kind, reading: bool, local: &LocalSet) {
    let peer = Peer::new();
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    if reading {
        let mut seed = Owner::open(kind, &fixture.config).await;
        assert!(
            checked(seed.pin(&peer.request(&peer.initial, None)).await)
                .contract_commit()
                .is_some()
        );
        seed.lock();
    }
    let before = fixture.stored().await;
    let (owner, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.config).await;
    let (guard, reached) = if reading {
        recovery_faults::revoke_checked_contact_read(observer.clone())
    } else {
        recovery_faults::revoke_checked_contact_pin(observer.clone())
    };
    if reading {
        assert!(matches!(
            owner.read(peer.contact()).await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
    } else {
        assert!(matches!(
            owner.pin(&peer.request(&peer.initial, None)).await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
    }
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    // Prove writer release before shutdown; shutdown cannot supply that proof.
    released(fixture.id).await;
    owner.assert_locked();
    // Manual revocation leaves observation Active. Admission reaches the
    // explicitly locked owner, which must not restore roles implicitly.
    assert_unavailable(kind, owner.read(peer.contact()).await);
    assert_unavailable(kind, owner.pin(&peer.request(&peer.initial, None)).await);
    owner.assert_locked();
    observer.observe(NativeLifecycleObservationV1::SessionLocked);
    tokio::task::yield_now().await;
    assert!(matches!(
        owner.read(peer.contact()).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    assert!(matches!(
        owner.pin(&peer.request(&peer.initial, None)).await,
        Err(NativeLifecycleErrorV1::NotReady)
    ));
    owner.assert_locked();
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_unavailable(kind, owner.read(peer.contact()).await);
    owner.assert_locked();
    // A later explicit unlock, not an Active observation, restores the same
    // controller's ability to publish authenticated state and exact retries.
    owner.unlock(&fixture.config).await;
    same_history(
        checked(owner.read(peer.contact()).await).as_ref(),
        Some(&peer.initial),
    );
    assert!(
        checked(owner.pin(&peer.request(&peer.initial, None)).await)
            .contract_commit()
            .is_none()
    );
    owner.shutdown().await;
    let retained = fixture.stored().await;
    if reading {
        unchanged(&before, &retained);
    } else {
        advanced_once(&before, &retained);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    same_history(
        checked(fresh.read(peer.contact()).await).as_ref(),
        Some(&peer.initial),
    );
    assert!(
        checked(fresh.pin(&peer.request(&peer.initial, None)).await)
            .contract_commit()
            .is_none()
    );
    fresh.lock();
    unchanged(&retained, &fixture.stored().await);
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_contact_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 150), (Kind::Recovered, 153)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(comparison_cancellation_cuts(&root, id, kind)),
            )
            .await,
        );
    }
    complete(&root, ROUNDTRIP, b"native-owned-contact-roundtrip-v1:2\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_contact_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCELLATION) else {
        return;
    };
    let mut completed = 0;
    for (kind, id, point, reading, committed) in [
        (Kind::First, 160, Point::ContactPinBegun, false, false),
        (Kind::First, 163, Point::ContactPinPrepared, false, false),
        (Kind::First, 166, Point::ContactPinCommitted, false, true),
        (Kind::First, 169, Point::ContactPinChecked, false, true),
        (Kind::Recovered, 172, Point::ContactPinBegun, false, false),
        (
            Kind::Recovered,
            175,
            Point::ContactPinPrepared,
            false,
            false,
        ),
        (
            Kind::Recovered,
            178,
            Point::ContactPinCommitted,
            false,
            true,
        ),
        (Kind::Recovered, 181, Point::ContactPinChecked, false, true),
        (Kind::First, 184, Point::ContactReadBegun, true, false),
        (Kind::First, 187, Point::ContactReadChecked, true, false),
        (Kind::Recovered, 190, Point::ContactReadBegun, true, false),
        (Kind::Recovered, 193, Point::ContactReadChecked, true, false),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                Box::pin(cancellation_case(
                    &root, id, kind, point, reading, committed,
                )),
            )
            .await,
        );
        completed += 1;
    }
    assert_eq!(completed, 12);
    complete(
        &root,
        CANCELLATION,
        b"native-owned-contact-cancellation-v1:12\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_contact_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    let mut completed = 0;
    for (kind, id, reading) in [
        (Kind::First, 200, false),
        (Kind::Recovered, 203, false),
        (Kind::First, 206, true),
        (Kind::Recovered, 209, true),
    ] {
        checked(
            timeout(
                CASE_BOUND,
                local.run_until(Box::pin(publication_case(&root, id, kind, reading, &local))),
            )
            .await,
        );
        completed += 1;
    }
    assert_eq!(completed, 4);
    complete(
        &root,
        PUBLICATION,
        b"native-owned-contact-publication-v1:4\n",
    );
}
