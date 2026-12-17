//! Genuine native prekey-owner fixtures; no production publication or receiving.
//! Live bodies require the parent's exact dual opt-ins and disposable private root.

use super::*;
use crate::ExpiryBucket;
use crate::integration_evidence::recovery_delete::device_secrets_aad;
use crate::integration_evidence::recovery_faults::{self, Point};
use crate::integration_evidence::{
    NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1, OlmOneTimePrekeyBundleV1,
    OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1, OwnedPrekeyIssueRequestV1,
    RecoveredDeviceError, aead_open, olm_one_time_prekey_authorization_statement,
    owned_dm::OwnedSender, owned_prekeys,
};
use ed25519_dalek::SigningKey;
use std::future::Future;
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, AccountPickle, OlmMessage, SessionConfig, SessionCreationError},
};
use wobbegong_secure_repository::{
    IdentityHistoryStateRecord, IdentityStateRecord, LocalOlmAccountRecord,
    RepositoryContractModel, StoreAnchor,
};
use zeroize::Zeroizing;

const ROUNDTRIP: &str = "native-owned-prekey-roundtrip.ready";
const CANCELLATION: &str = "native-owned-prekey-cancellation.ready";
const PUBLICATION: &str = "native-owned-prekey-publication.ready";
const CONTROL: &[u8] = b"public native persisted prekey decryption control";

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
    fn locked(kind: Kind) -> Self {
        match kind {
            Kind::First => Self::First(Box::new(NativeFirstDeviceSessionV1::locked())),
            Kind::Recovered => Self::Recovered(Box::new(NativeRecoveredDeviceSessionV1::locked())),
        }
    }

    async fn open(kind: Kind, config: &NativeRepositoryConfig) -> Self {
        let mut result = Self::locked(kind);
        match &mut result {
            Self::First(owner) => checked(owner.unlock(config.clone()).await),
            Self::Recovered(owner) => checked(owner.unlock(config.clone()).await),
        }
        result
    }

    async fn issue(
        &mut self,
        request: &OwnedPrekeyIssueRequestV1,
    ) -> Result<OwnedPrekeyIssueOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => Box::pin(owner.issue_prekeys_v1(request))
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => Box::pin(owner.issue_prekeys_v1(request))
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    async fn inventory(&mut self) -> Result<OwnedPrekeyInventoryV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => Box::pin(owner.prekey_inventory_v1())
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => Box::pin(owner.prekey_inventory_v1())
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
                let same = checked(owner.identity_history().await) == fixture.history;
                assert!(same, "native prekey owner history changed");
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

fn request(sequence: u64, generation: u64, count: usize) -> OwnedPrekeyIssueRequestV1 {
    checked(OwnedPrekeyIssueRequestV1::new(
        sequence,
        generation,
        count,
        checked(ExpiryBucket::new(1_000)),
        checked(ExpiryBucket::new(500)),
    ))
}

fn assert_inventory(inventory: OwnedPrekeyInventoryV1, sequence: u64, outstanding: usize) {
    assert_eq!(inventory.last_sequence(), sequence);
    assert_eq!(inventory.outstanding(), outstanding);
    assert_eq!(inventory.remaining_capacity(), 50 - outstanding);
}

fn same_bundles(left: &[OlmOneTimePrekeyBundleV1], right: &[OlmOneTimePrekeyBundleV1]) {
    let same = left == right;
    assert!(
        same,
        "native prekey retry changed its exact signed public batch"
    );
}

struct Fixture {
    config: NativeRepositoryConfig,
    id: u8,
    history: CanonicalIdentityHistoryV2,
    device: DeviceId,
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
        }
    }

    fn request(&self, sequence: u64, count: usize) -> OwnedPrekeyIssueRequestV1 {
        request(
            sequence,
            self.history.current_manifest().manifest().generation(),
            count,
        )
    }

    async fn stored(&self) -> Stored {
        released(self.id).await;
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        checked(repository.verify_secure_state(repository.anchor()).await);
        let model = checked(repository.contract_model());
        let stored = Stored {
            bytes: snapshot(&repository),
            anchor: repository.anchor().as_store_anchor(),
            account: model.local_olm_account().cloned(),
            bootstrap: model.identity_state().unwrap().clone(),
            history: model.identity_history_state().unwrap().clone(),
        };
        drop(repository);
        released(self.id).await;
        stored
    }

    fn validate_batch(&self, bundles: &[OlmOneTimePrekeyBundleV1], count: usize) {
        assert_eq!(bundles.len(), count);
        let manifest = self.history.current_manifest().manifest();
        for bundle in bundles {
            assert_eq!(bundle.recipient_identity, manifest.identity_root());
            assert_eq!(bundle.recipient_device, self.device);
            assert_eq!(bundle.manifest_generation, manifest.generation());
            assert_eq!(bundle.manifest_hash, manifest.manifest_hash());
            assert_eq!(bundle.expiry, checked(ExpiryBucket::new(1_000)));
            let statement = checked(olm_one_time_prekey_authorization_statement(
                bundle.recipient_identity,
                bundle.recipient_device,
                bundle.manifest_generation,
                bundle.manifest_hash,
                bundle.olm_identity_key,
                bundle.one_time_key,
                bundle.expiry,
            ));
            checked(verify_device_authorization(
                manifest,
                self.device,
                &statement,
                bundle.authorization_signature,
            ));
        }
        assert!(
            bundles
                .windows(2)
                .all(|pair| pair[0].one_time_key < pair[1].one_time_key)
        );
    }

    async fn prove_persisted_private_keys(&self, kind: Kind, bundles: &[OlmOneTimePrekeyBundleV1]) {
        let before = self.stored().await;
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        let expected = repository.anchor();
        // Test-only inspection, entirely within scoped native wrapping-key
        // custody. No account, private key, or plaintext leaves this closure.
        checked(
            repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys = checked(EvidenceStorageKeys::new(
                        native_keys[0],
                        native_keys[1],
                        native_keys[2],
                    ));
                    let mut receiver = match kind {
                        Kind::First => {
                            checked(restore_roles(model, expected.as_store_anchor(), &keys))
                                .roles
                                .olm
                        }
                        Kind::Recovered => recovered_control_account(model, &keys, self),
                    };
                    prove_foreign_sender_decryption(&mut receiver, bundles);
                })
                .await,
        );
        drop(repository);
        released(self.id).await;
        unchanged(&before, &self.stored().await);
    }
}

// Exact existing WBGKEY03 fixture format, not an application decoder or key getter.
// Called only inside the native wrapping-key closure above.
fn recovered_control_account(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    fixture: &Fixture,
) -> Account {
    let state = model.identity_state().unwrap();
    let plaintext = Zeroizing::new(checked(aead_open(
        keys.ratchet,
        state.sealed_device_secrets().as_bytes(),
        &device_secrets_aad(
            state.identity_commitment(),
            state.local_device_commitment(),
            state.manifest_generation(),
            state.manifest_digest(),
            state.predecessor_digest(),
        ),
    )));
    assert!(
        (268..=16_384).contains(&plaintext.len()),
        "native recovered fixture private frame bound"
    );
    assert!(
        plaintext[..8].eq(b"WBGKEY03"),
        "native recovered fixture private frame version"
    );
    let same_device = plaintext[8..40] == fixture.device.to_bytes();
    assert!(same_device, "native recovered fixture device mismatch");
    let seed = Zeroizing::new(checked(<[u8; 32]>::try_from(&plaintext[40..72])));
    assert!(
        *seed != [0; 32],
        "native recovered fixture authorization missing"
    );
    let authorization = SigningKey::from_bytes(&seed);
    let length = checked(usize::try_from(u32::from_be_bytes(checked(
        plaintext[72..76].try_into(),
    ))));
    let end = 76_usize.checked_add(length).unwrap();
    assert_eq!(end.checked_add(192), Some(plaintext.len()));
    let encrypted = checked(std::str::from_utf8(&plaintext[76..end]));
    let bootstrap = Account::from_pickle(checked(AccountPickle::from_encrypted(
        encrypted,
        keys.pickle,
    )));
    let history = checked(open_identity_history_record_v2(model, keys));
    let same = history == fixture.history;
    assert!(same, "native recovered fixture history mismatch");
    checked(owned_prekeys::restored_account(
        model,
        keys,
        &OwnedSender {
            account: &bootstrap,
            authorization: &authorization,
            history: &history,
            device: fixture.device,
        },
    ))
    .unwrap()
}

fn prove_foreign_sender_decryption(receiver: &mut Account, bundles: &[OlmOneTimePrekeyBundleV1]) {
    assert_eq!(receiver.stored_one_time_key_count(), bundles.len());
    let sender = Account::new();
    for bundle in bundles {
        let mut session = checked(sender.create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
            Curve25519PublicKey::from_bytes(bundle.one_time_key),
        ));
        let Ok(OlmMessage::PreKey(message)) = session.encrypt(CONTROL) else {
            panic!("native prekey fixture expected initial message");
        };
        let before = receiver.stored_one_time_key_count();
        let result = checked(receiver.create_inbound_session(
            SessionConfig::version_1(),
            sender.curve25519_key(),
            &message,
        ));
        let plaintext = Zeroizing::new(result.plaintext);
        let same = plaintext.as_slice() == CONTROL;
        assert!(
            same,
            "persisted prekey did not decrypt the fixed foreign message"
        );
        assert_eq!(
            receiver.stored_one_time_key_count(),
            before.checked_sub(1).unwrap()
        );
        assert!(matches!(
            receiver.create_inbound_session(
                SessionConfig::version_1(),
                sender.curve25519_key(),
                &message,
            ),
            Err(SessionCreationError::MissingOneTimeKey(key))
                if key.to_bytes() == bundle.one_time_key
        ));
    }
    assert_eq!(receiver.stored_one_time_key_count(), 0);
}

struct Stored {
    bytes: Vec<u8>,
    anchor: StoreAnchor,
    account: Option<LocalOlmAccountRecord>,
    bootstrap: IdentityStateRecord,
    history: IdentityHistoryStateRecord,
}

fn unchanged(before: &Stored, after: &Stored) {
    let same = before.bytes == after.bytes;
    assert!(same, "native prekey snapshot changed unexpectedly");
    assert_eq!(before.anchor, after.anchor);
    assert_eq!(before.account, after.account);
    assert_eq!(before.bootstrap, after.bootstrap);
    assert_eq!(before.history, after.history);
}

fn advanced_once(before: &Stored, after: &Stored) {
    let changed = before.bytes != after.bytes;
    assert!(changed, "native prekey write did not change its snapshot");
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get().checked_add(1).unwrap()
    );
    let prior = before
        .account
        .as_ref()
        .map_or(0, LocalOlmAccountRecord::revision);
    assert_eq!(
        after.account.as_ref().unwrap().revision(),
        prior.checked_add(1).unwrap()
    );
    assert_eq!(before.bootstrap, after.bootstrap);
    assert_eq!(before.history, after.history);
}

async fn roundtrip_case(root: &Path, id: u8, kind: Kind) {
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let before = fixture.stored().await;
    assert!(before.account.is_none());
    let req = fixture.request(1, 3);
    let mut locked = Owner::locked(kind);
    assert_unavailable(kind, locked.issue(&req).await);
    assert_unavailable(kind, locked.inventory().await);
    locked.assert_locked();
    unchanged(&before, &fixture.stored().await);
    let mut owner = Owner::open(kind, &fixture.config).await;
    owner.assert_projection(&fixture).await;
    assert_inventory(checked(owner.inventory().await), 0, 0);
    let first = checked(owner.issue(&req).await);
    fixture.validate_batch(first.bundles(), 3);
    let first_commit = first
        .contract_commit()
        .expect("first prekey batch must commit");
    assert_inventory(checked(owner.inventory().await), 1, 3);
    owner.lock();
    let issued = fixture.stored().await;
    advanced_once(&before, &issued);
    assert_eq!(first_commit.anchor(), issued.anchor);
    let mut fresh = Owner::open(kind, &fixture.config).await;
    assert_inventory(checked(fresh.inventory().await), 1, 3);
    let repeated = checked(fresh.issue(&req).await);
    assert!(repeated.contract_commit().is_none());
    same_bundles(repeated.bundles(), first.bundles());
    fresh.lock();
    unchanged(&issued, &fixture.stored().await);
    fixture
        .prove_persisted_private_keys(kind, first.bundles())
        .await;
    let mut fresh = Owner::open(kind, &fixture.config).await;
    let next_req = fixture.request(2, 2);
    let second = checked(fresh.issue(&next_req).await);
    fixture.validate_batch(second.bundles(), 2);
    assert!(
        second
            .bundles()
            .iter()
            .all(|bundle| !first.bundles().contains(bundle))
    );
    assert!(second.contract_commit().is_some());
    assert_inventory(checked(fresh.inventory().await), 2, 5);
    fresh.lock();
    let updated = fixture.stored().await;
    advanced_once(&issued, &updated);
    let mut all = first.bundles().to_vec();
    all.extend_from_slice(second.bundles());
    fixture.prove_persisted_private_keys(kind, &all).await;
    assert_invalid_requests_leave_latest(&fixture, kind, &updated, &second).await;
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    assert_inventory(checked(fresh.inventory().await), 2, 5);
    let repeated = checked(fresh.issue(&next_req).await);
    assert!(repeated.contract_commit().is_none());
    same_bundles(repeated.bundles(), second.bundles());
    fresh.lock();
    unchanged(&updated, &fixture.stored().await);
}

async fn assert_invalid_requests_leave_latest(
    fixture: &Fixture,
    kind: Kind,
    before: &Stored,
    latest: &OwnedPrekeyIssueOutcomeV1,
) {
    let generation = fixture.history.current_manifest().manifest().generation();
    for invalid in [
        fixture.request(1, 3),
        fixture.request(4, 2),
        fixture.request(2, 1),
        request(2, generation.checked_add(1).unwrap(), 2),
    ] {
        let mut owner = Owner::open(kind, &fixture.config).await;
        assert_fenced(kind, owner.issue(&invalid).await);
        owner.assert_fenced();
        assert_fenced(kind, owner.inventory().await);
        owner.assert_sticky(&fixture.config).await;
        unchanged(before, &fixture.stored().await);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    let retry = checked(fresh.issue(&fixture.request(2, 2)).await);
    assert!(retry.contract_commit().is_none());
    same_bundles(retry.bundles(), latest.bundles());
    fresh.lock();
    unchanged(before, &fixture.stored().await);
}

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = recovery_faults::arm(point);
    let mut operation = Box::pin(operation);
    checked(timeout(BOUND, async {
        tokio::select! { biased;
            result = reached => checked(result),
            _ = &mut operation => panic!("native prekey operation missed its fixed cancellation cut"),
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
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let req = fixture.request(1, 3);
    let original = if reading {
        let mut seed = Owner::open(kind, &fixture.config).await;
        let result = checked(seed.issue(&req).await);
        assert!(result.contract_commit().is_some());
        seed.lock();
        Some(result)
    } else {
        None
    };
    let before = fixture.stored().await;
    let mut owner = Owner::open(kind, &fixture.config).await;
    if reading {
        cancel_at(point, owner.inventory()).await;
    } else {
        cancel_at(point, owner.issue(&req)).await;
    }
    owner.assert_fenced();
    released(fixture.id).await;
    assert_fenced(kind, owner.inventory().await);
    assert_fenced(kind, owner.issue(&req).await);
    owner.assert_sticky(&fixture.config).await;
    let interrupted = fixture.stored().await;
    if committed {
        advanced_once(&before, &interrupted);
    } else {
        unchanged(&before, &interrupted);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    let retained = reading || committed;
    assert_inventory(
        checked(fresh.inventory().await),
        u64::from(retained),
        if retained { 3 } else { 0 },
    );
    let result = checked(fresh.issue(&req).await);
    assert_eq!(result.contract_commit().is_none(), retained);
    fixture.validate_batch(result.bundles(), 3);
    if let Some(original) = original {
        same_bundles(original.bundles(), result.bundles());
    }
    assert_inventory(checked(fresh.inventory().await), 1, 3);
    fresh.lock();
    let after = fixture.stored().await;
    if retained {
        unchanged(&interrupted, &after);
    } else {
        advanced_once(&before, &after);
    }
    fixture
        .prove_persisted_private_keys(kind, result.bundles())
        .await;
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

    async fn issue(
        &self,
        request: &OwnedPrekeyIssueRequestV1,
    ) -> Result<OwnedPrekeyIssueOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.issue_prekeys_v1(request).await,
            Self::Recovered(owner) => owner.issue_prekeys_v1(request).await,
        }
    }

    async fn inventory(&self) -> Result<OwnedPrekeyInventoryV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.prekey_inventory_v1().await,
            Self::Recovered(owner) => owner.prekey_inventory_v1().await,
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
async fn portable_native_prekey_locked_owner_and_queue_never_implicitly_unlock() {
    let req = request(1, 1, 3);
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_unavailable(kind, owner.issue(&req).await);
        assert_unavailable(kind, owner.inventory().await);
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
                        owner.issue(&req).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    assert!(matches!(
                        owner.inventory().await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    owner.assert_locked();
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_unavailable(kind, owner.issue(&req).await);
                    assert_unavailable(kind, owner.inventory().await);
                    owner.assert_locked();
                    owner.shutdown().await;
                }
            }),
        )
        .await,
    );
}

async fn publication_case(root: &Path, id: u8, kind: Kind, reading: bool, local: &LocalSet) {
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let req = fixture.request(1, 3);
    let original = if reading {
        let mut seed = Owner::open(kind, &fixture.config).await;
        let outcome = checked(seed.issue(&req).await);
        assert!(outcome.contract_commit().is_some());
        seed.lock();
        Some(outcome)
    } else {
        None
    };
    let before = fixture.stored().await;
    let (owner, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    owner.unlock(&fixture.config).await;
    let (guard, reached) = if reading {
        recovery_faults::revoke_checked_prekey_read(observer.clone())
    } else {
        recovery_faults::revoke_checked_prekey_issue(observer.clone())
    };
    if reading {
        assert!(matches!(
            owner.inventory().await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
    } else {
        assert!(matches!(
            owner.issue(&req).await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
    }
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    // Writer release is checked before shutdown or explicit reauthentication.
    released(fixture.id).await;
    owner.assert_locked();
    // Manual revision revocation leaves the OS observation Active, admitting
    // requests to the locked role. This is Unavailable, not NotReady.
    assert_unavailable(kind, owner.issue(&req).await);
    assert_unavailable(kind, owner.inventory().await);
    for observation in [
        NativeLifecycleObservationV1::SessionLocked,
        NativeLifecycleObservationV1::Unknown,
    ] {
        observer.observe(observation);
        tokio::task::yield_now().await;
        assert!(matches!(
            owner.issue(&req).await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        assert!(matches!(
            owner.inventory().await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        owner.assert_locked();
    }
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_unavailable(kind, owner.inventory().await);
    owner.assert_locked();
    owner.unlock(&fixture.config).await;
    assert_inventory(checked(owner.inventory().await), 1, 3);
    let result = checked(owner.issue(&req).await);
    assert!(result.contract_commit().is_none());
    fixture.validate_batch(result.bundles(), 3);
    if let Some(original) = original {
        same_bundles(original.bundles(), result.bundles());
    }
    owner.shutdown().await;
    let retained = fixture.stored().await;
    if reading {
        unchanged(&before, &retained);
    } else {
        advanced_once(&before, &retained);
    }
    let mut fresh = Owner::open(kind, &fixture.config).await;
    fresh.assert_projection(&fixture).await;
    assert_inventory(checked(fresh.inventory().await), 1, 3);
    let repeated = checked(fresh.issue(&req).await);
    assert!(repeated.contract_commit().is_none());
    same_bundles(repeated.bundles(), result.bundles());
    fresh.lock();
    unchanged(&retained, &fixture.stored().await);
    fixture
        .prove_persisted_private_keys(kind, repeated.bundles())
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_prekey_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 211), (Kind::Recovered, 212)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
    }
    complete(&root, ROUNDTRIP, b"native-owned-prekey-roundtrip-v1:2\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_prekey_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCELLATION) else {
        return;
    };
    let mut completed = 0;
    for (kind, id, point, reading, committed) in [
        (Kind::First, 214, Point::PrekeyIssueBegun, false, false),
        (Kind::First, 215, Point::PrekeyIssuePrepared, false, false),
        (Kind::First, 216, Point::PrekeyIssueCommitted, false, true),
        (Kind::First, 217, Point::PrekeyIssueChecked, false, true),
        (Kind::Recovered, 218, Point::PrekeyIssueBegun, false, false),
        (
            Kind::Recovered,
            220,
            Point::PrekeyIssuePrepared,
            false,
            false,
        ),
        (
            Kind::Recovered,
            222,
            Point::PrekeyIssueCommitted,
            false,
            true,
        ),
        (Kind::Recovered, 224, Point::PrekeyIssueChecked, false, true),
        (Kind::First, 226, Point::PrekeyReadBegun, true, false),
        (Kind::First, 227, Point::PrekeyReadChecked, true, false),
        (Kind::Recovered, 228, Point::PrekeyReadBegun, true, false),
        (Kind::Recovered, 230, Point::PrekeyReadChecked, true, false),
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
        b"native-owned-prekey-cancellation-v1:12\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_prekey_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    let mut completed = 0;
    for (kind, id, reading) in [
        (Kind::First, 232, false),
        (Kind::Recovered, 233, false),
        (Kind::First, 235, true),
        (Kind::Recovered, 236, true),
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
        b"native-owned-prekey-publication-v1:4\n",
    );
}
