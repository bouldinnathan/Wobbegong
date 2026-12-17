//! Genuine native incoming fixtures; not carrier delivery or production evidence.
//! Live bodies require both parent opt-ins and its disposable private root.

#[path = "native_owned_receive_crash_tests.rs"]
mod crash_tests;

#[path = "native_owned_incoming_ack_tests.rs"]
mod ack_queue_tests;

#[path = "native_message_page_tests.rs"]
mod message_page_tests;

#[path = "native_projection_draft_tests.rs"]
mod projection_draft_tests;

// Report the fixture caller without formatting potentially sensitive error values.
#[track_caller]
fn checked<T, E>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => {
            drop(error);
            panic!("private native recovery fixture refused");
        }
    }
}

use super::*;
use crate::integration_evidence::recovery_delete::device_secrets_aad;
use crate::integration_evidence::recovery_faults::{self, Point};
use crate::integration_evidence::{
    DmTextDecodeLimits, NativeRecoveredDeviceError, NativeRecoveredLifecycleControllerV1,
    OlmOneTimePrekeyBundleV1, OwnedContactPinRequestV1, OwnedDmRequestV1, OwnedIncomingOutcomeV1,
    OwnedIncomingRequestV1, OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1,
    OwnedPrekeyIssueRequestV1, RecoveredDeviceError, aead_open, decode_canonical_dm_text_v1,
    owned_dm::OwnedSender, owned_prekeys,
};
use crate::{ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use ed25519_dalek::SigningKey;
use std::future::Future;
use vodozemac::{
    Curve25519PublicKey,
    olm::{Account, AccountPickle, OlmMessage, SessionConfig, SessionCreationError},
};
use wobbegong_carrier_api::{DurableOperationId, SealedSubmission};
use wobbegong_secure_repository::{
    IdentityHistoryStateRecord, IdentityStateRecord, IncomingCommitRecord, LocalOlmAccountRecord,
    RepositoryContractModel, StoreAnchor,
};
use zeroize::Zeroizing;

const ROUNDTRIP: &str = "native-owned-incoming-roundtrip.ready";
const CANCELLATION: &str = "native-owned-incoming-cancellation.ready";
const PUBLICATION: &str = "native-owned-incoming-publication.ready";
const BODY: &str = "public native owned incoming cryptographic fixture";
const NEXT_BODY: &str = "public native subsequent incoming fixture";
const CONTROL: &[u8] = b"public native incoming private-key control";

// A disjoint namespace: no parent recovery configuration/release helper is used.
fn incoming_handle_bytes(id: u16) -> [u8; 32] {
    let mut bytes = [0xa6; 32];
    let prefix = b"native-incoming-v1";
    bytes[..prefix.len()].copy_from_slice(prefix);
    let [high, low] = id.to_be_bytes();
    // Preserve every original u8 handle; extend injectively without truncation.
    bytes[30] ^= high;
    bytes[31] = low;
    bytes
}

fn incoming_route_bytes(id: u16) -> [u8; 32] {
    let [high, low] = id.to_be_bytes();
    let mut bytes = [low; 32];
    bytes[31] ^= high;
    bytes
}

fn config(root: &Path, id: u16) -> NativeRepositoryConfig {
    let path = root.join(format!("native-incoming-v1-{id}.db"));
    assert!(path.parent() == Some(root), "incoming fixture path refused");
    checked(NativeRepositoryConfig::new(
        path,
        checked(SecretStoreHandle::from_opaque_bytes(incoming_handle_bytes(
            id,
        ))),
        checked(RepositoryProfile::new(1, 1)),
    ))
}

async fn incoming_released(id: u16) {
    checked(
        timeout(BOUND, async {
            let connection = checked(zbus::Connection::session().await);
            let proxy = checked(zbus::fdo::DBusProxy::new(&connection).await);
            let mut name = String::from("org.wobbegong.Repository.h");
            for byte in incoming_handle_bytes(id) {
                checked(write!(name, "{byte:02x}"));
            }
            while checked(
                proxy
                    .name_has_owner(checked(name.as_str().try_into()))
                    .await,
            ) {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await,
    );
}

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

    async fn open(party: &Party) -> Self {
        let mut owner = Self::locked(party.kind);
        match &mut owner {
            Self::First(owner) => checked(owner.unlock(party.config.clone()).await),
            Self::Recovered(owner) => checked(owner.unlock(party.config.clone()).await),
        }
        owner
    }

    async fn receive(
        &mut self,
        request: &OwnedIncomingRequestV1<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => Box::pin(owner.receive_and_commit_dm_v1(request))
                .await
                .map_err(NativeLifecycleErrorV1::Session),
            Self::Recovered(owner) => Box::pin(owner.receive_and_commit_dm_v1(request))
                .await
                .map_err(NativeLifecycleErrorV1::RecoveredSession),
        }
    }

    async fn issue(&mut self, generation: u64, expiry: u64) -> OwnedPrekeyIssueOutcomeV1 {
        let request = checked(OwnedPrekeyIssueRequestV1::new(
            1,
            generation,
            1,
            checked(ExpiryBucket::new(expiry)),
            checked(ExpiryBucket::new(500)),
        ));
        match self {
            Self::First(owner) => checked(Box::pin(owner.issue_prekeys_v1(&request)).await),
            Self::Recovered(owner) => checked(Box::pin(owner.issue_prekeys_v1(&request)).await),
        }
    }

    async fn inventory(&mut self) -> OwnedPrekeyInventoryV1 {
        match self {
            Self::First(owner) => checked(Box::pin(owner.prekey_inventory_v1()).await),
            Self::Recovered(owner) => checked(Box::pin(owner.prekey_inventory_v1()).await),
        }
    }

    async fn pin(&mut self, party: &Party) {
        let request = checked(OwnedContactPinRequestV1::new(
            party.contact,
            &party.history,
            None,
        ));
        let result = match self {
            Self::First(owner) => checked(owner.pin_contact_history_v2(&request).await),
            Self::Recovered(owner) => checked(owner.pin_contact_history_v2(&request).await),
        };
        assert!(result.contract_commit().is_some());
    }

    fn lock(&mut self) {
        match self {
            Self::First(owner) => owner.lock(),
            Self::Recovered(owner) => owner.lock(),
        }
    }

    fn assert_cleared(&self, fenced: bool) {
        match self {
            Self::First(owner) => {
                assert_eq!(
                    owner.state(),
                    if fenced {
                        FirstDeviceUnlockStateV1::Fenced
                    } else {
                        FirstDeviceUnlockStateV1::Locked
                    }
                );
                assert_cleared(owner);
            }
            Self::Recovered(owner) => {
                assert_eq!(
                    owner.state(),
                    if fenced {
                        RecoveredDeviceUnlockStateV1::Fenced
                    } else {
                        RecoveredDeviceUnlockStateV1::Locked
                    }
                );
                assert!(owner.test_has_no_held_state());
            }
        }
    }

    async fn assert_sticky(&mut self, party: &Party) {
        self.lock();
        self.assert_cleared(true);
        match self {
            Self::First(owner) => assert!(matches!(
                owner.unlock(party.config.clone()).await,
                Err(NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced))
            )),
            Self::Recovered(owner) => assert!(matches!(
                owner.unlock(party.config.clone()).await,
                Err(NativeRecoveredDeviceError::Endpoint(
                    RecoveredDeviceError::Fenced
                ))
            )),
        }
        self.assert_cleared(true);
    }
}

fn assert_refused<T>(kind: Kind, result: Result<T, NativeLifecycleErrorV1>, fenced: bool) {
    let error = result.err();
    match kind {
        Kind::First => assert!(matches!(error,
            Some(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Endpoint(value)))
            if value == if fenced { FirstDeviceError::Fenced } else { FirstDeviceError::Unavailable })),
        Kind::Recovered => assert!(matches!(error,
            Some(NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Endpoint(value)))
            if value == if fenced { RecoveredDeviceError::Fenced } else { RecoveredDeviceError::Unavailable })),
    }
}

struct Party {
    kind: Kind,
    config: NativeRepositoryConfig,
    id: u16,
    history: CanonicalIdentityHistoryV2,
    device: DeviceId,
    contact: VerifiedContact,
}

impl Party {
    async fn first(root: &Path, id: u16) -> Self {
        let config = config(root, id);
        let mut owner = NativeFirstDeviceSessionV1::locked();
        checked(owner.create(config.clone()).await);
        ack_queue_tests::ack_first_setup_phase(root, id, 23);
        let party = Self {
            kind: Kind::First,
            config,
            id,
            history: checked(owner.identity_history().await),
            device: owner.roles.local_device().unwrap(),
            contact: verified(&owner.roles),
        };
        ack_queue_tests::ack_first_setup_phase(root, id, 24);
        owner.lock();
        assert_cleared(&owner);
        incoming_released(id).await;
        ack_queue_tests::ack_first_setup_phase(root, id, 25);
        party
    }

    fn route(&self) -> RecipientRoute {
        checked(RecipientRoute::from_parts(
            self.device,
            self.history
                .current_manifest()
                .manifest()
                .device(self.device)
                .unwrap()
                .credential()
                .keys()
                .route_prekey_x25519(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes(incoming_route_bytes(self.id)),
            Lane::Standard,
            checked(ExpiryBucket::new(900)),
        ))
    }

    async fn issue(&self, expiry: u64) -> OlmOneTimePrekeyBundleV1 {
        let mut owner = Owner::open(self).await;
        let issued = owner
            .issue(
                self.history.current_manifest().manifest().generation(),
                expiry,
            )
            .await;
        assert!(issued.contract_commit().is_some());
        assert_eq!(issued.bundles().len(), 1);
        let bundle = issued.bundles()[0].clone();
        owner.lock();
        incoming_released(self.id).await;
        bundle
    }

    async fn inventory(&self, outstanding: usize) {
        let mut owner = Owner::open(self).await;
        let inventory = owner.inventory().await;
        assert_eq!(inventory.last_sequence(), 1);
        assert_eq!(inventory.outstanding(), outstanding);
        assert_eq!(inventory.remaining_capacity(), 50 - outstanding);
        owner.lock();
        incoming_released(self.id).await;
    }

    async fn receive(&self, packet: &Packet) -> OwnedIncomingOutcomeV1 {
        let mut owner = Owner::open(self).await;
        let outcome = checked(owner.receive(&packet.request()).await);
        owner.lock();
        incoming_released(self.id).await;
        outcome
    }

    async fn stored(&self, packet: &Packet) -> Stored {
        incoming_released(self.id).await;
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        let expected = repository.anchor();
        let stored = checked(
            repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys = checked(EvidenceStorageKeys::new(
                        native_keys[0],
                        native_keys[1],
                        native_keys[2],
                    ));
                    let receipt = model.incoming_commit(packet.claim()).cloned();
                    if let Some(receipt) = &receipt {
                        verify_content(model, &keys, packet, receipt);
                    }
                    Stored {
                        bytes: checked(encode_snapshot_v1(model)).as_bytes().to_vec(),
                        anchor: model.anchor(),
                        account: model.local_olm_account().cloned(),
                        identity: model.identity_state().unwrap().clone(),
                        history: model.identity_history_state().unwrap().clone(),
                        receipt,
                        incoming_count: model.incoming_commit_handles().len(),
                    }
                })
                .await,
        );
        drop(repository);
        incoming_released(self.id).await;
        stored
    }

    async fn prove_account(&self, bundle: &OlmOneTimePrekeyBundleV1, consumed: bool) {
        let mut repository = checked(LinuxEncryptedRepository::open(self.config.clone()).await);
        let expected = repository.anchor();
        let before = snapshot(&repository);
        checked(
            repository
                .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                    let keys = checked(EvidenceStorageKeys::new(
                        native_keys[0],
                        native_keys[1],
                        native_keys[2],
                    ));
                    let mut account = match self.kind {
                        Kind::First => {
                            checked(restore_roles(model, expected.as_store_anchor(), &keys))
                                .roles
                                .olm
                        }
                        Kind::Recovered => recovered_account(model, &keys, self),
                    };
                    prove_private_key(&mut account, bundle, consumed);
                })
                .await,
        );
        let unchanged = snapshot(&repository) == before;
        assert!(unchanged, "private account control changed native storage");
        drop(repository);
        incoming_released(self.id).await;
    }
}

// Local-namespace counterpart of the existing native recovered fixture. Its
// register/export/import/authenticated readback are the existing native APIs.
async fn recovered(root: &Path, id: u16) -> (Party, Party) {
    let mut source_party = Party::first(root, id).await;
    ack_queue_tests::ack_restore_setup_phase(root, id, 23);
    let target_id = id.checked_add(1).unwrap();
    let target_config = config(root, target_id);
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.unlock(source_party.config.clone()).await);
    // This is store-local synthetic content, not the widened custody identity.
    // Preserve legacy seeds; new fixtures use a fixed nonzero local event ID.
    let event = seed_live(&mut source, u8::try_from(id).unwrap_or(1)).await;
    ack_queue_tests::ack_restore_setup_phase(root, id, 24);
    let mut target =
        checked(LinuxEncryptedRepository::create_custodied(target_config.clone()).await);
    let expected = target.anchor().as_store_anchor();
    let registration = checked(
        register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000).await,
    );
    assert!(!registration.may_report_local_durable());
    let original_offer = registration.offer().clone();
    drop(registration);
    let before = snapshot(&target);
    drop(target);
    incoming_released(target_id).await;
    let mut target = checked(LinuxEncryptedRepository::open(target_config.clone()).await);
    let expected = target.anchor().as_store_anchor();
    let offer = checked(restore_recovery_offer_v2_custodied_native(&mut target, expected).await);
    let same_offer = offer == original_offer;
    assert!(
        same_offer,
        "native incoming recovery offer changed across reopen"
    );
    let unchanged = snapshot(&target) == before;
    assert!(unchanged, "native incoming recovery reopen changed storage");
    ack_queue_tests::ack_restore_setup_phase(root, id, 25);
    let export = checked(
        source
            .export_selected_history_v2(500, &offer, &selection(&offer))
            .await,
    );
    assert!(!export.may_report_local_durable());
    ack_queue_tests::ack_restore_setup_phase(root, id, 26);
    let history = export.successor_history().clone();
    let expected = target.anchor().as_store_anchor();
    let imported = checked(
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            500,
            source_party.contact,
            &offer,
            &chunks(&export),
        )
        .await,
    );
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
    ack_queue_tests::ack_restore_setup_phase(root, id, 27);
    assert_imported(&mut target, &event, &history).await;
    ack_queue_tests::ack_restore_setup_phase(root, id, 28);
    source_party.history = history.clone();
    source.lock();
    drop(target);
    incoming_released(id).await;
    incoming_released(target_id).await;
    ack_queue_tests::ack_restore_setup_phase(root, id, 29);
    (
        Party {
            kind: Kind::Recovered,
            config: target_config,
            id: target_id,
            history,
            device: offer.offer().pending_device(),
            contact: source_party.contact,
        },
        source_party,
    )
}

struct Fixture {
    receiver: Party,
    sender: Party,
    extra: Option<Party>,
    routes: Vec<RecipientRoute>,
    bundles: Vec<OlmOneTimePrekeyBundleV1>,
}

impl Fixture {
    async fn new(root: &Path, id: u16, kind: Kind) -> Self {
        Self::with_prekey_expiry(root, id, kind, 1_000).await
    }

    async fn with_prekey_expiry(root: &Path, id: u16, kind: Kind, expiry: u64) -> Self {
        let (receiver, extra) = match kind {
            Kind::First => (Party::first(root, id).await, None),
            Kind::Recovered => {
                let (receiver, source) = Box::pin(recovered(root, id)).await;
                (receiver, Some(source))
            }
        };
        let sender = Party::first(root, id.checked_add(2).unwrap()).await;
        let mut routes = vec![receiver.route()];
        let mut bundles = vec![receiver.issue(expiry).await];
        ack_queue_tests::ack_first_setup_phase(root, id, 27);
        if let Some(extra) = &extra {
            routes.push(extra.route());
            bundles.push(extra.issue(expiry).await);
        }
        let mut sender_owner = Owner::open(&sender).await;
        sender_owner.pin(&receiver).await;
        sender_owner.lock();
        incoming_released(sender.id).await;
        ack_queue_tests::ack_first_setup_phase(root, id, 28);
        let mut receiver_owner = Owner::open(&receiver).await;
        receiver_owner.pin(&sender).await;
        receiver_owner.lock();
        incoming_released(receiver.id).await;
        ack_queue_tests::ack_first_setup_phase(root, id, 29);
        Self {
            receiver,
            sender,
            extra,
            routes,
            bundles,
        }
    }

    async fn send(&self, id: u8, bootstrap: bool) -> Packet {
        send(
            &self.sender,
            &self.receiver,
            id,
            if bootstrap { BODY } else { NEXT_BODY },
            &self.routes,
            if bootstrap { &self.bundles } else { &[] },
        )
        .await
    }

    async fn released(&self) {
        incoming_released(self.receiver.id).await;
        incoming_released(self.sender.id).await;
        if let Some(extra) = &self.extra {
            incoming_released(extra.id).await;
        }
    }
}

struct Packet {
    submission: SealedSubmission,
    route: RecipientRoute,
    event: EventId,
    body: &'static str,
    digest: [u8; 32],
    sender: DeviceId,
    peer: VerifiedContact,
    history: CanonicalIdentityHistoryV2,
}

impl Packet {
    fn request(&self) -> OwnedIncomingRequestV1<'_> {
        checked(OwnedIncomingRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            self.peer,
            self.sender,
            checked(ExpiryBucket::new(800)),
            &self.route,
            self.submission.durable_operation_id(),
            self.submission.ciphertext().as_bytes(),
        ))
    }

    fn claim(&self) -> OpaqueStateHandle {
        let mut hash = Sha256::new();
        hash.update(crate::integration_evidence::EVENT_REPLAY_DOMAIN);
        hash.update(self.peer.identity_root().to_bytes());
        hash.update(self.event.to_bytes());
        checked(OpaqueStateHandle::from_opaque_bytes(hash.finalize().into()))
    }
}

async fn send(
    sender: &Party,
    receiver: &Party,
    id: u8,
    body: &'static str,
    routes: &[RecipientRoute],
    bootstrap: &[OlmOneTimePrekeyBundleV1],
) -> Packet {
    send_with_receipt(sender, receiver, id, body, routes, bootstrap)
        .await
        .0
}

async fn send_with_receipt(
    sender: &Party,
    receiver: &Party,
    id: u8,
    body: &'static str,
    routes: &[RecipientRoute],
    bootstrap: &[OlmOneTimePrekeyBundleV1],
) -> (
    Packet,
    crate::integration_evidence::ClientDmCommitEvidenceV1,
) {
    let event = EventId::from_bytes([id; 32]);
    let request = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        event,
        sender.history.current_manifest().manifest().generation(),
        body,
        receiver.contact,
        checked(ExpiryBucket::new(800)),
        routes,
        bootstrap,
        800,
    ));
    let mut owner = Owner::open(sender).await;
    let sent = match &mut owner {
        Owner::First(owner) => checked(Box::pin(owner.prepare_and_commit_dm_v1(&request)).await),
        Owner::Recovered(owner) => {
            checked(Box::pin(owner.prepare_and_commit_dm_v1(&request)).await)
        }
    };
    assert_eq!(sent.submissions().len(), routes.len());
    assert!(!sent.may_report_local_durable());
    let packet = Packet {
        submission: sent.submissions()[0].clone(),
        route: routes[0].clone(),
        event,
        body,
        digest: sent.canonical_event_digest(),
        sender: sender.device,
        peer: sender.contact,
        history: sender.history.clone(),
    };
    owner.lock();
    incoming_released(sender.id).await;
    (packet, checked(sent.into_client_commit_evidence_v1()))
}

struct Stored {
    bytes: Vec<u8>,
    anchor: StoreAnchor,
    account: Option<LocalOlmAccountRecord>,
    identity: IdentityStateRecord,
    history: IdentityHistoryStateRecord,
    receipt: Option<IncomingCommitRecord>,
    incoming_count: usize,
}

fn verify_content(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    packet: &Packet,
    receipt: &IncomingCommitRecord,
) {
    let (plaintext, _capability) = checked(open_content_for_recovery_digest(
        receipt.content_handle(),
        model.encrypted_content(receipt.content_handle()).unwrap(),
        packet.digest,
        keys,
    ));
    let event = checked(decode_canonical_dm_text_v1(
        &plaintext,
        DmTextDecodeLimits::default(),
    ))
    .to_event();
    let context = event.conversation_id == ConversationId::from_bytes([41; 32])
        && event.event_id == packet.event
        && event.author_identity == packet.peer.identity_root()
        && event.author_device == packet.sender
        && event.body() == packet.body
        && event.author_manifest_generation
            == packet.history.current_manifest().manifest().generation();
    assert!(
        context,
        "native incoming persisted a different event context"
    );
    let statement = checked(dm_text_authorization_statement(
        event.conversation_id,
        event.event_id,
        event.author_identity,
        event.author_device,
        event.author_manifest_generation,
        event.body(),
    ));
    checked(verify_device_authorization(
        packet.history.current_manifest().manifest(),
        packet.sender,
        &statement,
        event.authorization_signature,
    ));
    let catalog = model
        .recovery_catalog_record(receipt.content_handle())
        .expect("native incoming catalogue missing");
    // Independent exact metadata projection; no new runtime key/ciphertext API.
    let mut aad = b"wobbegong.secure-v1.recovery-catalog\0".to_vec();
    aad.extend_from_slice(&receipt.content_handle().as_bytes());
    let metadata = Zeroizing::new(checked(aead_open(
        keys.ratchet,
        catalog.sealed_metadata().as_bytes(),
        &aad,
    )));
    let mut expected_metadata = Zeroizing::new(b"WBGRC001\x01".to_vec());
    expected_metadata.extend_from_slice(&receipt.content_handle().as_bytes());
    expected_metadata.extend_from_slice(&800_u64.to_be_bytes());
    expected_metadata.extend_from_slice(&packet.digest);
    assert!(
        metadata.as_slice() == expected_metadata.as_slice(),
        "native incoming catalogue binding changed"
    );
    assert_eq!(
        checked(crate::integration_evidence::sealed_value_nonce(
            catalog.sealed_metadata(),
        )),
        catalog.metadata_nonce()
    );
    assert!(model.has_state_aead_nonce(catalog.metadata_nonce()));
    assert!(model.recovery_catalog_is_complete());
    assert!(model.has_content_material(receipt.content_handle()));
    assert!(
        model
            .recovered_object_state_nonce(receipt.content_handle())
            .is_some()
    );
    assert!(model.has_state_aead_nonce(receipt.pending_ack().nonce()));
    assert_ne!(receipt.pending_ack().sealed_state().as_bytes().len(), 0);
    assert!(model.ratchet_version(receipt.ratchet_handle()).unwrap() >= receipt.ratchet_version());
    if let Some(claim) = receipt.first_use_prekey_claim() {
        assert!(model.has_prekey_claim(claim));
        assert_eq!(receipt.local_account_revision(), Some(2));
        assert!(model.local_olm_account().unwrap().revision() >= 2);
    }
    let operation = packet.submission.durable_operation_id();
    assert!(model.outbox_intent(operation).is_none());
    assert!(model.exact_attempt(operation, 1).is_none());
    assert_eq!(model.verified_device_ack_count(operation), 0);
}

fn unchanged(before: &Stored, after: &Stored) {
    let same = before.bytes == after.bytes;
    assert!(
        same,
        "native incoming no-write operation changed the snapshot"
    );
    assert_eq!(before.anchor, after.anchor);
}

fn advanced_once(before: &Stored, after: &Stored, initial: bool) {
    assert_eq!(
        after.anchor.generation().get(),
        before.anchor.generation().get() + 1
    );
    assert_eq!(after.anchor.writer_epoch(), before.anchor.writer_epoch());
    assert_eq!(after.identity, before.identity);
    assert_eq!(after.history, before.history);
    assert_eq!(after.incoming_count, before.incoming_count + 1);
    assert_eq!(after.account.as_ref().unwrap().revision(), 2);
    if initial {
        assert_eq!(before.account.as_ref().unwrap().revision(), 1);
        assert_ne!(before.account, after.account);
    } else {
        assert_eq!(before.account, after.account);
    }
    assert!(after.receipt.is_some());
}

fn receipt_matches(outcome: &OwnedIncomingOutcomeV1, stored: &Stored, packet: &Packet) {
    let receipt = stored.receipt.as_ref().unwrap();
    assert_eq!(outcome.contract_commit(), receipt.contract_commit());
    assert_eq!(outcome.content_handle(), receipt.content_handle());
    let same = outcome.canonical_event_digest() == packet.digest;
    assert!(
        same,
        "native incoming returned a different canonical digest"
    );
    assert!(!outcome.may_report_local_durable());
}

fn same_outcome(original: &OwnedIncomingOutcomeV1, repeated: &OwnedIncomingOutcomeV1) {
    assert!(repeated.is_duplicate());
    assert_eq!(original.contract_commit(), repeated.contract_commit());
    assert_eq!(original.content_handle(), repeated.content_handle());
    let same = original.canonical_event_digest() == repeated.canonical_event_digest();
    assert!(same, "native incoming retry changed its canonical digest");
    assert!(!repeated.may_report_local_durable());
}

// Existing reviewed WBGKEY03 fixture decoding, never a normal runtime accessor.
// Invoked only inside with_endpoint_wrapping_keys; no secret leaves that scope.
fn recovered_account(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    party: &Party,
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
        "incoming private frame bound"
    );
    assert!(
        plaintext[..8].eq(b"WBGKEY03"),
        "incoming private frame version"
    );
    let device_matches = plaintext[8..40] == party.device.to_bytes();
    assert!(device_matches, "incoming private frame device mismatch");
    let seed = Zeroizing::new(checked(<[u8; 32]>::try_from(&plaintext[40..72])));
    assert!(*seed != [0; 32], "incoming authorization seed missing");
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
    let same = history == party.history;
    assert!(same, "incoming recovered history mismatch");
    checked(owned_prekeys::restored_account(
        model,
        keys,
        &OwnedSender {
            account: &bootstrap,
            authorization: &authorization,
            history: &history,
            device: party.device,
        },
    ))
    .unwrap()
}

fn prove_private_key(account: &mut Account, bundle: &OlmOneTimePrekeyBundleV1, consumed: bool) {
    let count = usize::from(!consumed);
    assert_eq!(account.stored_one_time_key_count(), count);
    assert_eq!(account.one_time_keys().len(), count);
    let retained = account
        .one_time_keys()
        .values()
        .any(|key| key.to_bytes() == bundle.one_time_key);
    assert_eq!(retained, !consumed);
    let foreign = Account::new();
    let mut session = checked(foreign.create_outbound_session(
        SessionConfig::version_1(),
        Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
        Curve25519PublicKey::from_bytes(bundle.one_time_key),
    ));
    let OlmMessage::PreKey(message) = checked(session.encrypt(CONTROL)) else {
        panic!("incoming private-key control must begin a session")
    };
    let opened = account.create_inbound_session(
        SessionConfig::version_1(),
        foreign.curve25519_key(),
        &message,
    );
    if consumed {
        assert!(
            matches!(opened, Err(SessionCreationError::MissingOneTimeKey(key))
            if key.to_bytes() == bundle.one_time_key)
        );
    } else {
        let opened = checked(opened);
        let plaintext = Zeroizing::new(opened.plaintext);
        let same = plaintext.as_slice() == CONTROL;
        assert!(
            same,
            "incoming persisted private key failed its genuine decrypt control"
        );
        assert_eq!(account.stored_one_time_key_count(), 0);
    }
}

fn receipt_kind(fixture: &Fixture, stored: &Stored, initial: bool) {
    let receipt = stored.receipt.as_ref().unwrap();
    assert_eq!(receipt.ratchet_version(), if initial { 1 } else { 2 });
    if initial {
        let bundle = &fixture.bundles[0];
        let claim = checked(crate::integration_evidence::prekey_claim(
            fixture.receiver.contact.identity_root(),
            fixture.receiver.device,
            bundle.olm_identity_key,
            bundle.one_time_key,
        ));
        assert_eq!(receipt.first_use_prekey_claim(), Some(claim));
        assert_eq!(receipt.local_account_revision(), Some(2));
    } else {
        assert!(receipt.first_use_prekey_claim().is_none());
        assert!(receipt.local_account_revision().is_none());
    }
}

async fn corrupted_refusal(fixture: &Fixture, packet: &Packet) {
    let before = fixture.receiver.stored(packet).await;
    let mut corrupted = packet.submission.ciphertext().as_bytes().to_vec();
    *corrupted.last_mut().unwrap() ^= 1;
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        packet.peer,
        packet.sender,
        checked(ExpiryBucket::new(800)),
        &packet.route,
        packet.submission.durable_operation_id(),
        &corrupted,
    ));
    let mut owner = Owner::open(&fixture.receiver).await;
    assert_refused(fixture.receiver.kind, owner.receive(&request).await, true);
    owner.assert_cleared(true);
    incoming_released(fixture.receiver.id).await;
    owner.assert_sticky(&fixture.receiver).await;
    unchanged(&before, &fixture.receiver.stored(packet).await);
}

async fn reply_roundtrip(fixture: &Fixture) {
    let routes = [fixture.sender.route()];
    let reply = send(
        &fixture.receiver,
        &fixture.sender,
        23,
        NEXT_BODY,
        &routes,
        &[],
    )
    .await;
    let before = fixture.sender.stored(&reply).await;
    assert!(before.account.is_none());
    assert!(before.receipt.is_none());
    let received = fixture.sender.receive(&reply).await;
    assert!(!received.is_duplicate());
    let stored = fixture.sender.stored(&reply).await;
    receipt_matches(&received, &stored, &reply);
    assert!(stored.account.is_none());
    let receipt = stored.receipt.as_ref().unwrap();
    assert_eq!(receipt.ratchet_version(), 3);
    assert!(receipt.first_use_prekey_claim().is_none());
    assert!(receipt.local_account_revision().is_none());
    same_outcome(&received, &fixture.sender.receive(&reply).await);
    unchanged(&stored, &fixture.sender.stored(&reply).await);
}

async fn roundtrip_case(root: &Path, id: u16, kind: Kind) {
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    fixture.receiver.inventory(1).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], false)
        .await;
    let first_packet = fixture.send(21, true).await;
    let before = fixture.receiver.stored(&first_packet).await;
    assert!(before.receipt.is_none());
    corrupted_refusal(&fixture, &first_packet).await;
    unchanged(&before, &fixture.receiver.stored(&first_packet).await);
    let first = fixture.receiver.receive(&first_packet).await;
    assert!(!first.is_duplicate());
    let committed = fixture.receiver.stored(&first_packet).await;
    advanced_once(&before, &committed, true);
    receipt_matches(&first, &committed, &first_packet);
    receipt_kind(&fixture, &committed, true);
    fixture.receiver.inventory(0).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], true)
        .await;
    same_outcome(&first, &fixture.receiver.receive(&first_packet).await);
    unchanged(&committed, &fixture.receiver.stored(&first_packet).await);
    let next_packet = fixture.send(22, false).await;
    let before_next = fixture.receiver.stored(&next_packet).await;
    let next = fixture.receiver.receive(&next_packet).await;
    assert!(!next.is_duplicate());
    let next_stored = fixture.receiver.stored(&next_packet).await;
    advanced_once(&before_next, &next_stored, false);
    receipt_matches(&next, &next_stored, &next_packet);
    receipt_kind(&fixture, &next_stored, false);
    assert_eq!(
        next_stored.receipt.as_ref().unwrap().ratchet_handle(),
        committed.receipt.as_ref().unwrap().ratchet_handle()
    );
    let old = fixture.receiver.stored(&first_packet).await;
    assert_eq!(old.receipt, committed.receipt);
    same_outcome(&first, &fixture.receiver.receive(&first_packet).await);
    same_outcome(&next, &fixture.receiver.receive(&next_packet).await);
    unchanged(&next_stored, &fixture.receiver.stored(&next_packet).await);
    reply_roundtrip(&fixture).await;
    let after_reply = fixture.receiver.stored(&first_packet).await;
    assert_eq!(after_reply.account, committed.account);
    same_outcome(&first, &fixture.receiver.receive(&first_packet).await);
    unchanged(&after_reply, &fixture.receiver.stored(&first_packet).await);
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], true)
        .await;
    fixture.released().await;
}

#[derive(Clone, Copy)]
enum Mode {
    Initial,
    Subsequent,
    Retained,
}

impl Mode {
    fn initial(self) -> bool {
        matches!(self, Self::Initial)
    }

    fn retained(self) -> bool {
        matches!(self, Self::Retained)
    }
}

async fn mode_packet(fixture: &Fixture, mode: Mode) -> (Packet, Option<OwnedIncomingOutcomeV1>) {
    let packet = fixture.send(21, true).await;
    if mode.initial() {
        return (packet, None);
    }
    let original = fixture.receiver.receive(&packet).await;
    assert!(!original.is_duplicate());
    if mode.retained() {
        (packet, Some(original))
    } else {
        (fixture.send(22, false).await, None)
    }
}

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = recovery_faults::arm(point);
    let mut operation = Box::pin(operation);
    checked(timeout(BOUND, async {
        tokio::select! { biased;
            result = reached => checked(result),
            _ = &mut operation => panic!("incoming operation missed its fixed cancellation cut"),
        }
    }).await);
    drop(operation);
    drop(guard);
}

async fn cancellation_case(root: &Path, id: u16, kind: Kind, mode: Mode, point: Point) {
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let (packet, original) = mode_packet(&fixture, mode).await;
    let before = fixture.receiver.stored(&packet).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], !mode.initial())
        .await;
    let mut owner = Owner::open(&fixture.receiver).await;
    cancel_at(point, owner.receive(&packet.request())).await;
    owner.assert_cleared(true);
    incoming_released(fixture.receiver.id).await;
    assert_refused(kind, owner.receive(&packet.request()).await, true);
    owner.assert_sticky(&fixture.receiver).await;
    let interrupted = fixture.receiver.stored(&packet).await;
    let committed = !mode.retained()
        && matches!(
            point,
            Point::IncomingCommitResolved | Point::IncomingChecked
        );
    if committed {
        advanced_once(&before, &interrupted, mode.initial());
    } else {
        unchanged(&before, &interrupted);
    }
    let retained = mode.retained() || committed;
    assert_eq!(interrupted.receipt.is_some(), retained);
    fixture
        .receiver
        .inventory(usize::from(mode.initial() && !committed))
        .await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], !mode.initial() || committed)
        .await;
    let retried = fixture.receiver.receive(&packet).await;
    assert_eq!(retried.is_duplicate(), retained);
    if let Some(original) = original {
        same_outcome(&original, &retried);
    }
    if retained {
        receipt_matches(&retried, &interrupted, &packet);
    }
    let reconciled = fixture.receiver.stored(&packet).await;
    receipt_matches(&retried, &reconciled, &packet);
    receipt_kind(&fixture, &reconciled, !matches!(mode, Mode::Subsequent));
    if retained {
        unchanged(&interrupted, &reconciled);
    } else {
        advanced_once(&interrupted, &reconciled, mode.initial());
    }
    fixture.receiver.inventory(0).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], true)
        .await;
    same_outcome(&retried, &fixture.receiver.receive(&packet).await);
    unchanged(&reconciled, &fixture.receiver.stored(&packet).await);
    fixture.released().await;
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

    async fn unlock(&self, party: &Party) {
        match self {
            Self::First(owner) => checked(owner.unlock(party.config.clone()).await),
            Self::Recovered(owner) => checked(owner.unlock(party.config.clone()).await),
        }
    }

    async fn receive(
        &self,
        request: &OwnedIncomingRequestV1<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(owner) => owner.receive_and_commit_dm_v1(request).await,
            Self::Recovered(owner) => owner.receive_and_commit_dm_v1(request).await,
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

async fn publication_case(root: &Path, id: u16, kind: Kind, mode: Mode, local: &LocalSet) {
    let fixture = Box::pin(Fixture::new(root, id, kind)).await;
    let (packet, original) = mode_packet(&fixture, mode).await;
    let before = fixture.receiver.stored(&packet).await;
    let (controller, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&fixture.receiver).await;
    let (guard, reached) = recovery_faults::revoke_checked_incoming(observer.clone());
    assert!(matches!(
        controller.receive(&packet.request()).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(timeout(BOUND, reached).await));
    drop(guard);
    incoming_released(fixture.receiver.id).await;
    controller.assert_locked();
    // Manual revision-only lock keeps observation Active. Admission reaches a
    // locked role (Unavailable), unlike an Unknown/SessionLocked observation.
    assert_refused(kind, controller.receive(&packet.request()).await, false);
    for observation in [
        NativeLifecycleObservationV1::Unknown,
        NativeLifecycleObservationV1::SessionLocked,
    ] {
        observer.observe(observation);
        tokio::task::yield_now().await;
        assert!(matches!(
            controller.receive(&packet.request()).await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        controller.assert_locked();
    }
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert_refused(kind, controller.receive(&packet.request()).await, false);
    controller.assert_locked();
    controller.unlock(&fixture.receiver).await;
    let reconciled = checked(controller.receive(&packet.request()).await);
    assert!(reconciled.is_duplicate());
    if let Some(original) = original {
        same_outcome(&original, &reconciled);
    }
    controller.shutdown().await;
    let stored = fixture.receiver.stored(&packet).await;
    receipt_matches(&reconciled, &stored, &packet);
    receipt_kind(&fixture, &stored, true);
    if mode.retained() {
        unchanged(&before, &stored);
    } else {
        advanced_once(&before, &stored, true);
    }
    fixture.receiver.inventory(0).await;
    fixture
        .receiver
        .prove_account(&fixture.bundles[0], true)
        .await;
    same_outcome(&reconciled, &fixture.receiver.receive(&packet).await);
    unchanged(&stored, &fixture.receiver.stored(&packet).await);
    fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
async fn portable_native_owned_receive_locked_owner_and_queue_never_implicitly_unlock() {
    let peer = portable_owner();
    let manifest = peer.manifest().unwrap();
    let device = peer.local_device().unwrap();
    let route = checked(RecipientRoute::from_parts(
        device,
        manifest
            .device(device)
            .unwrap()
            .credential()
            .keys()
            .route_prekey_x25519(),
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([11; 32]),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    ));
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        verified(&peer),
        device,
        checked(ExpiryBucket::new(800)),
        &route,
        checked(DurableOperationId::from_opaque_bytes([12; 32])),
        &[1],
    ));
    for kind in [Kind::First, Kind::Recovered] {
        let mut owner = Owner::locked(kind);
        assert_refused(kind, owner.receive(&request).await, false);
        owner.assert_cleared(false);
    }
    let local = LocalSet::new();
    checked(
        timeout(
            BOUND,
            local.run_until(async {
                for kind in [Kind::First, Kind::Recovered] {
                    let (controller, observer) = Controller::new(&local, kind);
                    assert!(matches!(
                        controller.receive(&request).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    controller.assert_locked();
                    observer.observe(NativeLifecycleObservationV1::Active);
                    tokio::task::yield_now().await;
                    assert_refused(kind, controller.receive(&request).await, false);
                    controller.assert_locked();
                    controller.shutdown().await;
                }
            }),
        )
        .await,
    );
    for enabled in [
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ENABLED,
        crate::integration_evidence::PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED,
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED,
    ] {
        assert!(!std::hint::black_box(enabled));
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_receive_roundtrip_restart_and_exact_retry() {
    let Some(root) = test_root(ROUNDTRIP) else {
        return;
    };
    for (kind, id) in [(Kind::First, 1), (Kind::Recovered, 4)] {
        checked(timeout(CASE_BOUND, Box::pin(roundtrip_case(&root, id, kind))).await);
    }
    complete(&root, ROUNDTRIP, b"native-owned-incoming-roundtrip-v1:2\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_receive_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCELLATION) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [Mode::Initial, Mode::Subsequent, Mode::Retained] {
            for point in [
                Point::IncomingBegun,
                Point::IncomingPrepared,
                Point::IncomingCommitResolved,
                Point::IncomingChecked,
            ] {
                let id = 10_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
                checked(
                    timeout(
                        CASE_BOUND,
                        Box::pin(cancellation_case(&root, id, kind, mode, point)),
                    )
                    .await,
                );
                index = index.checked_add(1).unwrap();
            }
        }
    }
    assert_eq!(index, 24);
    complete(
        &root,
        CANCELLATION,
        b"native-owned-incoming-cancellation-v1:24\n",
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_owned_receive_same_poll_lifecycle_revocation_suppresses_output() {
    let Some(root) = test_root(PUBLICATION) else {
        return;
    };
    let local = LocalSet::new();
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for mode in [Mode::Initial, Mode::Retained] {
            let id = 90_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
            checked(
                timeout(
                    CASE_BOUND,
                    local.run_until(Box::pin(publication_case(&root, id, kind, mode, &local))),
                )
                .await,
            );
            index = index.checked_add(1).unwrap();
        }
    }
    assert_eq!(index, 4);
    complete(
        &root,
        PUBLICATION,
        b"native-owned-incoming-publication-v1:4\n",
    );
}
