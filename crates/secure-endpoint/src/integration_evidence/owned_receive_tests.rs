//! Genuine portable incoming cryptography, not native custody or production.
//! Every message body is a fixed public fixture. No carrier is contacted.

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_projection_model_tests.rs"]
mod projection_model_tests;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_incoming_admission_tests.rs"]
mod incoming_admission;

#[path = "owned_receive_ledger_tests.rs"]
mod ledger_tests;

#[path = "owned_receive_sender_auth_tests.rs"]
mod sender_auth_tests;

#[path = "owned_receive_bounds_tests.rs"]
mod bounds_tests;

#[path = "owned_incoming_ack_tests.rs"]
mod ack_queue_tests;

#[path = "owned_receive_catalog_tests.rs"]
mod catalog_tests;

#[path = "client_conversation_tests.rs"]
mod client_conversation_tests;
#[path = "message_page_tests.rs"]
mod message_page_tests;

use super::*;
use crate::integration_evidence::{
    AtomicDmEvidenceCommit, DmTextDecodeLimits, MAX_PATH_HPKE_FRAME_BYTES_V1,
    OlmOneTimePrekeyBundleV1, OwnedDmRequestV1, OwnedIncomingOutcomeV1, OwnedIncomingRequestV1,
    OwnedPrekeyInventoryV1, OwnedPrekeyIssueOutcomeV1, OwnedPrekeyIssueRequestV1,
    RecoveredDeviceError, RecoveredDeviceUnlockStateV1, RecoveredDeviceUnlockV1, RouteAead,
    RouteKdf, decode_canonical_dm_text_v1, decode_canonical_path_hpke_frame_v1,
    encode_olm_message_frame_v1, event_replay_claim, owned_dm::OwnedSender, owned_receive,
    prekey_claim, prepare_submission, route_aad, route_info,
};
use crate::{ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use hpke::{OpModeR, single_shot_open};
use vodozemac::{
    Curve25519PublicKey,
    olm::{OlmMessage, SessionConfig},
};
use wobbegong_carrier_api::DurableOperationId as CarrierOperationId;
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{IncomingCommitRecord, RepositoryError};
use wobbegong_secure_wire::{DecodeLimits as CarrierDecodeLimits, decode_canonical_v1};

const BODY: &str = "public genuine owned incoming message";
const NEXT_BODY: &str = "public subsequent owned incoming message";

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("genuine owned incoming fixture refused"))
}

#[derive(Clone, Copy)]
enum Kind {
    First,
    Recovered,
}

impl Kind {
    fn keys(self) -> EvidenceStorageKeys<'static> {
        match self {
            Self::First => storage_keys(),
            Self::Recovered => target_keys(),
        }
    }
}

enum Owner {
    First(Box<FirstDeviceUnlockV1>),
    Recovered(Box<RecoveredDeviceUnlockV1>),
}

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    First(FirstDeviceError),
    Recovered(RecoveredDeviceError),
}

impl Owner {
    fn restored(kind: Kind, model: &RepositoryContractModel) -> Self {
        match kind {
            Kind::First => {
                let mut owner = FirstDeviceUnlockV1::locked();
                checked(owner.unlock(model, model.anchor(), Some(&kind.keys())));
                Self::First(Box::new(owner))
            }
            Kind::Recovered => {
                let mut owner = RecoveredDeviceUnlockV1::locked();
                checked(owner.unlock(model, model.anchor(), Some(&kind.keys())));
                Self::Recovered(Box::new(owner))
            }
        }
    }

    fn history(&self) -> &CanonicalIdentityHistoryV2 {
        match self {
            Self::First(owner) => owner.identity_history().unwrap(),
            Self::Recovered(owner) => owner.identity_history().unwrap(),
        }
    }

    fn device(&self) -> DeviceId {
        match self {
            Self::First(owner) => owner.local_device().unwrap(),
            Self::Recovered(owner) => owner.local_device().unwrap(),
        }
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
                super::assert_cleared(owner);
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
                assert!(owner.identity_history().is_none());
                assert!(owner.manifest().is_none());
                assert!(owner.local_device().is_none());
            }
        }
    }

    fn receive(
        &mut self,
        model: &mut RepositoryContractModel,
        expected: StoreAnchor,
        request: &OwnedIncomingRequestV1<'_>,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedIncomingOutcomeV1, Failure> {
        match self {
            Self::First(owner) => owner
                .receive_and_commit_dm_v1(model, expected, request, keys)
                .map_err(Failure::First),
            Self::Recovered(owner) => owner
                .receive_and_commit_dm_v1(model, expected, request, keys)
                .map_err(Failure::Recovered),
        }
    }

    fn issue(
        &mut self,
        model: &mut RepositoryContractModel,
        request: &OwnedPrekeyIssueRequestV1,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<OwnedPrekeyIssueOutcomeV1, Failure> {
        let anchor = model.anchor();
        match self {
            Self::First(owner) => owner
                .issue_prekeys_v1(model, anchor, request, keys)
                .map_err(Failure::First),
            Self::Recovered(owner) => owner
                .issue_prekeys_v1(model, anchor, request, keys)
                .map_err(Failure::Recovered),
        }
    }

    fn inventory(
        &mut self,
        model: &mut RepositoryContractModel,
        keys: &EvidenceStorageKeys<'_>,
    ) -> OwnedPrekeyInventoryV1 {
        let anchor = model.anchor();
        match self {
            Self::First(owner) => checked(owner.prekey_inventory_v1(model, anchor, keys)),
            Self::Recovered(owner) => checked(owner.prekey_inventory_v1(model, anchor, keys)),
        }
    }
}

fn issuance(generation: u64, sequence: u64) -> OwnedPrekeyIssueRequestV1 {
    checked(OwnedPrekeyIssueRequestV1::new(
        sequence,
        generation,
        1,
        checked(ExpiryBucket::new(1_000)),
        checked(ExpiryBucket::new(500)),
    ))
}

fn route(manifest: &DeviceManifest, device: DeviceId, id: u8) -> RecipientRoute {
    checked(RecipientRoute::from_parts(
        device,
        manifest
            .device(device)
            .unwrap()
            .credential()
            .keys()
            .route_prekey_x25519(),
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([id; 32]),
        Lane::Standard,
        checked(ExpiryBucket::new(900)),
    ))
}

struct Packet {
    operation: CarrierOperationId,
    bytes: Vec<u8>,
    event: EventId,
    body: &'static str,
    digest: [u8; 32],
}

struct Input {
    conversation: ConversationId,
    peer: VerifiedContact,
    sender: DeviceId,
    current: ExpiryBucket,
    route: RecipientRoute,
    operation: CarrierOperationId,
    bytes: Vec<u8>,
}

impl Input {
    fn request(&self) -> Result<OwnedIncomingRequestV1<'_>, EndpointError> {
        OwnedIncomingRequestV1::new(
            self.conversation,
            self.peer,
            self.sender,
            self.current,
            &self.route,
            self.operation,
            &self.bytes,
        )
    }
}

struct Case {
    kind: Kind,
    model: RepositoryContractModel,
    owner: Owner,
    sender: Source,
    receiver_contact: VerifiedContact,
    routes: Vec<RecipientRoute>,
    bundles: Vec<OlmOneTimePrekeyBundleV1>,
    generation: u64,
}

impl Case {
    fn new(kind: Kind) -> Self {
        Self::with_recovery_authorizer(kind).0
    }

    // Test-only: retain the actual source that authorized this recovery history.
    // Ordinary callers immediately drop it; no recovery credentials are invented.
    fn with_recovery_authorizer(kind: Kind) -> (Self, Option<Source>) {
        let (model, receiver_contact, mut extra) = match kind {
            Kind::First => {
                let source = Source::new();
                let contact = verified(&source.owner);
                (source.repository, contact, None)
            }
            Kind::Recovered => {
                let (source, model, _, _) = recovered_fixture();
                let contact = verified(&source.owner);
                (model, contact, Some(source))
            }
        };
        let mut owner = Owner::restored(kind, &model);
        let mut model = model;
        let generation = owner.history().current_manifest().manifest().generation();
        let issued = checked(owner.issue(&mut model, &issuance(generation, 1), &kind.keys()));
        assert!(issued.contract_commit().is_some());
        assert_eq!(issued.bundles().len(), 1);
        let mut routes = vec![route(
            owner.history().current_manifest().manifest(),
            owner.device(),
            71,
        )];
        let mut bundles = issued.bundles().to_vec();
        // Full genuine fanout: recovered history also retains the source device.
        if let Some(extra) = extra.as_mut() {
            let request = issuance(extra.owner.manifest().unwrap().generation(), 1);
            let anchor = extra.repository.anchor();
            let issued = checked(extra.owner.issue_prekeys_v1(
                &mut extra.repository,
                anchor,
                &request,
                &storage_keys(),
            ));
            routes.push(route(
                extra.owner.manifest().unwrap(),
                extra.owner.local_device().unwrap(),
                72,
            ));
            bundles.extend_from_slice(issued.bundles());
        }
        let mut sender = Source::new();
        let anchor = sender.repository.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut sender.repository,
            anchor,
            receiver_contact,
            owner.history(),
            None,
            &storage_keys(),
        ));
        let anchor = model.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut model,
            anchor,
            verified(&sender.owner),
            sender.owner.identity_history().unwrap(),
            None,
            &kind.keys(),
        ));
        (
            Self {
                kind,
                model,
                owner,
                sender,
                receiver_contact,
                routes,
                bundles,
                generation,
            },
            extra,
        )
    }

    fn send(&mut self, id: u8, body: &'static str, bootstrap: bool) -> Packet {
        let event = EventId::from_bytes([id; 32]);
        let request = checked(OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            event,
            self.sender.owner.manifest().unwrap().generation(),
            body,
            self.receiver_contact,
            checked(ExpiryBucket::new(800)),
            &self.routes,
            if bootstrap { &self.bundles } else { &[] },
            800,
        ));
        let anchor = self.sender.repository.anchor();
        let sent = checked(self.sender.owner.prepare_and_commit_dm_v1(
            &mut self.sender.repository,
            anchor,
            &request,
            &storage_keys(),
        ));
        assert_eq!(sent.submissions().len(), self.routes.len());
        assert!(!sent.may_report_local_durable());
        Self::packet_from_send(&sent, event, body)
    }

    fn packet_from_send(
        sent: &AtomicDmEvidenceCommit,
        event: EventId,
        body: &'static str,
    ) -> Packet {
        let submission = &sent.submissions()[0];
        Packet {
            operation: submission.durable_operation_id(),
            bytes: submission.ciphertext().as_bytes().to_vec(),
            event,
            body,
            digest: sent.canonical_event_digest(),
        }
    }

    fn input(&self, packet: &Packet) -> Input {
        Input {
            conversation: ConversationId::from_bytes([41; 32]),
            peer: verified(&self.sender.owner),
            sender: self.sender.owner.local_device().unwrap(),
            current: checked(ExpiryBucket::new(800)),
            route: self.routes[0].clone(),
            operation: packet.operation,
            bytes: packet.bytes.clone(),
        }
    }

    fn receive(&mut self, input: &Input) -> Result<OwnedIncomingOutcomeV1, Failure> {
        let request = checked(input.request());
        let anchor = self.model.anchor();
        self.owner
            .receive(&mut self.model, anchor, &request, &self.kind.keys())
    }

    fn reopen(&mut self) {
        self.owner.lock();
        self.model = reopened(&self.model);
        self.owner = Owner::restored(self.kind, &self.model);
    }

    fn inventory(&mut self, sequence: u64, outstanding: usize) {
        let before = snapshot(&self.model);
        let inventory = self.owner.inventory(&mut self.model, &self.kind.keys());
        assert_eq!(inventory.last_sequence(), sequence);
        assert_eq!(inventory.outstanding(), outstanding);
        assert_eq!(inventory.remaining_capacity(), 50 - outstanding);
        same_snapshot(&self.model, &before);
    }

    fn assert_rejected(&mut self, input: &Input) {
        let before = snapshot(&self.model);
        assert_eq!(
            self.receive(input).err(),
            Some(match self.kind {
                Kind::First => Failure::First(FirstDeviceError::InvalidState),
                Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
            })
        );
        same_snapshot(&self.model, &before);
        self.owner.assert_cleared(true);
        self.owner.lock();
        self.owner.assert_cleared(true);
        assert_eq!(
            self.receive(input).err(),
            Some(match self.kind {
                Kind::First => Failure::First(FirstDeviceError::Fenced),
                Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
            })
        );
        same_snapshot(&self.model, &before);
    }

    fn receipt(&self, packet: &Packet) -> &IncomingCommitRecord {
        let event = signed_event(&self.sender.owner, packet.event.to_bytes()[0], packet.body);
        self.model
            .incoming_commit(checked(event_replay_claim(&event)))
            .unwrap()
    }

    fn verify_stored(&self, packet: &Packet, outcome: &OwnedIncomingOutcomeV1) {
        assert!(!outcome.may_report_local_durable());
        let operation = packet.operation;
        assert!(self.model.outbox_intent(operation).is_none());
        assert!(self.model.exact_attempt(operation, 1).is_none());
        assert_eq!(self.model.verified_device_ack_count(operation), 0);
        let same_digest = outcome.canonical_event_digest() == packet.digest;
        assert!(same_digest, "incoming canonical digest changed");
        let record = self
            .model
            .encrypted_content(outcome.content_handle())
            .unwrap();
        let (plaintext, _capability) = checked(open_content_for_recovery_digest(
            outcome.content_handle(),
            record,
            packet.digest,
            &self.kind.keys(),
        ));
        let event = checked(decode_canonical_dm_text_v1(
            &plaintext,
            DmTextDecodeLimits::default(),
        ))
        .to_event();
        let expected = signed_event(&self.sender.owner, packet.event.to_bytes()[0], packet.body);
        let same = event == expected;
        assert!(same, "incoming persisted a different authenticated event");
        let statement = checked(dm_text_authorization_statement(
            event.conversation_id,
            event.event_id,
            event.author_identity,
            event.author_device,
            event.author_manifest_generation,
            event.body(),
        ));
        checked(verify_device_authorization(
            self.sender.owner.manifest().unwrap(),
            event.author_device,
            &statement,
            event.authorization_signature,
        ));
        let receipt = self.receipt(packet);
        assert_eq!(receipt.content_handle(), outcome.content_handle());
        assert_eq!(receipt.contract_commit(), outcome.contract_commit());
        assert!(
            self.model
                .has_state_aead_nonce(receipt.pending_ack().nonce())
        );
        assert_ne!(receipt.pending_ack().sealed_state().as_bytes().len(), 0);
        assert_eq!(
            self.model.ratchet_version(receipt.ratchet_handle()),
            Some(receipt.ratchet_version())
        );
        assert!(
            self.model
                .recovered_object_state_nonce(outcome.content_handle())
                .is_some()
        );
    }

    // Deliberately invalid input, produced only from genuine test-owned roles.
    // It never bypasses the receiving endpoint or writes an account/ratchet.
    fn adversarial(&self, packet: &Packet, signature: bool) -> Input {
        let mut event = signed_event(&self.sender.owner, packet.event.to_bytes()[0], packet.body);
        if signature {
            event.authorization_signature[0] ^= 1;
        }
        let canonical = Zeroizing::new(encode_dm_text_event(&event));
        let held = self.sender.owner.unlocked.as_ref().unwrap();
        let bundle = &self.bundles[0];
        let mut session = checked(held.roles.olm.create_outbound_session(
            SessionConfig::version_1(),
            Curve25519PublicKey::from_bytes(bundle.olm_identity_key),
            Curve25519PublicKey::from_bytes(bundle.one_time_key),
        ));
        let message = checked(session.encrypt(&canonical));
        let (kind, mut bytes) = message.to_parts();
        assert_eq!(kind, 0);
        if !signature {
            // Pinned Vodozemac serializes the embedded message last and its MAC
            // at the end. Preserve framing/key fields while invalidating the MAC.
            *bytes.last_mut().unwrap() ^= 1;
            let altered = checked(OlmMessage::from_parts(kind, &bytes));
            let OlmMessage::PreKey(altered) = altered else {
                panic!("prekey control changed kind")
            };
            let OlmMessage::PreKey(original) = message else {
                panic!("prekey control changed kind")
            };
            assert_eq!(altered.one_time_key(), original.one_time_key());
            assert_eq!(altered.identity_key(), original.identity_key());
        }
        let frame = checked(encode_olm_message_frame_v1(kind, &bytes));
        let submission = checked(prepare_submission(
            packet.operation,
            &self.routes[0],
            frame.as_bytes(),
        ));
        let mut input = self.input(packet);
        input.bytes = submission.ciphertext().as_bytes().to_vec();
        input
    }
}

fn same_snapshot(model: &RepositoryContractModel, before: &[u8]) {
    let same = snapshot(model) == before;
    assert!(
        same,
        "refused or duplicate incoming request changed the snapshot"
    );
}

fn same_outcome(original: &OwnedIncomingOutcomeV1, retry: &OwnedIncomingOutcomeV1) {
    assert!(retry.is_duplicate());
    assert!(!retry.may_report_local_durable());
    assert_eq!(retry.contract_commit(), original.contract_commit());
    assert_eq!(retry.content_handle(), original.content_handle());
    let same = retry.canonical_event_digest() == original.canonical_event_digest();
    assert!(same, "exact incoming retry changed event digest");
}

#[test]
fn genuine_first_and_recovered_receive_repeat_and_restart_are_atomic() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let identity = case.model.identity_state().unwrap().clone();
        let history = case.model.identity_history_state().unwrap().clone();
        case.inventory(1, 1);
        let packet = case.send(81, BODY, true);
        let input = case.input(&packet);
        let before = case.model.anchor();
        let first = checked(case.receive(&input));
        assert!(!first.is_duplicate());
        assert_eq!(first.contract_commit().anchor(), case.model.anchor());
        assert_eq!(case.model.generation().get(), before.generation().get() + 1);
        case.verify_stored(&packet, &first);
        let receipt = case.receipt(&packet).clone();
        assert_eq!(receipt.ratchet_version(), 1);
        assert_eq!(receipt.local_account_revision(), Some(2));
        let claim = checked(prekey_claim(
            case.receiver_contact.identity_root(),
            case.owner.device(),
            case.bundles[0].olm_identity_key,
            case.bundles[0].one_time_key,
        ));
        assert_eq!(receipt.first_use_prekey_claim(), Some(claim));
        assert!(case.model.has_prekey_claim(claim));
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
        case.inventory(1, 0);
        let committed = snapshot(&case.model);
        same_outcome(&first, &checked(case.receive(&input)));
        same_snapshot(&case.model, &committed);
        case.reopen();
        case.inventory(1, 0);
        same_outcome(&first, &checked(case.receive(&input)));
        same_snapshot(&case.model, &committed);
        let next_packet = case.send(82, NEXT_BODY, false);
        let next_input = case.input(&next_packet);
        let next = checked(case.receive(&next_input));
        assert!(!next.is_duplicate());
        case.verify_stored(&next_packet, &next);
        assert_eq!(
            case.receipt(&next_packet).ratchet_handle(),
            receipt.ratchet_handle()
        );
        assert_eq!(case.receipt(&next_packet).ratchet_version(), 2);
        assert!(
            case.receipt(&next_packet)
                .first_use_prekey_claim()
                .is_none()
        );
        assert!(
            case.receipt(&next_packet)
                .local_account_revision()
                .is_none()
        );
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
        assert_eq!(case.model.incoming_commit_handles().len(), 2);
        assert_eq!(case.receipt(&packet), &receipt);
        case.reopen();
        let complete = snapshot(&case.model);
        same_outcome(&first, &checked(case.receive(&input)));
        same_outcome(&next, &checked(case.receive(&next_input)));
        same_snapshot(&case.model, &complete);
        assert_eq!(case.model.identity_state(), Some(&identity));
        assert_eq!(case.model.identity_history_state(), Some(&history));
    }
}

#[test]
fn depleted_pool_reopens_spent_latest_retry_refuses_and_next_sequence_replenishes() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(83, BODY, true);
        checked(case.receive(&case.input(&packet)));
        case.reopen();
        case.inventory(1, 0);
        let before = snapshot(&case.model);
        let spent = issuance(case.generation, 1);
        assert_eq!(
            case.owner
                .issue(&mut case.model, &spent, &kind.keys())
                .err(),
            Some(match kind {
                Kind::First => Failure::First(FirstDeviceError::InvalidState),
                Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Fenced),
            })
        );
        case.owner.assert_cleared(true);
        same_snapshot(&case.model, &before);
        case.reopen();
        case.inventory(1, 0);
        let next = issuance(case.generation, 2);
        let replenished = checked(case.owner.issue(&mut case.model, &next, &kind.keys()));
        assert!(replenished.contract_commit().is_some());
        assert_eq!(replenished.bundles().len(), 1);
        let different = replenished.bundles()[0].one_time_key != case.bundles[0].one_time_key;
        assert!(different, "replenishment resurrected a consumed key");
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 3);
        case.reopen();
        case.inventory(2, 1);
        let before = snapshot(&case.model);
        let retry = checked(case.owner.issue(&mut case.model, &next, &kind.keys()));
        assert!(retry.contract_commit().is_none());
        let same = retry.bundles() == replenished.bundles();
        assert!(
            same,
            "unspent latest issuance retry changed its exact bundles"
        );
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn wrong_authenticated_context_or_corrupt_carrier_fences_without_consuming_keys() {
    for kind in [Kind::First, Kind::Recovered] {
        for mode in 0..8 {
            let mut case = Case::new(kind);
            let packet = case.send(84, BODY, true);
            let mut input = case.input(&packet);
            match mode {
                0 => input.operation = checked(CarrierOperationId::from_opaque_bytes([180; 32])),
                1 => input.route.route_epoch = 2,
                2 => input.route.route_handle = OpaqueRouteHandle::from_bytes([181; 32]),
                3 => input.route.recipient_device = DeviceId::from_bytes([182; 32]),
                4 => input.peer = verified(&Source::new().owner),
                5 => input.sender = DeviceId::from_bytes([183; 32]),
                6 => input.conversation = ConversationId::from_bytes([184; 32]),
                7 => {
                    *input.bytes.last_mut().unwrap() ^= 1;
                }
                _ => unreachable!(),
            }
            case.assert_rejected(&input);
            case.reopen();
            case.inventory(1, 1);
            assert_eq!(case.model.local_olm_account().unwrap().revision(), 1);
            assert_eq!(case.model.incoming_commit_handles().len(), 0);
            assert_eq!(case.model.ratchet_handles().len(), 0);
            let valid = checked(case.receive(&case.input(&packet)));
            assert!(!valid.is_duplicate());
            case.verify_stored(&packet, &valid);
        }
    }
}

#[test]
fn invalid_olm_mac_or_device_signature_rolls_back_private_key_consumption() {
    for kind in [Kind::First, Kind::Recovered] {
        for signature in [false, true] {
            let mut case = Case::new(kind);
            let packet = case.send(85, BODY, true);
            let invalid = case.adversarial(&packet, signature);
            case.assert_rejected(&invalid);
            case.reopen();
            case.inventory(1, 1);
            assert_eq!(case.model.local_olm_account().unwrap().revision(), 1);
            let original = checked(case.receive(&case.input(&packet)));
            assert!(!original.is_duplicate());
            case.verify_stored(&packet, &original);
            case.inventory(1, 0);
        }
    }
}

#[test]
fn incoming_public_preflight_refuses_before_private_contact_decoding() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(89, BODY, true);
    let mut input = case.input(&packet);
    input.bytes[0] = 0;
    let Owner::First(owner) = &case.owner else {
        unreachable!()
    };
    let held = owner.unlocked.as_ref().unwrap();
    let wrong_a = [0xa1; 32];
    let wrong_b = [0xa2; 32];
    let wrong_c = [0xa3; 32];
    let wrong_keys = checked(EvidenceStorageKeys::new(&wrong_a, &wrong_b, &wrong_c));
    // A private-contact read using these keys fails with a different error.
    // Canonical refusal must win before that authenticated private read.
    let result = owned_receive::prepare(
        &case.model,
        case.model.anchor(),
        &checked(input.request()),
        &wrong_keys,
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        &held.roles.route,
    );
    assert_eq!(result.err(), Some(EndpointError::CanonicalEnvelopeFailure));
}

#[test]
fn incoming_public_preflight_preserves_fencing_and_valid_retry_for_both_owners() {
    for kind in [Kind::First, Kind::Recovered] {
        for mode in 0..8 {
            let mut case = Case::new(kind);
            let packet = case.send(90, BODY, true);
            let mut input = case.input(&packet);
            assert_eq!(&input.bytes[..7], &[0xa7, 0, 1, 1, 1, 2, 0]);
            match mode {
                0 => input.bytes[0] = 0,
                1 => input.bytes[4] = 2, // Unregistered profile.
                2 => input.bytes[6] = 1, // Unregistered lane.
                3 => input.route.route_handle = OpaqueRouteHandle::from_bytes([191; 32]),
                4 => input.route.expiry = checked(ExpiryBucket::new(901)),
                5 => input.route.recipient_device = DeviceId::from_bytes([192; 32]),
                6 => input.route.recipient_prekey = [193; 32],
                7 => {
                    let carrier = checked(decode_canonical_v1(
                        &input.bytes,
                        CarrierDecodeLimits::default(),
                    ));
                    let envelope = carrier.envelope();
                    let malformed = checked(wobbegong_secure_wire::CarrierEnvelopeV1::new(
                        envelope.profile(),
                        envelope.lane(),
                        envelope.expiry_bucket(),
                        *envelope.opaque_route_handle(),
                        vec![0],
                    ));
                    input.bytes =
                        checked(wobbegong_secure_wire::encode_v1(&malformed)).into_bytes();
                }
                _ => unreachable!(),
            }
            assert!(
                owned_receive::preflight(
                    &checked(input.request()),
                    case.owner.device(),
                    case.owner.history(),
                )
                .is_err()
            );
            case.assert_rejected(&input);
            case.reopen();
            case.inventory(1, 1);
            let valid = checked(case.receive(&case.input(&packet)));
            assert!(!valid.is_duplicate());
            case.verify_stored(&packet, &valid);
        }
    }
}

#[test]
fn incoming_constructor_refusal_and_locked_owner_never_implicitly_unlock() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(86, BODY, true);
        let before = snapshot(&case.model);
        let mut expired = case.input(&packet);
        expired.current = expired.route.expiry();
        assert_eq!(expired.request().err(), Some(EndpointError::InvalidRoute));
        let mut direction = case.input(&packet);
        direction.route.direction = RouteDirection::Inbound;
        assert_eq!(direction.request().err(), Some(EndpointError::InvalidRoute));
        let mut empty = case.input(&packet);
        empty.bytes.clear();
        assert_eq!(empty.request().err(), Some(EndpointError::EnvelopeBounds));
        let mut boundary = case.input(&packet);
        boundary.bytes.resize(crate::MAX_SEALED_DELIVERY_BYTES, 0);
        assert!(boundary.request().is_ok());
        boundary.bytes.push(0);
        assert_eq!(
            boundary.request().err(),
            Some(EndpointError::EnvelopeBounds)
        );
        // Oversized input refuses before route validation or any owner work.
        boundary.current = boundary.route.expiry();
        assert_eq!(
            boundary.request().err(),
            Some(EndpointError::EnvelopeBounds)
        );
        same_snapshot(&case.model, &before);
        case.inventory(1, 1);
        case.owner.lock();
        case.owner.assert_cleared(false);
        assert_eq!(
            case.receive(&case.input(&packet)).err(),
            Some(match kind {
                Kind::First => Failure::First(FirstDeviceError::Unavailable),
                Kind::Recovered => Failure::Recovered(RecoveredDeviceError::Unavailable),
            })
        );
        case.owner.assert_cleared(false);
        same_snapshot(&case.model, &before);
        case.reopen();
        let applied = checked(case.receive(&case.input(&packet)));
        assert!(!applied.is_duplicate());
    }
}

fn prepared_first(case: &Case, input: &Input) -> owned_receive::PreparedOwnedIncoming {
    let Owner::First(owner) = &case.owner else {
        panic!("first-owner scoped preparation fixture")
    };
    let held = owner.unlocked.as_ref().unwrap();
    checked(owned_receive::prepare(
        &case.model,
        case.model.anchor(),
        &checked(input.request()),
        &storage_keys(),
        &OwnedSender {
            account: &held.roles.olm,
            authorization: &held.roles.authorization,
            history: &held.history,
            device: held.roles.device,
        },
        &held.roles.route,
    ))
}

#[test]
fn dropped_or_stale_receive_preparation_never_consumes_the_persisted_private_key() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(87, BODY, true);
    let input = case.input(&packet);
    let before = snapshot(&case.model);
    drop(prepared_first(&case, &input));
    same_snapshot(&case.model, &before);
    let mut abandoned = prepared_first(&case, &input);
    assert!(abandoned.take_transaction().is_some());
    assert!(abandoned.finish(None).is_err());
    same_snapshot(&case.model, &before);
    let mut stale = prepared_first(&case, &input);
    let transaction = stale.take_transaction().unwrap();
    let unrelated = checked(RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(240))],
    ));
    let unrelated_commit = checked(case.model.transact(unrelated));
    let after_unrelated = snapshot(&case.model);
    assert_eq!(
        case.model.transact(transaction),
        Err(RepositoryError::StaleGeneration)
    );
    assert!(stale.finish(Some(unrelated_commit)).is_err());
    same_snapshot(&case.model, &after_unrelated);
    case.reopen();
    case.inventory(1, 1);
    let applied = checked(case.receive(&input));
    assert!(!applied.is_duplicate());
    case.verify_stored(&packet, &applied);
    case.inventory(1, 0);
}

// Returns only still-encrypted inner Olm bytes from a genuine first-owner path.
fn first_inner(case: &Case, packet: &Packet) -> Zeroizing<Vec<u8>> {
    let Owner::First(owner) = &case.owner else {
        panic!("first-owner scoped path fixture")
    };
    let carrier = checked(decode_canonical_v1(
        &packet.bytes,
        CarrierDecodeLimits::default(),
    ));
    let path = checked(decode_canonical_path_hpke_frame_v1(
        carrier.envelope().exact_canonical_ciphertext_bytes(),
        MAX_PATH_HPKE_FRAME_BYTES_V1,
    ));
    let encapsulated = checked(<RouteKem as KemTrait>::EncappedKey::from_bytes(
        &path.encapsulated_key(),
    ));
    Zeroizing::new(checked(single_shot_open::<RouteAead, RouteKdf, RouteKem>(
        &OpModeR::Base,
        &owner.unlocked.as_ref().unwrap().roles.route,
        &encapsulated,
        &route_info(&case.routes[0]),
        path.ciphertext(),
        &route_aad(packet.operation, &case.routes[0]),
    )))
}

#[test]
fn exact_inner_rewrapped_with_fresh_authenticated_path_retains_original_receipt() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(88, BODY, true);
    let inner = first_inner(&case, &packet);
    let original = checked(case.receive(&case.input(&packet)));
    let mut rewrapped = case.input(&packet);
    rewrapped.route.route_epoch = 2;
    rewrapped.route.route_handle = OpaqueRouteHandle::from_bytes([191; 32]);
    rewrapped.operation = checked(CarrierOperationId::from_opaque_bytes([192; 32]));
    let submission = checked(prepare_submission(
        rewrapped.operation,
        &rewrapped.route,
        &inner,
    ));
    rewrapped.bytes = submission.ciphertext().as_bytes().to_vec();
    let changed = rewrapped.bytes != packet.bytes;
    assert!(changed, "fresh path must change the outer carrier bytes");
    let before = snapshot(&case.model);
    same_outcome(&original, &checked(case.receive(&rewrapped)));
    same_snapshot(&case.model, &before);
    case.reopen();
    same_outcome(&original, &checked(case.receive(&rewrapped)));
    same_snapshot(&case.model, &before);
    rewrapped.conversation = ConversationId::from_bytes([193; 32]);
    case.assert_rejected(&rewrapped);
    case.reopen();
    rewrapped.conversation = ConversationId::from_bytes([41; 32]);
    same_outcome(&original, &checked(case.receive(&rewrapped)));
    same_snapshot(&case.model, &before);
}

#[test]
fn genuine_reply_uses_committed_incoming_session_without_sender_prekey_account() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(89, BODY, true);
    checked(case.receive(&case.input(&packet)));
    assert!(case.sender.repository.local_olm_account().is_none());
    let reply_route = route(
        case.sender.owner.manifest().unwrap(),
        case.sender.owner.local_device().unwrap(),
        194,
    );
    let Owner::First(receiver) = &mut case.owner else {
        unreachable!()
    };
    let receiver_device = receiver.local_device().unwrap();
    let expected_event = signed_event(receiver, 90, NEXT_BODY);
    let routes = [reply_route.clone()];
    let request = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([90; 32]),
        receiver.manifest().unwrap().generation(),
        NEXT_BODY,
        verified(&case.sender.owner),
        checked(ExpiryBucket::new(800)),
        &routes,
        &[],
        800,
    ));
    let anchor = case.model.anchor();
    let reply = checked(receiver.prepare_and_commit_dm_v1(
        &mut case.model,
        anchor,
        &request,
        &storage_keys(),
    ));
    assert_eq!(reply.submissions().len(), 1);
    assert!(!reply.may_report_local_durable());
    assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    let submission = &reply.submissions()[0];
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        case.receiver_contact,
        receiver_device,
        checked(ExpiryBucket::new(800)),
        &reply_route,
        submission.durable_operation_id(),
        submission.ciphertext().as_bytes(),
    ));
    let anchor = case.sender.repository.anchor();
    let applied_reply = checked(case.sender.owner.receive_and_commit_dm_v1(
        &mut case.sender.repository,
        anchor,
        &request,
        &storage_keys(),
    ));
    assert!(!applied_reply.is_duplicate());
    assert!(!applied_reply.may_report_local_durable());
    assert!(case.sender.repository.local_olm_account().is_none());
    let same_digest = applied_reply.canonical_event_digest() == reply.canonical_event_digest();
    assert!(same_digest, "reply canonical event digest changed");
    let receipt = case
        .sender
        .repository
        .incoming_commit(checked(event_replay_claim(&expected_event)))
        .unwrap();
    assert_eq!(receipt.ratchet_version(), 2);
    assert!(receipt.first_use_prekey_claim().is_none());
    assert!(receipt.local_account_revision().is_none());
    let (plaintext, _capability) = checked(open_content_for_recovery_digest(
        applied_reply.content_handle(),
        case.sender
            .repository
            .encrypted_content(applied_reply.content_handle())
            .unwrap(),
        applied_reply.canonical_event_digest(),
        &storage_keys(),
    ));
    let actual = checked(decode_canonical_dm_text_v1(
        &plaintext,
        DmTextDecodeLimits::default(),
    ))
    .to_event();
    let same_event = actual == expected_event;
    assert!(
        same_event,
        "reply persisted a different authenticated event"
    );
    let before = snapshot(&case.sender.repository);
    case.sender = Source::restored(&case.sender.repository);
    let anchor = case.sender.repository.anchor();
    let retry = checked(case.sender.owner.receive_and_commit_dm_v1(
        &mut case.sender.repository,
        anchor,
        &request,
        &storage_keys(),
    ));
    same_outcome(&applied_reply, &retry);
    same_snapshot(&case.sender.repository, &before);
}

#[test]
fn incoming_evidence_does_not_open_production_gates() {
    for enabled in [
        crate::integration_evidence::PRODUCTION_OWNED_INCOMING_ENABLED,
        crate::integration_evidence::PRODUCTION_OWNED_PREKEY_ISSUANCE_ENABLED,
        crate::integration_evidence::PRODUCTION_OWNED_DM_ENABLED,
        crate::integration_evidence::PRODUCTION_REMOTE_SEND_ENABLED,
    ] {
        assert!(!std::hint::black_box(enabled));
    }
}

#[test]
fn reordered_initial_wrappers_consume_one_key_and_apply_each_event_once() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packets = [
            case.send(141, BODY, true),
            case.send(142, NEXT_BODY, false),
            case.send(143, BODY, false),
        ];
        for (version, index) in [2, 0, 1].into_iter().enumerate() {
            let input = case.input(&packets[index]);
            let result = checked(case.receive(&input));
            assert!(!result.is_duplicate());
            case.verify_stored(&packets[index], &result);
            assert_eq!(
                case.receipt(&packets[index]).ratchet_version(),
                version as u64 + 1
            );
            assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
            case.reopen();
            case.inventory(1, 0);
            let before = snapshot(&case.model);
            same_outcome(&result, &checked(case.receive(&input)));
            same_snapshot(&case.model, &before);
        }
        assert_eq!(case.model.incoming_commit_handles().len(), 3);
        assert_eq!(case.model.ratchet_handles().len(), 1);
    }
}

fn rewrap_inner(case: &Case, packet: &Packet, inner: &[u8]) -> Input {
    let mut input = case.input(packet);
    let submission = checked(prepare_submission(input.operation, &input.route, inner));
    input.bytes = submission.ciphertext().as_bytes().to_vec();
    input
}

#[test]
fn genuinely_reencrypted_logical_replay_cannot_advance_committed_state() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(155, BODY, true);
        let before_initial = snapshot(&case.model);
        let original = checked(case.receive(&case.input(&packet)));

        // Encrypt the same signed logical event at the NEXT valid ratchet
        // position in a disposable genuine sender session. The persisted sender
        // stays unchanged, so a later distinct event can still use this position.
        let held = case.sender.owner.unlocked.as_ref().unwrap();
        let mut endpoint = checked(crate::integration_evidence::owned_dm::discover(
            &case.sender.repository,
            &OwnedSender {
                account: &held.roles.olm,
                authorization: &held.roles.authorization,
                history: &held.history,
                device: held.roles.device,
            },
            case.owner.history(),
            &storage_keys(),
        ));
        let event = signed_event(&case.sender.owner, 155, BODY);
        let canonical = Zeroizing::new(encode_dm_text_event(&event));
        let message = checked(
            endpoint
                .sessions
                .get_mut(&case.owner.device())
                .unwrap()
                .session
                .encrypt(&canonical),
        );
        let (message_type, native) = message.to_parts();
        let frame = checked(encode_olm_message_frame_v1(message_type, &native));
        let changed = rewrap_inner(&case, &packet, frame.as_bytes());
        assert!(
            changed.bytes != packet.bytes,
            "ciphertext must actually differ"
        );

        // Positive control proves this ciphertext has valid framing, private
        // key/session possession, MAC and event signature, not merely a reject.
        let mut fresh = checked(decode_snapshot_v1(&before_initial, case.model.profile()));
        let mut fresh_owner = Owner::restored(kind, &fresh);
        let expected = fresh.anchor();
        let valid = checked(fresh_owner.receive(
            &mut fresh,
            expected,
            &checked(changed.request()),
            &kind.keys(),
        ));
        assert!(!valid.is_duplicate());
        assert!(
            valid.canonical_event_digest() == original.canonical_event_digest(),
            "positive replay control changed logical event"
        );

        case.assert_rejected(&changed);
        case.reopen();
        let retry = checked(case.receive(&case.input(&packet)));
        same_outcome(&original, &retry);
        let next = case.send(156, NEXT_BODY, false);
        let applied = checked(case.receive(&case.input(&next)));
        case.verify_stored(&next, &applied);
        assert_eq!(case.model.incoming_commit_handles().len(), 2);
        assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    }
}

#[test]
fn failed_new_ratchet_authentication_never_changes_the_committed_session() {
    let mut case = Case::new(Kind::First);
    let first = case.send(144, BODY, true);
    checked(case.receive(&case.input(&first)));
    let next = case.send(145, NEXT_BODY, false);
    let inner = first_inner(&case, &next);
    let frame = checked(
        crate::integration_evidence::decode_canonical_olm_message_frame_v1(
            &inner,
            crate::integration_evidence::MAX_OLM_MESSAGE_FRAME_BYTES_V1,
        ),
    );
    let OlmMessage::PreKey(original) = checked(OlmMessage::from_parts(
        frame.message_type(),
        frame.native_bytes(),
    )) else {
        panic!("genuine one-way wrapper changed kind");
    };
    let mut altered = original.message().to_bytes();
    // Pinned canonical native message prefix: version, field 1, key length 32.
    assert_eq!(&altered[..3], &[3, 0x0a, 32]);
    let foreign = Account::new().curve25519_key();
    assert_ne!(foreign, original.message().ratchet_key());
    altered[3..35].copy_from_slice(&foreign.to_bytes());
    let invalid = checked(OlmMessage::from_parts(1, &altered));
    let OlmMessage::Normal(invalid) = invalid else {
        unreachable!();
    };
    assert_eq!(invalid.ratchet_key(), foreign);
    let frame = checked(encode_olm_message_frame_v1(1, &altered));
    case.assert_rejected(&rewrap_inner(&case, &next, frame.as_bytes()));
    case.reopen();
    case.inventory(1, 0);
    let result = checked(case.receive(&case.input(&next)));
    case.verify_stored(&next, &result);
    assert_eq!(case.model.local_olm_account().unwrap().revision(), 2);
    assert_eq!(case.receipt(&next).ratchet_version(), 2);
}

#[test]
fn altered_initial_outer_keys_cannot_reuse_an_existing_session() {
    for part in 0..3 {
        let mut case = Case::new(Kind::First);
        let first = case.send(146, BODY, true);
        checked(case.receive(&case.input(&first)));
        let next = case.send(147, NEXT_BODY, false);
        let inner = first_inner(&case, &next);
        let frame = checked(
            crate::integration_evidence::decode_canonical_olm_message_frame_v1(
                &inner,
                crate::integration_evidence::MAX_OLM_MESSAGE_FRAME_BYTES_V1,
            ),
        );
        let OlmMessage::PreKey(original) = checked(OlmMessage::from_parts(
            frame.message_type(),
            frame.native_bytes(),
        )) else {
            panic!("genuine one-way wrapper changed kind");
        };
        let message = original.message().to_bytes();
        let native = original.to_bytes();
        let inner_offset = native
            .windows(message.len())
            .position(|bytes| bytes == message)
            .unwrap();
        let key = match part {
            0 => original.identity_key(),
            1 => original.base_key(),
            _ => original.one_time_key(),
        }
        .to_bytes();
        let offsets: Vec<_> = native[..inner_offset]
            .windows(32)
            .enumerate()
            .filter_map(|(offset, bytes)| (bytes == key).then_some(offset))
            .collect();
        assert_eq!(offsets.len(), 1);
        let mut altered = native;
        altered[offsets[0]..offsets[0] + 32]
            .copy_from_slice(&Account::new().curve25519_key().to_bytes());
        let OlmMessage::PreKey(parsed) = checked(OlmMessage::from_parts(0, &altered)) else {
            unreachable!();
        };
        assert!(
            parsed.message().to_bytes() == message,
            "fixture changed the authenticated inner message"
        );
        let frame = checked(encode_olm_message_frame_v1(0, &altered));
        case.assert_rejected(&rewrap_inner(&case, &next, frame.as_bytes()));
        case.reopen();
        let result = checked(case.receive(&case.input(&next)));
        case.verify_stored(&next, &result);
    }
}

#[test]
fn expired_prekey_can_reconcile_retained_inner_but_cannot_admit_a_new_event() {
    let mut case = Case::new(Kind::First);
    let first = case.send(148, BODY, true);
    let inner = first_inner(&case, &first);
    let next = case.send(149, NEXT_BODY, false);
    let next_inner = first_inner(&case, &next);
    let original = checked(case.receive(&case.input(&first)));
    let mut input = case.input(&first);
    input.current = checked(ExpiryBucket::new(1_000));
    input.route.expiry = checked(ExpiryBucket::new(2_000));
    input.operation = checked(CarrierOperationId::from_opaque_bytes([198; 32]));
    let wrapped = checked(prepare_submission(input.operation, &input.route, &inner));
    input.bytes = wrapped.ciphertext().as_bytes().to_vec();
    let before = snapshot(&case.model);
    same_outcome(&original, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
    let wrapped = checked(prepare_submission(
        input.operation,
        &input.route,
        &next_inner,
    ));
    input.bytes = wrapped.ciphertext().as_bytes().to_vec();
    case.assert_rejected(&input);
    case.reopen();
    let wrapped = checked(prepare_submission(input.operation, &input.route, &inner));
    input.bytes = wrapped.ciphertext().as_bytes().to_vec();
    same_outcome(&original, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
}
