//! Portable restored-role outbound evidence, not native custody or receiving.
//! Peer prekeys and inbound sessions are test-owned cryptographic controls.
#[path = "client_message_send_tests.rs"]
mod draft_commit;
#[path = "retained_inner_tests.rs"]
mod retained_inner;
#[path = "route_bundle_tests.rs"]
mod route_bundles;
#[path = "owned_route_issuance_tests.rs"]
mod route_issuance;
#[path = "owned_route_tests.rs"]
mod stored_routes;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_dm_admission_tests.rs"]
mod dm_admission;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_carrier_admission_tests.rs"]
mod carrier_admission;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[test]
fn carrier_dispatch_dm_requires_authenticated_retained_original_without_effects() {
    use crate::integration_evidence::owned_dm::{OwnedSender, retained_for_dispatch};
    use wobbegong_carrier_api::{DurableOperationId, SealedSubmission};

    fn retained(
        case: &Case,
        plan: &Plan,
        operation: DurableOperationId,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<SealedSubmission, EndpointError> {
        let request = OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            plan.event,
            plan.generation,
            &plan.body,
            verified(&case.peer.owner),
            ExpiryBucket::new(800).unwrap(),
            &plan.routes,
            &plan.bootstrap,
            800,
        )?;
        let Owner::First(owner) = &case.owner else {
            panic!("first-owner fixture")
        };
        let held = owner.unlocked.as_ref().unwrap();
        retained_for_dispatch(
            &case.model,
            case.model.anchor(),
            &request,
            keys,
            &OwnedSender {
                account: &held.roles.olm,
                authorization: &held.roles.authorization,
                history: &held.history,
                device: held.roles.device,
            },
            operation,
        )
    }

    let mut case = Case::new(Kind::First, true);
    let plan = case.plan(227, "public retained dispatch authentication fixture", true);
    let wrong = DurableOperationId::from_opaque_bytes([0x71; 32]).unwrap();
    let before = snapshot(&case.model);
    assert!(retained(&case, &plan, wrong, &storage_keys()).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    let committed = case.apply(&plan).unwrap();
    case.restart();
    let original = &committed.submissions()[0];
    let operation = original.durable_operation_id();
    let before = snapshot(&case.model);
    assert_eq!(
        &retained(&case, &plan, operation, &storage_keys()).unwrap(),
        original
    );
    assert!(retained(&case, &plan, wrong, &storage_keys()).is_err());
    assert!(retained(&case, &plan, operation, &target_keys()).is_err());
    let mut changed = plan.clone();
    changed.body.push('!');
    assert!(retained(&case, &changed, operation, &storage_keys()).is_err());
    changed = plan.clone();
    changed.event = EventId::from_bytes([228; 32]);
    assert!(retained(&case, &changed, operation, &storage_keys()).is_err());
    assert_snapshot_unchanged(&case.model, &before);
}

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-supervised-carrier-evidence"
))]
#[test]
fn file_export_route_requires_one_exact_visible_tuple() {
    let mut case = Case::new(Kind::First, true);
    let plan = case.plan(229, "private file export route selector fixture", true);
    let committed = case.apply(&plan).unwrap();
    let submission = &committed.submissions()[0];
    let original = plan.routes[0].clone();

    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &plan.routes,
        &plan.bootstrap,
        800,
    )
    .unwrap();
    assert!(
        request.file_export_route(submission).unwrap().eq(&original),
        "file export selected a different full route"
    );

    let mut missing_handle = original.route_handle().to_bytes();
    missing_handle[0] ^= 1;
    let missing = vec![
        RecipientRoute::from_parts(
            original.recipient_device(),
            original.recipient_prekey(),
            original.route_epoch(),
            original.direction(),
            OpaqueRouteHandle::from_bytes(missing_handle),
            original.lane(),
            original.expiry(),
        )
        .unwrap(),
    ];
    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &missing,
        &plan.bootstrap,
        800,
    )
    .unwrap();
    assert!(matches!(
        request.file_export_route(submission),
        Err(EndpointError::InvalidRoute)
    ));

    let Owner::First(owner) = &case.owner else {
        unreachable!()
    };
    let held = owner.unlocked.as_ref().unwrap();
    let alternate_key = RouteKem::sk_to_pk(&held.roles.route)
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap();
    let alternate = RecipientRoute::from_parts(
        held.roles.device,
        alternate_key,
        original.route_epoch() + 1,
        original.direction(),
        original.route_handle(),
        original.lane(),
        original.expiry(),
    )
    .unwrap();
    assert!(
        alternate.recipient_device() != original.recipient_device()
            && alternate.recipient_prekey() != original.recipient_prekey()
            && alternate.route_epoch() != original.route_epoch(),
        "ambiguous selector control did not differ in every hidden route field"
    );

    // Structural selector regression only: these two-route requests are not a
    // valid multi-device preparation fixture and confer no export authority.
    for routes in [
        vec![original.clone(), alternate.clone()],
        vec![alternate, original],
    ] {
        let request = OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            plan.event,
            plan.generation,
            &plan.body,
            verified(&case.peer.owner),
            ExpiryBucket::new(800).unwrap(),
            &routes,
            &plan.bootstrap,
            800,
        )
        .unwrap();
        assert!(matches!(
            request.file_export_route(submission),
            Err(EndpointError::InvalidRoute)
        ));
    }
}

use super::*;
use crate::integration_evidence::{
    AtomicDmEvidenceCommit, DmTextDecodeLimits, MAX_OLM_MESSAGE_FRAME_BYTES_V1,
    MAX_PATH_HPKE_FRAME_BYTES_V1, OlmOneTimePrekeyBundleV1, OwnedDmRequestV1,
    OwnedPrekeyIssueRequestV1, RecoveredDeviceError, RecoveredDeviceUnlockStateV1,
    RecoveredDeviceUnlockV1, RouteAead, RouteKdf, decode_canonical_dm_text_v1,
    decode_canonical_olm_message_frame_v1, decode_canonical_path_hpke_frame_v1, route_aad,
    route_info,
};
use crate::{ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use hpke::{OpModeR, single_shot_open};
use vodozemac::{
    Curve25519PublicKey,
    olm::{OlmMessage, Session, SessionConfig},
};
use wobbegong_secure_wire::{DecodeLimits as CarrierDecodeLimits, decode_canonical_v1};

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
enum SendError {
    First(FirstDeviceError),
    Recovered(RecoveredDeviceError),
}

impl Owner {
    fn restored(kind: Kind, model: &RepositoryContractModel) -> Self {
        let keys = kind.keys();
        match kind {
            Kind::First => {
                let mut owner = FirstDeviceUnlockV1::locked();
                owner.unlock(model, model.anchor(), Some(&keys)).unwrap();
                Self::First(Box::new(owner))
            }
            Kind::Recovered => {
                let mut owner = RecoveredDeviceUnlockV1::locked();
                owner.unlock(model, model.anchor(), Some(&keys)).unwrap();
                Self::Recovered(Box::new(owner))
            }
        }
    }

    fn manifest(&self) -> &DeviceManifest {
        match self {
            Self::First(owner) => owner.manifest().unwrap(),
            Self::Recovered(owner) => owner.manifest().unwrap(),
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
                assert!(owner.manifest().is_none());
                assert!(owner.identity_history().is_none());
                assert!(owner.local_device().is_none());
            }
        }
    }
}

#[derive(Clone)]
struct Plan {
    expected: StoreAnchor,
    event: EventId,
    generation: u64,
    body: String,
    routes: Vec<RecipientRoute>,
    bootstrap: Vec<OlmOneTimePrekeyBundleV1>,
}

struct Case {
    kind: Kind,
    model: RepositoryContractModel,
    owner: Owner,
    peer: Source,
    route: RecipientRoute,
    bundle: OlmOneTimePrekeyBundleV1,
    // Receiver state only. No sender ratchet handle or endpoint is retained.
    inbound: Option<Session>,
}

impl Case {
    fn new(kind: Kind, pin: bool) -> Self {
        let model = match kind {
            Kind::First => Source::new().repository,
            Kind::Recovered => recovered_fixture().1,
        };
        let owner = Owner::restored(kind, &model);
        let mut peer = Source::new();
        let issuance = OwnedPrekeyIssueRequestV1::new(
            1,
            1,
            1,
            ExpiryBucket::new(1_000).unwrap(),
            ExpiryBucket::new(500).unwrap(),
        )
        .unwrap();
        let anchor = peer.repository.anchor();
        let issued = peer
            .owner
            .issue_prekeys_v1(&mut peer.repository, anchor, &issuance, &storage_keys())
            .unwrap();
        let bundle = issued.bundles()[0].clone();
        let held = peer.owner.unlocked.as_ref().unwrap();
        let route_public = RouteKem::sk_to_pk(&held.roles.route);
        let route = RecipientRoute::from_parts(
            held.roles.device,
            route_public.to_bytes().as_slice().try_into().unwrap(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([71; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        let mut result = Self {
            kind,
            model,
            owner,
            peer,
            route,
            bundle,
            inbound: None,
        };
        if pin {
            result.pin();
        }
        result
    }

    fn pin(&mut self) {
        let expected = self.model.anchor();
        retain_pinned_contact_history_v2(
            &mut self.model,
            expected,
            verified(&self.peer.owner),
            self.peer.owner.identity_history().unwrap(),
            None,
            &self.kind.keys(),
        )
        .unwrap();
    }

    fn plan(&self, id: u8, body: &str, bootstrap: bool) -> Plan {
        Plan {
            expected: self.model.anchor(),
            event: EventId::from_bytes([id; 32]),
            generation: self.owner.manifest().generation(),
            body: body.to_owned(),
            routes: vec![self.route.clone()],
            bootstrap: if bootstrap {
                vec![self.bundle.clone()]
            } else {
                vec![]
            },
        }
    }

    fn apply(&mut self, plan: &Plan) -> Result<AtomicDmEvidenceCommit, SendError> {
        self.apply_with_keys(plan, &self.kind.keys())
    }

    fn apply_with_keys(
        &mut self,
        plan: &Plan,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<AtomicDmEvidenceCommit, SendError> {
        let request = OwnedDmRequestV1::new(
            ConversationId::from_bytes([41; 32]),
            plan.event,
            plan.generation,
            &plan.body,
            verified(&self.peer.owner),
            ExpiryBucket::new(800).unwrap(),
            &plan.routes,
            &plan.bootstrap,
            800,
        )
        .unwrap();
        match &mut self.owner {
            Owner::First(owner) => owner
                .prepare_and_commit_dm_v1(&mut self.model, plan.expected, &request, keys)
                .map_err(SendError::First),
            Owner::Recovered(owner) => owner
                .prepare_and_commit_dm_v1(&mut self.model, plan.expected, &request, keys)
                .map_err(SendError::Recovered),
        }
    }

    fn restart(&mut self) {
        self.owner.lock();
        self.model = reopened(&self.model);
        self.owner = Owner::restored(self.kind, &self.model);
    }

    fn assert_refused(&mut self, plan: &Plan) {
        let before = snapshot(&self.model);
        let versions_before = versions(&self.model);
        assert!(self.apply(plan).is_err());
        assert_snapshot_unchanged(&self.model, &before);
        assert_eq!(versions(&self.model), versions_before);
        self.owner.assert_cleared(true);
        self.owner.lock();
        self.owner.assert_cleared(true);
    }

    fn decrypt_and_verify(&mut self, commit: &AtomicDmEvidenceCommit, plan: &Plan) {
        assert_eq!(commit.submissions().len(), 1);
        assert!(!commit.may_report_local_durable());
        assert_eq!(commit.contract_commit().anchor(), self.model.anchor());
        assert!(
            self.model
                .recovery_catalog_record(commit.content_handle())
                .is_some()
        );
        let submission = &commit.submissions()[0];
        let carrier = decode_canonical_v1(
            submission.ciphertext().as_bytes(),
            CarrierDecodeLimits::default(),
        )
        .unwrap();
        let path = decode_canonical_path_hpke_frame_v1(
            carrier.envelope().exact_canonical_ciphertext_bytes(),
            MAX_PATH_HPKE_FRAME_BYTES_V1,
        )
        .unwrap();
        let encapsulated =
            <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
        let held = self.peer.owner.unlocked.as_mut().unwrap();
        let inner = Zeroizing::new(
            single_shot_open::<RouteAead, RouteKdf, RouteKem>(
                &OpModeR::Base,
                &held.roles.route,
                &encapsulated,
                &route_info(&self.route),
                path.ciphertext(),
                &route_aad(submission.durable_operation_id(), &self.route),
            )
            .unwrap(),
        );
        let frame =
            decode_canonical_olm_message_frame_v1(&inner, MAX_OLM_MESSAGE_FRAME_BYTES_V1).unwrap();
        let message = OlmMessage::from_parts(frame.message_type(), frame.native_bytes()).unwrap();
        let plaintext = if let Some(session) = self.inbound.as_mut() {
            session.decrypt(&message).unwrap()
        } else {
            let OlmMessage::PreKey(prekey) = message else {
                panic!("first owned DM must establish the peer's Olm session");
            };
            let sender = self.owner.manifest().device(self.owner.device()).unwrap();
            let inbound = held
                .roles
                .olm
                .create_inbound_session(
                    SessionConfig::version_1(),
                    Curve25519PublicKey::from_bytes(sender.credential().keys().olm_curve25519()),
                    &prekey,
                )
                .unwrap();
            self.inbound = Some(inbound.session);
            inbound.plaintext
        };
        let plaintext = Zeroizing::new(plaintext);
        let event = decode_canonical_dm_text_v1(&plaintext, DmTextDecodeLimits::default())
            .unwrap()
            .to_event();
        assert_eq!(event.conversation_id, ConversationId::from_bytes([41; 32]));
        assert_eq!(event.event_id, plan.event);
        assert_eq!(event.author_identity, self.owner.manifest().identity_root());
        assert_eq!(event.author_device, self.owner.device());
        assert_eq!(event.author_manifest_generation, plan.generation);
        assert_eq!(event.body(), plan.body);
        let statement = dm_text_authorization_statement(
            event.conversation_id,
            event.event_id,
            event.author_identity,
            event.author_device,
            event.author_manifest_generation,
            event.body(),
        )
        .unwrap();
        verify_device_authorization(
            self.owner.manifest(),
            self.owner.device(),
            &statement,
            event.authorization_signature,
        )
        .unwrap();
        let digest: [u8; 32] = Sha256::digest(&plaintext).into();
        assert_eq!(digest, commit.canonical_event_digest());
    }
}

fn versions(model: &RepositoryContractModel) -> Vec<u64> {
    model
        .ratchet_handles()
        .map(|handle| model.ratchet_version(handle).unwrap())
        .collect()
}

fn assert_snapshot_unchanged(model: &RepositoryContractModel, before: &[u8]) {
    let unchanged = snapshot(model) == before;
    assert!(
        unchanged,
        "model changed during refused or retained operation"
    );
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

#[test]
fn genuine_first_device_send_decrypts_registered_hpke_and_olm_frames() {
    let mut case = Case::new(Kind::First, true);
    let plan = case.plan(201, "public first-device outbound fixture", true);
    let commit = case.apply(&plan).unwrap();
    case.decrypt_and_verify(&commit, &plan);
    assert_eq!(versions(&case.model), vec![1]);
}

#[test]
fn genuine_ordinary_recovered_send_decrypts_with_its_device_authorization() {
    let mut case = Case::new(Kind::Recovered, true);
    let device = case.owner.manifest().device(case.owner.device()).unwrap();
    assert!(!device.is_revoked());
    assert!(!device.is_recovery_capable());
    let plan = case.plan(202, "public ordinary recovered outbound fixture", true);
    let commit = case.apply(&plan).unwrap();
    case.decrypt_and_verify(&commit, &plan);
    assert_eq!(versions(&case.model), vec![1]);
}

#[test]
fn snapshot_restart_discovers_sender_sessions_without_handles_or_bootstrap() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let first = case.plan(203, "public before snapshot", true);
        let commit = case.apply(&first).unwrap();
        case.decrypt_and_verify(&commit, &first);
        case.restart();
        let second = case.plan(204, "public after snapshot", false);
        assert_eq!(second.bootstrap.len(), 0);
        let commit = case.apply(&second).unwrap();
        case.decrypt_and_verify(&commit, &second);
        assert_eq!(versions(&case.model), vec![2]);
    }
}

#[test]
fn retained_retry_preserves_exact_bytes_anchor_and_version_after_restart() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(205, "public exact retained retry", true);
        let original = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&original, &plan);
        case.restart();
        plan.expected = case.model.anchor();
        let before = snapshot(&case.model);
        let with_original_bootstrap = case.apply(&plan).unwrap();
        exact_commit(&original, &with_original_bootstrap);
        plan.bootstrap.clear();
        let without_bootstrap = case.apply(&plan).unwrap();
        exact_commit(&original, &without_bootstrap);
        assert_snapshot_unchanged(&case.model, &before);
        assert_eq!(versions(&case.model), vec![1]);
    }
}

#[test]
fn retained_event_rejects_changed_body_and_changed_route_without_mutation() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let plan = case.plan(206, "public immutable retained intent", true);
        let commit = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&commit, &plan);
        let mut changed = plan.clone();
        changed.expected = case.model.anchor();
        changed.body.push_str(" altered");
        case.assert_refused(&changed);
        case.restart();
        changed = plan.clone();
        changed.expected = case.model.anchor();
        let route = &case.route;
        changed.routes = vec![
            RecipientRoute::from_parts(
                route.recipient_device(),
                route.recipient_prekey(),
                route.route_epoch(),
                route.direction(),
                OpaqueRouteHandle::from_bytes([72; 32]),
                route.lane(),
                route.expiry(),
            )
            .unwrap(),
        ];
        case.assert_refused(&changed);
        case.restart();
        let mut exact = plan.clone();
        exact.expected = case.model.anchor();
        exact.bootstrap.clear();
        exact_commit(&commit, &case.apply(&exact).unwrap());
    }
}

#[test]
fn unpinned_peer_refuses_then_authentic_strong_pin_allows_same_send() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, false);
        let mut plan = case.plan(207, "public peer pin requirement", true);
        case.assert_refused(&plan);
        case.pin();
        case.restart();
        plan.expected = case.model.anchor();
        let commit = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&commit, &plan);
    }
}

#[test]
fn wrong_wrapping_keys_refuse_without_losing_authentic_restart_control() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let plan = case.plan(208, "public wrapping-key control", true);
        let correct = kind.keys();
        for wrong in [
            EvidenceStorageKeys::new(&[91; 32], correct.ratchet, correct.content_wrap).unwrap(),
            EvidenceStorageKeys::new(correct.pickle, &[92; 32], correct.content_wrap).unwrap(),
        ] {
            let before = snapshot(&case.model);
            assert!(case.apply_with_keys(&plan, &wrong).is_err());
            assert_snapshot_unchanged(&case.model, &before);
            case.owner.assert_cleared(true);
            case.restart();
        }
        let commit = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&commit, &plan);
    }
}

#[test]
fn stale_anchor_refuses_then_current_authenticated_anchor_succeeds() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, false);
        let mut plan = case.plan(209, "public exact anchor requirement", true);
        case.pin();
        assert_ne!(plan.expected, case.model.anchor());
        case.assert_refused(&plan);
        case.restart();
        plan.expected = case.model.anchor();
        let commit = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&commit, &plan);
    }
}

#[test]
fn supplied_keys_never_implicitly_unlock_a_locked_owner() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let plan = case.plan(210, "public explicit unlock control", true);
        case.owner.lock();
        let before = snapshot(&case.model);
        let expected = match kind {
            Kind::First => SendError::First(FirstDeviceError::Unavailable),
            Kind::Recovered => SendError::Recovered(RecoveredDeviceError::Unavailable),
        };
        assert_eq!(case.apply(&plan).unwrap_err(), expected);
        case.owner.assert_cleared(false);
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let commit = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&commit, &plan);
    }
}

#[test]
fn unused_bootstrap_on_new_event_refuses_without_advancing_committed_session() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let first = case.plan(211, "public first prekey use", true);
        let commit = case.apply(&first).unwrap();
        case.decrypt_and_verify(&commit, &first);
        let mut next = case.plan(212, "public established-session send", true);
        case.assert_refused(&next);
        assert_eq!(versions(&case.model), vec![1]);
        case.restart();
        next.bootstrap.clear();
        let commit = case.apply(&next).unwrap();
        case.decrypt_and_verify(&commit, &next);
        assert_eq!(versions(&case.model), vec![2]);
    }
}

#[test]
fn exact_old_compose_context_survives_real_author_enrollment_but_not_new_event() {
    let mut case = Case::new(Kind::First, true);
    let mut plan = case.plan(213, "public immutable compose generation", true);
    let original = case.apply(&plan).unwrap();
    case.decrypt_and_verify(&original, &plan);
    let mut source = Source::restored(&case.model);
    source.live(217, "public enrollment selection fixture", true);
    let (_, offer, selection) = target();
    source.export(&offer, &selection);
    assert_eq!(source.owner.manifest().unwrap().generation(), 2);
    case.model = source.repository;
    plan.expected = case.model.anchor();
    plan.bootstrap.clear();
    let before = snapshot(&case.model);
    exact_commit(&original, &case.apply(&plan).unwrap());
    assert_eq!(case.owner.manifest().generation(), 2);
    assert_snapshot_unchanged(&case.model, &before);
    assert_eq!(versions(&case.model), [1]);
    let mut historical_new = plan.clone();
    historical_new.event = EventId::from_bytes([214; 32]);
    case.assert_refused(&historical_new);
    case.restart();
    historical_new.generation = 2;
    let next = case.apply(&historical_new).unwrap();
    case.decrypt_and_verify(&next, &historical_new);
    assert_eq!(versions(&case.model), [2]);
}

#[test]
fn retained_retry_refuses_old_fanout_after_authenticated_peer_enrollment() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let mut plan = case.plan(215, "public current peer membership required", true);
        let original = case.apply(&plan).unwrap();
        case.decrypt_and_verify(&original, &plan);
        let prior = case
            .model
            .pinned_contact_histories()
            .next()
            .unwrap()
            .history_digest();
        let (_, offer, selection) = target();
        case.peer
            .live(218, "public peer enrollment selection fixture", true);
        case.peer.export(&offer, &selection);
        let anchor = case.model.anchor();
        retain_pinned_contact_history_v2(
            &mut case.model,
            anchor,
            verified(&case.peer.owner),
            case.peer.owner.identity_history().unwrap(),
            Some(prior),
            &kind.keys(),
        )
        .unwrap();
        plan.expected = case.model.anchor();
        plan.bootstrap.clear();
        case.assert_refused(&plan);
        assert_eq!(versions(&case.model), [1]);
    }
}

#[test]
fn caller_model_anchor_is_not_an_independent_rollback_witness() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let old = reopened(&case.model);
        let mut plan = case.plan(216, "public model rollback limit", true);
        case.apply(&plan).unwrap();
        // This portable API cannot recognize a complete same-history snapshot
        // rollback when the caller also supplies its matching old anchor.
        // It must never be advertised as native rollback protection.
        case.model = old;
        plan.expected = case.model.anchor();
        assert!(case.apply(&plan).is_ok());
        assert_eq!(versions(&case.model), [1]);
    }
}

#[test]
fn sealed_only_preparation_requires_actual_commit_before_receipt_and_preserves_retry() {
    use crate::integration_evidence::owned_dm::{OwnedSender, prepare};

    let mut case = Case::new(Kind::First, true);
    let plan = case.plan(219, "public sealed preparation fixture", true);
    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &plan.routes,
        &plan.bootstrap,
        800,
    )
    .unwrap();
    let before = snapshot(&case.model);
    let Owner::First(owner) = &case.owner else {
        unreachable!()
    };
    let held = owner.unlocked.as_ref().unwrap();
    let sender = OwnedSender {
        account: &held.roles.olm,
        authorization: &held.roles.authorization,
        history: &held.history,
        device: held.roles.device,
    };
    let mut abandoned = prepare(
        &case.model,
        case.model.anchor(),
        &request,
        &storage_keys(),
        &sender,
    )
    .unwrap();
    assert!(abandoned.take_transaction().is_some());
    assert!(abandoned.finish(None).is_err());
    assert_snapshot_unchanged(&case.model, &before);
    let mut staged = prepare(
        &case.model,
        case.model.anchor(),
        &request,
        &storage_keys(),
        &sender,
    )
    .unwrap();
    assert_snapshot_unchanged(&case.model, &before);
    let transaction = staged.take_transaction().unwrap();
    assert!(staged.take_transaction().is_none());
    let committed = case.model.transact(transaction).unwrap();
    let receipt = staged.finish(Some(committed)).unwrap();
    case.decrypt_and_verify(&receipt, &plan);
    let mut retry = plan.clone();
    retry.expected = case.model.anchor();
    retry.bootstrap.clear();
    exact_commit(&receipt, &case.apply(&retry).unwrap());
    assert_eq!(versions(&case.model), [1]);
}
