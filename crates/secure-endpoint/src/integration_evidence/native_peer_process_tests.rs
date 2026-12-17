//! Ten independently launched native stages; no process opens a peer store.
//! Private OOB courier carries registered public invite/prekey bytes.

use super::*;
use crate::integration_evidence::ContactInviteRequestV1;
use wobbegong_secure_identity::{InviteDirectionV1, verify_expiring_contact_v1};

#[cfg(all(
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]
#[path = "native_file_peer_process_tests.rs"]
mod file_tests;
#[path = "native_peer_invite_lifecycle_tests.rs"]
mod invite_lifecycle;
#[path = "native_peer_fixture_records.rs"]
mod records;
use records::{Envelope, MAX_PUBLIC, MAX_SEALED, PublicPeer, read_record, write_record};

const OWN_PUBLIC: &str = "peer-public.v1.bin";
const PEER_PUBLIC: &str = "peer-import.v1.bin";
const ROOT_PIN: &str = "peer-root.v1.bin";
const DM_OUT: &str = "peer-send.v1.bin";
const DM_IN: &str = "peer-incoming.v1.bin";
const ACK_OUT: &str = "peer-ack.v1.bin";
const ACK_IN: &str = "peer-ack-incoming.v1.bin";
const SEND_PROOF: &str = "peer-send-proof.v1.bin";
const RECEIVE_PROOF: &str = "peer-receive-proof.v1.bin";
const ACK_PROOF: &str = "peer-ack-proof.v1.bin";
const DM_RETRY_OUT: &str = "peer-send-retry.v1.bin";
const DM_RETRY_IN: &str = "peer-incoming-retry.v1.bin";
const ACK_RETRY_OUT: &str = "peer-ack-retry.v1.bin";
const ACK_RETRY_IN: &str = "peer-ack-retry-incoming.v1.bin";
const PEER_BODY: &str = "public independently owned endpoint process fixture";

#[derive(Clone, Copy)]
enum Role {
    Sender,
    Receiver,
}
impl Role {
    const fn id(self) -> u16 {
        match self {
            Self::Sender => 5000,
            Self::Receiver => 5001,
        }
    }
}

fn peer(root: &Path) -> PublicPeer {
    let pin = checked(read_record(root, ROOT_PIN, 32).try_into().map_err(|_| ()));
    checked(PublicPeer::decode(
        &read_record(root, PEER_PUBLIC, MAX_PUBLIC),
        pin,
    ))
}

async fn local_party(root: &Path, role: Role) -> Party {
    let config = config(root, role.id());
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(config.clone()).await);
    let history = checked(owner.identity_history().await);
    let device = owner.roles.local_device().unwrap();
    let contact = verified(&owner.roles);
    owner.lock();
    incoming_released(role.id()).await;
    let own = checked(PublicPeer::decode(
        &read_record(root, OWN_PUBLIC, MAX_PUBLIC),
        contact.identity_root().to_bytes(),
    ));
    assert!(
        own.history == history && own.device == device,
        "peer fixture local identity changed"
    );
    Party {
        kind: Kind::First,
        config,
        id: role.id(),
        history,
        device,
        contact,
    }
}

async fn initialize(root: &Path, role: Role) {
    let party = Party::first(root, role.id()).await;
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(party.config.clone()).await);
    let issued = checked(
        owner
            .issue_prekeys_v1(&checked(OwnedPrekeyIssueRequestV1::new(
                1,
                1,
                1,
                checked(ExpiryBucket::new(900)),
                checked(ExpiryBucket::new(500)),
            )))
            .await,
    );
    assert!(issued.contract_commit().is_some() && issued.bundles().len() == 1);
    let root_key = party.contact.identity_root();
    let request = checked(ContactInviteRequestV1::new(
        checked(ExpiryBucket::new(500)),
        checked(ExpiryBucket::new(900)),
        InviteDirectionV1::Offer,
    ));
    owner.lock();
    incoming_released(role.id()).await;
    let before = local_model_digest(&party).await;
    for point in [
        Point::ContactInviteBegun,
        Point::ContactInvitePrepared,
        Point::ContactInviteChecked,
    ] {
        owner = NativeFirstDeviceSessionV1::locked();
        assert!(owner.issue_contact_invite_v1(&request).await.is_err());
        assert_cleared(&owner);
        checked(owner.unlock(party.config.clone()).await);
        cancel_at(point, owner.issue_contact_invite_v1(&request)).await;
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
        assert_cleared(&owner);
        owner.lock();
        assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
        assert!(owner.issue_contact_invite_v1(&request).await.is_err());
        incoming_released(role.id()).await;
        assert!(
            before == local_model_digest(&party).await,
            "invite cancellation changed store"
        );
    }
    owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(party.config.clone()).await);
    let invite = checked(owner.issue_contact_invite_v1(&request).await);
    let second = checked(owner.issue_contact_invite_v1(&request).await);
    assert!(
        invite.material() != second.material(),
        "native invite entropy repeated"
    );
    checked(verify_expiring_contact_v1(
        root_key,
        root_key.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        500,
    ));
    let public = PublicPeer {
        history: checked(owner.identity_history().await),
        device: party.device,
        contact: party.contact,
        invite,
        bundle: issued.bundles()[0].clone(),
    };
    owner.lock();
    incoming_released(role.id()).await;
    assert!(
        before == local_model_digest(&party).await,
        "invite issuance changed store"
    );
    let public = PublicPeer {
        invite: invite_lifecycle::exercise(&party, &request).await,
        ..public
    };
    let bytes = public.encode();
    checked(PublicPeer::decode(&bytes, root_key.to_bytes()));
    write_record(root, OWN_PUBLIC, &bytes, MAX_PUBLIC);
}

async fn local_model_digest(party: &Party) -> [u8; 32] {
    let mut repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let anchor = repository.anchor();
    let digest = checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |model, _| digest(model))
            .await,
    );
    drop(repository);
    incoming_released(party.id).await;
    digest
}

async fn pin_peer(root: &Path, role: Role) {
    let local = local_party(root, role).await;
    let peer = peer(root);
    assert!(
        local.contact != peer.contact,
        "peer fixture reused one identity"
    );
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(local.config.clone()).await);
    let outcome = checked(
        owner
            .pin_contact_history_v2(&checked(OwnedContactPinRequestV1::new(
                peer.contact,
                &peer.history,
                None,
            )))
            .await,
    );
    assert!(outcome.contract_commit().is_some());
    owner.lock();
    incoming_released(role.id()).await;
}

fn packet(
    local_author: &Party,
    recipient: &PublicPeer,
    envelope: &Envelope,
    digest: [u8; 32],
) -> Packet {
    Packet {
        submission: envelope.submission(),
        route: recipient.route(Role::Receiver.id()),
        event: EventId::from_bytes([231; 32]),
        body: PEER_BODY,
        digest,
        sender: local_author.device,
        peer: local_author.contact,
        history: local_author.history.clone(),
    }
}

async fn inspect_sender(local: &Party, packet: &Packet, credit: usize) -> RepositoryContractModel {
    let mut repository = checked(LinuxEncryptedRepository::open(local.config.clone()).await);
    let anchor = repository.anchor();
    let result = checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |model, keys| {
                let keys = checked(EvidenceStorageKeys::new(keys[0], keys[1], keys[2]));
                let event = model
                    .event_commit(packet.claim())
                    .expect("peer sender event missing");
                verify_sent_content(model, &keys, packet, event);
                let operation = packet.submission.durable_operation_id();
                assert_eq!(event.operation_ids(), &[operation]);
                let outbox = model.outbox_intent(operation).unwrap();
                assert!(
                    outbox.submission() == &packet.submission,
                    "peer sender ciphertext changed"
                );
                assert_eq!(outbox.expected_device_acknowledgements(), 1);
                assert_eq!(model.verified_device_ack_count(operation), credit);
                assert_eq!(model.received_device_ack_handles().count(), credit);
                assert_eq!(model.incoming_commit_handles().count(), 0);
                model.clone()
            })
            .await,
    );
    drop(repository);
    incoming_released(local.id).await;
    result
}

fn digest(model: &RepositoryContractModel) -> [u8; 32] {
    Sha256::digest(checked(encode_snapshot_v1(model)).as_bytes()).into()
}

async fn send_message(root: &Path, retry: bool) {
    let local = local_party(root, Role::Sender).await;
    let peer = peer(root);
    let routes = [peer.route(Role::Receiver.id())];
    let bundles = [peer.bundle.clone()];
    let request = checked(OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        EventId::from_bytes([231; 32]),
        1,
        PEER_BODY,
        peer.contact,
        checked(ExpiryBucket::new(800)),
        &routes,
        &bundles,
        800,
    ));
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(local.config.clone()).await);
    let sent = checked(owner.prepare_and_commit_dm_v1(&request).await);
    assert!(!sent.may_report_local_durable() && sent.submissions().len() == 1);
    owner.lock();
    incoming_released(local.id).await;
    let envelope = Envelope::from_submission(&sent.submissions()[0]);
    let packet = packet(&local, &peer, &envelope, sent.canonical_event_digest());
    let stored = inspect_sender(&local, &packet, usize::from(retry)).await;
    assert_eq!(
        stored
            .event_commit(packet.claim())
            .unwrap()
            .contract_commit(),
        sent.contract_commit()
    );
    let bytes = envelope.encode();
    if retry {
        assert!(
            bytes == read_record(root, DM_OUT, MAX_SEALED),
            "peer send retry changed ciphertext"
        );
        let proof = read_record(root, ACK_PROOF, 64);
        assert!(
            proof.len() == 64 && digest(&stored).as_slice() == &proof[32..],
            "peer send retry changed acknowledged state"
        );
        write_record(root, DM_RETRY_OUT, &bytes, MAX_SEALED);
    } else {
        let mut proof = packet.digest.to_vec();
        proof.extend_from_slice(&envelope.operation.as_bytes());
        proof.extend_from_slice(&digest(&stored));
        write_record(root, SEND_PROOF, &proof, 96);
        write_record(root, DM_OUT, &bytes, MAX_SEALED);
    }
}

async fn receive_message(root: &Path, retry: bool) {
    let local = local_party(root, Role::Receiver).await;
    let peer = peer(root);
    let raw = read_record(root, if retry { DM_RETRY_IN } else { DM_IN }, MAX_SEALED);
    if retry {
        assert!(
            raw == read_record(root, DM_IN, MAX_SEALED),
            "peer redelivery changed ciphertext"
        );
    }
    let envelope = checked(Envelope::decode(&raw));
    let route = local.route();
    let request = checked(OwnedIncomingRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        peer.contact,
        peer.device,
        checked(ExpiryBucket::new(800)),
        &route,
        envelope.operation,
        &envelope.bytes,
    ));
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(local.config.clone()).await);
    let received = checked(owner.receive_and_commit_dm_v1(&request).await);
    assert_eq!(received.is_duplicate(), retry);
    owner.lock();
    incoming_released(local.id).await;
    let packet = Packet {
        submission: envelope.submission(),
        route,
        event: EventId::from_bytes([231; 32]),
        body: PEER_BODY,
        digest: received.canonical_event_digest(),
        sender: peer.device,
        peer: peer.contact,
        history: peer.history.clone(),
    };
    let before = local.stored(&packet).await;
    receipt_matches(&received, &before, &packet);
    assert_eq!(before.incoming_count, 1);
    if retry {
        let proof = read_record(root, RECEIVE_PROOF, 64);
        assert!(
            proof.len() == 64
                && proof[..32] == packet.digest
                && Sha256::digest(&before.bytes).as_slice() == &proof[32..],
            "peer receive retry changed stored state"
        );
    }
    let queued = queue(
        &local,
        &Intent {
            claim: packet.claim(),
            peer: peer.contact,
            route: peer.route(Role::Sender.id()),
        },
    )
    .await;
    assert_eq!(queued.is_duplicate(), retry);
    let after = super::super::stored(&local, &packet).await;
    matches_stored(&queued, &after);
    assert_eq!(after.base.incoming_count, 1);
    let ack = Envelope::from_submission(queued.submission()).encode();
    if retry {
        unchanged(&before, &after.base);
        assert!(
            ack == read_record(root, ACK_OUT, MAX_SEALED),
            "peer queued ACK retry changed ciphertext"
        );
        write_record(root, ACK_RETRY_OUT, &ack, MAX_SEALED);
    } else {
        assert_eq!(
            after.base.anchor.generation().get(),
            before.anchor.generation().get() + 1
        );
        let mut proof = packet.digest.to_vec();
        proof.extend_from_slice(&Sha256::digest(&after.base.bytes));
        write_record(root, RECEIVE_PROOF, &proof, 64);
        write_record(root, ACK_OUT, &ack, MAX_SEALED);
    }
}

async fn apply_ack(root: &Path, retry: bool) {
    let local = local_party(root, Role::Sender).await;
    let peer = peer(root);
    let proof = read_record(root, SEND_PROOF, 96);
    assert_eq!(proof.len(), 96);
    let original = checked(Envelope::decode(&read_record(root, DM_OUT, MAX_SEALED)));
    assert!(
        proof[32..64] == original.operation.as_bytes(),
        "peer sender operation changed"
    );
    let packet = packet(&local, &peer, &original, checked(proof[..32].try_into()));
    let before = inspect_sender(&local, &packet, usize::from(retry)).await;
    let expected = if retry {
        let ack_proof = read_record(root, ACK_PROOF, 64);
        assert_eq!(ack_proof.len(), 64);
        ack_proof[32..].to_vec()
    } else {
        proof[64..].to_vec()
    };
    assert!(
        digest(&before).as_slice() == expected,
        "peer sender restart changed stored state"
    );
    let raw = read_record(root, if retry { ACK_RETRY_IN } else { ACK_IN }, MAX_SEALED);
    if retry {
        assert!(
            raw == read_record(root, ACK_IN, MAX_SEALED),
            "peer ACK redelivery changed ciphertext"
        );
    }
    let envelope = checked(Envelope::decode(&raw));
    let input = AckInput {
        peer: peer.contact,
        sender: peer.device,
        conversation: ConversationId::from_bytes([41; 32]),
        route: local.route(),
        operation: envelope.operation,
        bytes: envelope.bytes,
    };
    let mut owner = NativeFirstDeviceSessionV1::locked();
    checked(owner.unlock(local.config.clone()).await);
    let applied = checked(owner.receive_and_commit_ack_v1(&input.request()).await);
    assert_eq!(applied.is_duplicate(), retry);
    assert_eq!(applied.operation_id(), original.operation);
    assert!(!applied.may_report_local_durable());
    owner.lock();
    incoming_released(local.id).await;
    let after = inspect_sender(&local, &packet, 1).await;
    let claim = after.received_device_ack_handles().next().unwrap();
    let receipt = after.received_device_ack(claim).unwrap();
    assert_eq!(receipt.contract_commit(), applied.contract_commit());
    assert_eq!(receipt.operation_id(), original.operation);
    if retry {
        assert!(
            digest(&before) == digest(&after),
            "peer ACK retry changed committed state"
        );
        let ack_proof = read_record(root, ACK_PROOF, 64);
        assert_eq!(ack_proof.len(), 64);
        assert!(
            ack_proof[..32] == applied.canonical_ack_digest(),
            "peer ACK retry changed digest"
        );
    } else {
        assert_eq!(
            after.anchor().generation().get(),
            before.anchor().generation().get() + 1
        );
        let mut ack_proof = applied.canonical_ack_digest().to_vec();
        ack_proof.extend_from_slice(&digest(&after));
        write_record(root, ACK_PROOF, &ack_proof, 64);
    }
}

fn run(stage: u8) {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_PEER_PROCESS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let marker = format!("peer-stage-{stage:02}.ready");
    let Some(root) = test_root(&marker) else {
        return;
    };
    let runtime = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    runtime.block_on(async {
        match stage {
            0 => Box::pin(initialize(&root, Role::Sender)).await,
            1 => Box::pin(initialize(&root, Role::Receiver)).await,
            2 => Box::pin(pin_peer(&root, Role::Sender)).await,
            3 => Box::pin(pin_peer(&root, Role::Receiver)).await,
            4 => Box::pin(send_message(&root, false)).await,
            5 => Box::pin(receive_message(&root, false)).await,
            6 => Box::pin(apply_ack(&root, false)).await,
            7 => Box::pin(send_message(&root, true)).await,
            8 => Box::pin(receive_message(&root, true)).await,
            9 => Box::pin(apply_ack(&root, true)).await,
            _ => panic!("peer fixture stage refused"),
        }
    });
    complete(
        &root,
        &marker,
        format!("native-peer-stage-{stage:02}-v1\n").as_bytes(),
    );
}

macro_rules! stage_test {
    ($name:ident, $stage:literal) => {
        #[test]
        fn $name() {
            run($stage);
        }
    };
}
stage_test!(native_peer_initialize_sender, 0);
stage_test!(native_peer_initialize_receiver, 1);
stage_test!(native_peer_pin_sender, 2);
stage_test!(native_peer_pin_receiver, 3);
stage_test!(native_peer_send, 4);
stage_test!(native_peer_receive, 5);
stage_test!(native_peer_apply_ack, 6);
stage_test!(native_peer_retry_send, 7);
stage_test!(native_peer_retry_receive, 8);
stage_test!(native_peer_retry_ack, 9);
