//! Portable public fixtures; no native custody, GUI permission or new wire bytes.
#[cfg(target_os = "linux")]
#[path = "client_conversation_view_tests.rs"]
mod catalogue_view_tests;
#[path = "client_message_draft_tests.rs"]
mod draft_tests;
#[cfg(target_os = "linux")]
#[path = "client_message_view_tests.rs"]
mod view_tests;

use super::*;
use crate::integration_evidence::device_bound_history::seal_pinned_history_record_v2_for_import;
use crate::integration_evidence::recovery_delete::identity_commitment;
use crate::integration_evidence::{
    ClientConversationListCursorV1, ClientConversationListRequestV1, ClientConversationListV1,
    ClientConversationV1, MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1,
    MAX_CLIENT_CONVERSATION_ITEMS_V1, MessagePageRequestV1, MessagePageV1, client_conversation,
    message_page,
};
use crate::integration_evidence::{aead_seal, sealed_state};
use wobbegong_secure_repository::{PinnedContactHistoryRecord, RepositoryMutation, StateAeadNonce};

fn catalogue_request(
    limit: usize,
    cursor: Option<ClientConversationListCursorV1>,
) -> ClientConversationListRequestV1 {
    checked(ClientConversationListRequestV1::new(limit, cursor))
}

fn catalogue(
    source: &Source,
    request: &ClientConversationListRequestV1,
) -> Result<ClientConversationListV1, EndpointError> {
    client_conversation::list(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        request,
        &storage_keys(),
    )
}

fn catalogue_budget(
    source: &Source,
    request: &ClientConversationListRequestV1,
    budget: usize,
) -> Result<ClientConversationListV1, EndpointError> {
    client_conversation::list_with_test_budget(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        request,
        &storage_keys(),
        budget,
    )
}

fn catalogue_pair() -> Source {
    let mut source = Source::new();
    for _ in 0..2 {
        pin(&mut source, &Source::new());
    }
    source
}

#[test]
fn catalogue_empty_and_request_bounds_still_authenticate_local_history() {
    let source = Source::new();
    let before = snapshot(&source.repository);
    for invalid in [0, MAX_CLIENT_CONVERSATION_ITEMS_V1 + 1, usize::MAX] {
        assert!(ClientConversationListRequestV1::new(invalid, None).is_err());
    }
    let request = catalogue_request(MAX_CLIENT_CONVERSATION_ITEMS_V1, None);
    let mut page = checked(catalogue(&source, &request));
    assert!(page.conversations().is_empty() && page.take_next_cursor().is_none());
    assert_eq!(page.history_bytes(), 0);
    let stranger = Source::new();
    assert!(
        client_conversation::list(
            &source.repository,
            source.repository.anchor(),
            stranger.owner.identity_history().unwrap(),
            source.owner.local_device().unwrap(),
            &request,
            &storage_keys(),
        )
        .is_err()
    );
    assert!(
        client_conversation::list(
            &source.repository,
            source.repository.anchor(),
            source.owner.identity_history().unwrap(),
            source.owner.local_device().unwrap(),
            &request,
            &target_keys(),
        )
        .is_err()
    );
    assert_eq!(
        format!("{request:?}"),
        "ClientConversationListRequestV1([redacted])"
    );
    assert_eq!(format!("{page:?}"), "ClientConversationListV1([redacted])");
    same_snapshot(&source.repository, &before);
}

#[test]
fn catalogue_item_boundary_and_reopen_return_every_pin_exactly_once() {
    let mut source = Source::new();
    let mut expected = std::collections::BTreeMap::new();
    for _ in 0..=MAX_CLIENT_CONVERSATION_ITEMS_V1 {
        let peer = Source::new();
        pin(&mut source, &peer);
        let root = verified(&peer.owner).identity_root();
        expected.insert(checked(identity_commitment(root)), root);
    }
    let before = snapshot(&source.repository);
    let mut first = checked(catalogue(
        &source,
        &catalogue_request(MAX_CLIENT_CONVERSATION_ITEMS_V1, None),
    ));
    assert_eq!(
        first.conversations().len(),
        MAX_CLIENT_CONVERSATION_ITEMS_V1
    );
    assert!(first.history_bytes() <= MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1);
    let cursor = first.take_next_cursor().unwrap();
    assert_eq!(
        format!("{cursor:?}"),
        "ClientConversationListCursorV1([redacted])"
    );
    assert!(first.take_next_cursor().is_none());
    let reopened = Source::restored(&source.repository);
    let mut second = checked(catalogue(&reopened, &catalogue_request(1, Some(cursor))));
    assert_eq!(second.conversations().len(), 1);
    assert!(second.take_next_cursor().is_none());
    let roots: Vec<_> = first
        .conversations()
        .iter()
        .chain(second.conversations())
        .map(ClientConversationV1::peer_identity)
        .collect();
    assert_eq!(roots, expected.into_values().collect::<Vec<_>>());
    for descriptor in first.conversations().iter().chain(second.conversations()) {
        assert!(
            checked(read(&reopened, &query(descriptor, 1)))
                .messages()
                .is_empty()
        );
    }
    same_snapshot(&source.repository, &before);
    same_snapshot(&reopened.repository, &before);
}

#[test]
fn catalogue_exact_history_budget_never_skips_the_next_record_or_claims_false_eof() {
    let source = catalogue_pair();
    let before = snapshot(&source.repository);
    let costs: Vec<_> = source
        .repository
        .pinned_contact_histories()
        .map(|record| record.sealed_history().as_bytes().len())
        .collect();
    let request = catalogue_request(32, None);
    assert!(catalogue_budget(&source, &request, costs[0] - 1).is_err());
    assert!(
        catalogue_budget(
            &source,
            &request,
            MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1 + 1
        )
        .is_err()
    );
    let mut first = checked(catalogue_budget(&source, &request, costs[0]));
    assert_eq!(first.history_bytes(), costs[0]);
    assert_eq!(first.conversations().len(), 1);
    let mut second = checked(catalogue_budget(
        &source,
        &catalogue_request(32, first.take_next_cursor()),
        costs[1],
    ));
    assert_eq!(second.conversations().len(), 1);
    assert_eq!(second.history_bytes(), costs[1]);
    assert!(second.take_next_cursor().is_none());
    let mut whole = checked(catalogue_budget(&source, &request, costs.iter().sum()));
    assert_eq!(whole.conversations().len(), 2);
    assert!(whole.take_next_cursor().is_none());
    assert!(first.conversations()[0].binding == whole.conversations()[0].binding);
    assert!(second.conversations()[0].binding == whole.conversations()[1].binding);
    same_snapshot(&source.repository, &before);
}

#[test]
fn catalogue_cursor_rejects_changed_snapshot_root_and_device() {
    let mut source = catalogue_pair();
    let empty = Source::new();
    for mode in 0..3 {
        let mut first = checked(catalogue(&source, &catalogue_request(1, None)));
        let request = catalogue_request(1, first.take_next_cursor());
        let before = snapshot(&source.repository);
        let (model, history, device) = match mode {
            0 => (
                &empty.repository,
                empty.owner.identity_history().unwrap(),
                empty.owner.local_device().unwrap(),
            ),
            1 => (
                &source.repository,
                source.owner.identity_history().unwrap(),
                empty.owner.local_device().unwrap(),
            ),
            _ => (
                &source.repository,
                empty.owner.identity_history().unwrap(),
                source.owner.local_device().unwrap(),
            ),
        };
        assert!(
            client_conversation::list(
                model,
                model.anchor(),
                history,
                device,
                &request,
                &storage_keys()
            )
            .is_err()
        );
        same_snapshot(&source.repository, &before);
    }
    let old_anchor = source.repository.anchor();
    let mut first = checked(catalogue(&source, &catalogue_request(1, None)));
    let request = catalogue_request(32, first.take_next_cursor());
    source.live(43, BODY, true);
    let before = snapshot(&source.repository);
    assert!(catalogue(&source, &request).is_err());
    assert!(
        client_conversation::list(
            &source.repository,
            old_anchor,
            source.owner.identity_history().unwrap(),
            source.owner.local_device().unwrap(),
            &catalogue_request(32, None),
            &storage_keys(),
        )
        .is_err()
    );
    assert_eq!(
        checked(catalogue(&source, &catalogue_request(32, None)))
            .conversations()
            .len(),
        2
    );
    same_snapshot(&source.repository, &before);
}

#[test]
fn catalogue_descriptors_feed_authenticated_pages_without_caller_peer_input() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let before = snapshot(&case.model);
        let mut page = checked(client_conversation::list(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &catalogue_request(32, None),
            &kind.keys(),
        ));
        assert_eq!(page.conversations().len(), 1);
        assert!(page.take_next_cursor().is_none());
        let descriptor = &page.conversations()[0];
        assert_eq!(
            descriptor.peer_identity(),
            verified(&case.sender.owner).identity_root()
        );
        same_snapshot(&case.model, &before);
        // Genuine local signed content in a conversation derived from the pin.
        let sender = checked(resolve(&case.sender, case.receiver_contact));
        assert_eq!(descriptor.conversation_id(), sender.conversation_id());
        let event = signed(&case.sender, sender.conversation_id(), 44);
        install_live(&mut case.sender.repository, &event, handle(44), true);
        let sender_list = checked(catalogue(&case.sender, &catalogue_request(32, None)));
        let messages = checked(read(
            &case.sender,
            &query(&sender_list.conversations()[0], 1),
        ));
        assert_eq!(messages.messages().len(), 1);
        assert!(
            messages.messages()[0].body() == BODY,
            "public catalogue fixture body differs"
        );
    }
}

#[test]
fn catalogue_real_recovery_rediscovery_has_new_device_binding_not_old_cursor_authority() {
    let (mut source, mut target, _, _) = recovered_fixture();
    for _ in 0..2 {
        let peer = Source::new();
        pin(&mut source, &peer);
        let anchor = target.anchor();
        checked(retain_pinned_contact_history_v2(
            &mut target,
            anchor,
            verified(&peer.owner),
            peer.owner.identity_history().unwrap(),
            None,
            &target_keys(),
        ));
    }
    let target = reopened(&target);
    let owner = Owner::restored(Kind::Recovered, &target);
    let before = snapshot(&target);
    let mut original = checked(catalogue(&source, &catalogue_request(1, None)));
    let stale = catalogue_request(32, original.take_next_cursor());
    assert!(
        client_conversation::list(
            &target,
            target.anchor(),
            owner.history(),
            owner.device(),
            &stale,
            &target_keys(),
        )
        .is_err()
    );
    let original_all = checked(catalogue(&source, &catalogue_request(32, None)));
    let mut fresh = checked(client_conversation::list(
        &target,
        target.anchor(),
        owner.history(),
        owner.device(),
        &catalogue_request(32, None),
        &target_keys(),
    ));
    assert_eq!(fresh.conversations().len(), 2);
    assert!(fresh.take_next_cursor().is_none());
    for (old, current) in original_all
        .conversations()
        .iter()
        .zip(fresh.conversations())
    {
        assert_eq!(old.conversation_id(), current.conversation_id());
        assert_eq!(old.local_identity(), current.local_identity());
        assert_eq!(old.peer_identity(), current.peer_identity());
        assert_ne!(old.binding.device, current.binding.device);
        assert!(
            message_page::read(
                &target,
                target.anchor(),
                owner.history(),
                owner.device(),
                &query(old, 1),
                &target_keys(),
            )
            .is_err()
        );
        assert!(
            checked(message_page::read(
                &target,
                target.anchor(),
                owner.history(),
                owner.device(),
                &query(current, 1),
                &target_keys(),
            ))
            .messages()
            .is_empty()
        );
    }
    same_snapshot(&target, &before);
}

fn install_catalogue_record(source: &mut Source, record: PinnedContactHistoryRecord) {
    let transaction = checked(RepositoryTransaction::new_canonical(
        source.repository.profile(),
        source.repository.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(record.history_nonce()),
            RepositoryMutation::PutPinnedContactHistory {
                expected_history_digest: None,
                record,
            },
        ],
    ));
    checked(source.repository.transact(transaction));
}

#[test]
fn catalogue_corrupt_selected_pin_refuses_whole_page_not_silent_omission() {
    for mode in 0..4 {
        let mut source = Source::new();
        let mut peers = [Source::new(), Source::new()];
        peers.sort_by_key(|peer| {
            checked(identity_commitment(verified(&peer.owner).identity_root()))
        });
        pin(&mut source, &peers[0]);
        let record = checked(seal_pinned_history_record_v2_for_import(
            peers[1].owner.identity_history().unwrap(),
            &storage_keys(),
        ));
        let mut bytes = record.sealed_history().as_bytes().to_vec();
        let mut manifest = record.current_manifest_digest();
        let mut nonce = record.history_nonce();
        match mode {
            0 => *bytes.last_mut().unwrap() ^= 1,
            1 => manifest = handle(221),
            2 => nonce = checked(StateAeadNonce::from_opaque_bytes([221; 12])),
            _ => bytes.resize(150 * 1024, 1),
        }
        let bad = checked(PinnedContactHistoryRecord::new(
            record.contact_identity_commitment(),
            record.current_generation(),
            manifest,
            record.history_digest(),
            checked(sealed_state(&bytes)),
            nonce,
        ));
        install_catalogue_record(&mut source, bad);
        let before = snapshot(&source.repository);
        assert!(catalogue(&source, &catalogue_request(32, None)).is_err());
        let mut good = checked(catalogue(&source, &catalogue_request(1, None)));
        assert_eq!(good.conversations().len(), 1);
        let cursor = good.take_next_cursor().unwrap();
        assert!(catalogue(&source, &catalogue_request(1, Some(cursor))).is_err());
        same_snapshot(&source.repository, &before);
    }
}

#[test]
fn catalogue_authentic_legacy_pin_is_not_migrated_or_skipped() {
    let mut source = Source::new();
    let peer = Source::new();
    let history = checked(encode_identity_history_v1(
        peer.owner.manifest().unwrap(),
        &[],
    ));
    let identity = checked(identity_commitment(verified(&peer.owner).identity_root()));
    let manifest = checked(OpaqueStateHandle::from_opaque_bytes(
        peer.owner.manifest().unwrap().manifest_hash().to_bytes(),
    ));
    let digest = checked(OpaqueStateHandle::from_opaque_bytes(
        Sha256::digest(history.as_bytes()).into(),
    ));
    let nonce = checked(StateAeadNonce::from_opaque_bytes([222; 12]));
    let mut aad = b"wobbegong.secure-v1.recovery-contact-history\0".to_vec();
    aad.extend_from_slice(&identity.as_bytes());
    aad.extend_from_slice(&1_u64.to_be_bytes());
    aad.extend_from_slice(&manifest.as_bytes());
    aad.extend_from_slice(&digest.as_bytes());
    let sealed = checked(sealed_state(&checked(aead_seal(
        storage_keys().ratchet,
        nonce.as_bytes(),
        history.as_bytes(),
        &aad,
    ))));
    install_catalogue_record(
        &mut source,
        checked(PinnedContactHistoryRecord::new(
            identity, 1, manifest, digest, sealed, nonce,
        )),
    );
    let before = snapshot(&source.repository);
    assert!(catalogue(&source, &catalogue_request(32, None)).is_err());
    same_snapshot(&source.repository, &before);
}

fn pin(source: &mut Source, peer: &Source) {
    let anchor = source.repository.anchor();
    checked(retain_pinned_contact_history_v2(
        &mut source.repository,
        anchor,
        verified(&peer.owner),
        peer.owner.identity_history().unwrap(),
        None,
        &storage_keys(),
    ));
}

fn resolve(source: &Source, peer: VerifiedContact) -> Result<ClientConversationV1, EndpointError> {
    client_conversation::resolve(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        peer,
        &storage_keys(),
    )
}

fn read(source: &Source, query: &MessagePageRequestV1) -> Result<MessagePageV1, EndpointError> {
    message_page::read(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        query,
        &storage_keys(),
    )
}

fn query(context: &ClientConversationV1, limit: usize) -> MessagePageRequestV1 {
    checked(MessagePageRequestV1::for_conversation(context, limit, None))
}

fn signed(owner: &Source, conversation: ConversationId, id: u8) -> DmTextEventV1 {
    let held = owner.owner.unlocked.as_ref().unwrap();
    let manifest = held.history.current_manifest().manifest();
    let event = EventId::from_bytes([id; 32]);
    let statement = checked(dm_text_authorization_statement(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        BODY,
    ));
    checked(DmTextEventV1::from_signed_parts(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        BODY.to_owned(),
        held.roles.authorization.sign(&statement).to_bytes(),
    ))
}

fn pair() -> (Source, Source, ClientConversationV1) {
    let mut local = Source::new();
    let peer = Source::new();
    pin(&mut local, &peer);
    let context = checked(resolve(&local, verified(&peer.owner)));
    (local, peer, context)
}

#[test]
fn fixed_public_root_vector_is_symmetric_and_version_separated() {
    // Two fixed Ed25519 public roots; expected digest computed independently
    // with Python hashlib over DOMAIN || lexicographic-min(root) || max(root).
    let left = checked(IdentityRoot::from_bytes([
        215, 90, 152, 1, 130, 177, 10, 183, 213, 75, 254, 211, 201, 100, 7, 58, 14, 225, 114, 243,
        218, 166, 35, 37, 175, 2, 26, 104, 247, 7, 81, 26,
    ]));
    let right = checked(IdentityRoot::from_bytes([
        61, 64, 23, 195, 232, 67, 137, 90, 146, 183, 10, 167, 77, 27, 126, 188, 156, 152, 44, 207,
        46, 196, 150, 140, 192, 205, 85, 241, 42, 244, 102, 12,
    ]));
    let expected = ConversationId::from_bytes([
        76, 255, 140, 199, 246, 121, 182, 181, 69, 97, 107, 139, 38, 158, 15, 134, 141, 81, 10,
        190, 62, 203, 64, 32, 4, 35, 120, 113, 205, 161, 218, 248,
    ]);
    assert_eq!(checked(client_conversation::derive(left, right)), expected);
    assert_eq!(checked(client_conversation::derive(right, left)), expected);
    assert!(client_conversation::derive(left, left).is_err());
    assert_ne!(
        expected,
        ConversationId::from_bytes(
            Sha256::digest([right.to_bytes(), left.to_bytes()].concat()).into()
        )
    );
}

#[test]
fn verified_contact_without_current_pin_and_self_are_refused() {
    let local = Source::new();
    let peer = Source::new();
    let before = snapshot(&local.repository);
    assert!(resolve(&local, verified(&peer.owner)).is_err());
    assert!(resolve(&local, verified(&local.owner)).is_err());
    same_snapshot(&local.repository, &before);
}

#[test]
fn both_roles_resolve_real_pins_and_read_genuine_incoming_and_outgoing_messages() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let sender_context = checked(resolve(&case.sender, case.receiver_contact));
        let receiver_context = checked(client_conversation::resolve(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            verified(&case.sender.owner),
            &kind.keys(),
        ));
        assert_eq!(
            sender_context.conversation_id(),
            receiver_context.conversation_id()
        );
        let event = EventId::from_bytes([185; 32]);
        let request = checked(OwnedDmRequestV1::new(
            sender_context.conversation_id(),
            event,
            case.sender.owner.manifest().unwrap().generation(),
            BODY,
            case.receiver_contact,
            checked(ExpiryBucket::new(800)),
            &case.routes,
            &case.bundles,
            800,
        ));
        let anchor = case.sender.repository.anchor();
        let sent = checked(case.sender.owner.prepare_and_commit_dm_v1(
            &mut case.sender.repository,
            anchor,
            &request,
            &storage_keys(),
        ));
        let packet = Case::packet_from_send(&sent, event, BODY);
        let mut input = case.input(&packet);
        input.conversation = receiver_context.conversation_id();
        checked(case.receive(&input));
        case.reopen();
        let before = snapshot(&case.model);
        let page = checked(message_page::read(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &query(&receiver_context, 64),
            &kind.keys(),
        ));
        assert_eq!(page.messages().len(), 1);
        assert!(page.messages()[0].event_id() == event && page.messages()[0].body() == BODY);
        let outbound = checked(read(&case.sender, &query(&sender_context, 64)));
        assert_eq!(outbound.messages().len(), 1);
        assert_eq!(outbound.messages()[0].event_id(), event);
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn missing_pin_is_rechecked_on_an_empty_page_after_resolution() {
    let mut local = Source::new();
    let unpinned = reopened(&local.repository);
    let peer = Source::new();
    pin(&mut local, &peer);
    let context = checked(resolve(&local, verified(&peer.owner)));
    assert!(
        checked(read(&local, &query(&context, 64)))
            .messages()
            .is_empty()
    );
    local.repository = unpinned;
    assert!(read(&local, &query(&context, 64)).is_err());
}

#[test]
fn descriptor_cannot_select_another_local_identity_device_or_peer() {
    let (local, peer, context) = pair();
    let stranger = Source::new();
    let before = snapshot(&local.repository);
    for mode in 0..4 {
        let mut forged = ClientConversationV1 {
            binding: context.binding,
        };
        match mode {
            0 => forged.binding.local = verified(&stranger.owner).identity_root(),
            1 => forged.binding.device = stranger.owner.local_device().unwrap(),
            2 => forged.binding.peer = verified(&stranger.owner).identity_root(),
            _ => forged.binding.conversation = ConversationId::from_bytes([41; 32]),
        }
        assert!(read(&local, &query(&forged, 64)).is_err());
    }
    assert!(
        client_conversation::resolve(
            &local.repository,
            local.repository.anchor(),
            stranger.owner.identity_history().unwrap(),
            local.owner.local_device().unwrap(),
            verified(&peer.owner),
            &storage_keys(),
        )
        .is_err()
    );
    same_snapshot(&local.repository, &before);
}

#[test]
fn pinned_third_party_with_valid_signature_is_not_a_member_of_this_dm() {
    let (mut local, _, context) = pair();
    let stranger = Source::new();
    pin(&mut local, &stranger);
    let event = signed(&stranger, context.conversation_id(), 35);
    install_live(&mut local.repository, &event, handle(35), true);
    let before = snapshot(&local.repository);
    // Legacy trusted-core query still authenticates this author. The typed
    // client query must additionally reject the wrong account-pair membership.
    let raw = checked(MessagePageRequestV1::new(
        context.conversation_id(),
        64,
        None,
    ));
    assert_eq!(checked(read(&local, &raw)).messages().len(), 1);
    assert!(read(&local, &query(&context, 64)).is_err());
    same_snapshot(&local.repository, &before);
}

#[test]
fn typed_cursors_do_not_cross_raw_queries_or_local_device_bindings() {
    let (mut local, _, context) = pair();
    let second_peer = Source::new();
    pin(&mut local, &second_peer);
    let second_context = checked(resolve(&local, verified(&second_peer.owner)));
    for id in 31..33 {
        let event = signed(&local, context.conversation_id(), id);
        install_live(&mut local.repository, &event, handle(id), true);
    }
    let mut first = checked(read(&local, &query(&context, 1)));
    assert!(
        MessagePageRequestV1::new(context.conversation_id(), 1, first.take_next_cursor()).is_err()
    );
    let mut raw = checked(read(
        &local,
        &checked(MessagePageRequestV1::new(
            context.conversation_id(),
            1,
            None,
        )),
    ));
    assert!(MessagePageRequestV1::for_conversation(&context, 1, raw.take_next_cursor()).is_err());
    let mut first = checked(read(&local, &query(&context, 1)));
    let mut other = ClientConversationV1 {
        binding: context.binding,
    };
    other.binding.device = Source::new().owner.local_device().unwrap();
    assert!(MessagePageRequestV1::for_conversation(&other, 1, first.take_next_cursor()).is_err());
    let mut first = checked(read(&local, &query(&context, 1)));
    assert!(
        MessagePageRequestV1::for_conversation(&second_context, 1, first.take_next_cursor())
            .is_err()
    );
    let mut first = checked(read(&local, &query(&context, 1)));
    let second = checked(read(
        &local,
        &checked(MessagePageRequestV1::for_conversation(
            &context,
            1,
            first.take_next_cursor(),
        )),
    ));
    assert_eq!(
        second.messages()[0].event_id(),
        EventId::from_bytes([32; 32])
    );
}

#[test]
fn arbitrary_legacy_ids_are_not_relabelled_and_debug_does_not_disclose_roots() {
    let (mut local, _, context) = pair();
    local.live(31, BODY, true);
    let before = snapshot(&local.repository);
    assert_ne!(
        context.conversation_id(),
        ConversationId::from_bytes([41; 32])
    );
    assert!(
        checked(read(&local, &query(&context, 64)))
            .messages()
            .is_empty()
    );
    assert_eq!(
        context.local_identity(),
        verified(&local.owner).identity_root()
    );
    assert_ne!(context.peer_identity(), context.local_identity());
    assert_eq!(format!("{context:?}"), "ClientConversationV1([redacted])");
    for limit in [0, 65, usize::MAX] {
        assert!(MessagePageRequestV1::for_conversation(&context, limit, None).is_err());
    }
    same_snapshot(&local.repository, &before);
}

#[test]
fn real_recovery_changes_device_not_the_root_pair_identifier() {
    let (mut source, mut model, _, _) = recovered_fixture();
    let recovered = Owner::restored(Kind::Recovered, &model);
    let peer = Source::new();
    pin(&mut source, &peer);
    let source_context = checked(resolve(&source, verified(&peer.owner)));
    let anchor = model.anchor();
    checked(retain_pinned_contact_history_v2(
        &mut model,
        anchor,
        verified(&peer.owner),
        peer.owner.identity_history().unwrap(),
        None,
        &target_keys(),
    ));
    let recovered_context = checked(client_conversation::resolve(
        &model,
        model.anchor(),
        recovered.history(),
        recovered.device(),
        verified(&peer.owner),
        &target_keys(),
    ));
    assert_eq!(
        source_context.conversation_id(),
        recovered_context.conversation_id()
    );
    assert!(
        message_page::read(
            &model,
            model.anchor(),
            recovered.history(),
            recovered.device(),
            &query(&source_context, 64),
            &target_keys(),
        )
        .is_err()
    );
    assert!(
        message_page::read(
            &model,
            model.anchor(),
            recovered.history(),
            recovered.device(),
            &query(&recovered_context, 64),
            &target_keys(),
        )
        .is_ok()
    );
    let old = source.owner.manifest().unwrap().identity_root();
    let new = recovered
        .history()
        .current_manifest()
        .manifest()
        .identity_root();
    assert_eq!(old, new);
    assert_ne!(source.owner.local_device().unwrap(), recovered.device());
    assert_eq!(
        checked(client_conversation::derive(
            old,
            verified(&peer.owner).identity_root()
        )),
        checked(client_conversation::derive(
            new,
            verified(&peer.owner).identity_root()
        ))
    );
}
