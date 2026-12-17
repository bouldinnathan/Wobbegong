//! Public-fixture cryptography. These tests do not grant GUI/native authority.
use super::*;
use crate::integration_evidence::{
    MAX_MESSAGE_PAGE_BYTES_V1, MAX_MESSAGE_PAGE_ITEMS_V1, MAX_MESSAGE_PAGE_SCAN_V1,
    MessagePageCursorV1, MessagePageRequestV1, MessagePageV1, message_page,
};
use wobbegong_secure_repository::SealedState;

fn request(limit: usize, cursor: Option<MessagePageCursorV1>) -> MessagePageRequestV1 {
    checked(MessagePageRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        limit,
        cursor,
    ))
}

fn read(source: &Source, request: &MessagePageRequestV1) -> Result<MessagePageV1, EndpointError> {
    message_page::read(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        request,
        &storage_keys(),
    )
}

#[test]
fn both_received_roles_and_outgoing_messages_reauthenticate_without_mutation() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(180, BODY, true);
        checked(case.receive(&case.input(&packet)));
        case.reopen();
        let before = snapshot(&case.model);
        let page = checked(message_page::read(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            &request(64, None),
            &kind.keys(),
        ));
        let item = page
            .messages()
            .iter()
            .find(|item| item.event_id() == packet.event)
            .unwrap();
        assert_eq!(item.body(), BODY);
        assert_eq!(
            item.author_identity(),
            case.sender.owner.manifest().unwrap().identity_root()
        );
        assert_eq!(
            item.author_device(),
            case.sender.owner.local_device().unwrap()
        );
        assert_eq!(item.author_manifest_generation(), 1);
        assert_eq!(item.retained_bucket(), 800);
        same_snapshot(&case.model, &before);
        let outbound = checked(read(&case.sender, &request(64, None)));
        assert!(
            outbound
                .messages()
                .iter()
                .any(|item| item.event_id() == packet.event && item.body() == BODY)
        );
    }
}

#[test]
fn count_limited_cursor_visits_each_item_once_in_handle_order() {
    let mut source = Source::new();
    for id in 31..36 {
        source.live(id, BODY, true);
    }
    let before = snapshot(&source.repository);
    let mut cursor = None;
    let mut ids = Vec::new();
    for _ in 0..3 {
        let mut page = checked(read(&source, &request(2, cursor)));
        assert!(page.messages().len() <= 2);
        ids.extend(
            page.messages()
                .iter()
                .map(|item| item.event_id().to_bytes()[0]),
        );
        cursor = page.take_next_cursor();
        assert!(page.take_next_cursor().is_none());
    }
    assert_eq!(ids, [31, 32, 33, 34, 35]);
    assert!(cursor.is_none());
    same_snapshot(&source.repository, &before);
}

#[test]
fn byte_budget_defers_the_candidate_without_skipping_or_truncating_it() {
    let mut source = Source::new();
    let body = "界".repeat(2730); // 8,190 UTF-8 bytes, not 2,730 bytes.
    for id in 31..38 {
        source.live(id, &body, true);
    }
    let mut first = checked(read(&source, &request(64, None)));
    assert_eq!(first.messages().len(), 5);
    assert!(first.plaintext_bytes() <= MAX_MESSAGE_PAGE_BYTES_V1);
    assert!(first.messages().iter().all(|item| item.body() == body));
    let mut second = checked(read(&source, &request(64, first.take_next_cursor())));
    assert_eq!(second.messages().len(), 2);
    assert_eq!(second.messages()[0].event_id().to_bytes()[0], 36);
    assert!(second.messages().iter().all(|item| item.body() == body));
    assert!(second.take_next_cursor().is_none());
}

#[test]
fn scan_budget_returns_progress_even_when_no_conversation_matches() {
    let mut source = Source::new();
    for id in 1..=130 {
        source.live(id, BODY, true);
    }
    assert_eq!(MAX_MESSAGE_PAGE_SCAN_V1, 128);
    let other = ConversationId::from_bytes([42; 32]);
    let query = checked(MessagePageRequestV1::new(other, 64, None));
    let mut first = checked(read(&source, &query));
    assert!(first.messages().is_empty());
    assert_eq!(first.plaintext_bytes(), 0);
    let cursor = first.take_next_cursor().unwrap();
    let mut second = checked(read(
        &source,
        &checked(MessagePageRequestV1::new(other, 64, Some(cursor))),
    ));
    assert!(second.messages().is_empty());
    assert!(second.take_next_cursor().is_none());
}

#[test]
fn empty_and_deleted_content_never_return_a_body() {
    let mut source = Source::new();
    let mut empty = checked(read(&source, &request(1, None)));
    assert!(empty.messages().is_empty());
    assert!(empty.take_next_cursor().is_none());
    let event = source.live(31, BODY, true);
    source.delete(&event, handle(31), 32);
    let mut deleted = checked(read(&source, &request(64, None)));
    assert!(deleted.messages().is_empty());
    assert_eq!(deleted.plaintext_bytes(), 0);
    assert!(deleted.take_next_cursor().is_none());
}

#[test]
fn changed_snapshot_wrong_device_and_wrong_conversation_refuse_cursor() {
    let mut source = Source::new();
    source.live(31, BODY, true);
    source.live(32, BODY, true);
    let mut first = checked(read(&source, &request(1, None)));
    let cursor = first.take_next_cursor().unwrap();
    assert!(
        MessagePageRequestV1::new(ConversationId::from_bytes([42; 32]), 1, Some(cursor)).is_err()
    );
    let mut first = checked(read(&source, &request(1, None)));
    let query = request(1, first.take_next_cursor());
    let foreign = Source::new();
    assert!(
        message_page::read(
            &source.repository,
            source.repository.anchor(),
            source.owner.identity_history().unwrap(),
            foreign.owner.local_device().unwrap(),
            &query,
            &storage_keys()
        )
        .is_err()
    );
    assert!(
        message_page::read(
            &source.repository,
            source.repository.anchor(),
            foreign.owner.identity_history().unwrap(),
            source.owner.local_device().unwrap(),
            &query,
            &storage_keys()
        )
        .is_err()
    );
    let old_anchor = source.repository.anchor();
    source.live(33, BODY, true);
    assert!(read(&source, &query).is_err());
    assert!(
        message_page::read(
            &source.repository,
            old_anchor,
            source.owner.identity_history().unwrap(),
            source.owner.local_device().unwrap(),
            &request(1, None),
            &storage_keys()
        )
        .is_err()
    );
}

#[test]
fn invalid_counts_are_rejected_before_any_read() {
    assert_eq!(MAX_MESSAGE_PAGE_ITEMS_V1, 64);
    for limit in [0, 65, usize::MAX] {
        assert!(
            MessagePageRequestV1::new(ConversationId::from_bytes([41; 32]), limit, None).is_err()
        );
    }
}

#[test]
fn incomplete_catalogue_never_silently_hides_uncatalogued_messages() {
    let mut source = Source::new();
    source.live(31, BODY, true);
    source.live(32, BODY, false);
    let before = snapshot(&source.repository);
    assert!(read(&source, &request(1, None)).is_err());
    same_snapshot(&source.repository, &before);
}

#[test]
fn authenticated_encryption_does_not_substitute_for_historical_authorship() {
    for foreign in [false, true] {
        let mut source = Source::new();
        source.live(31, BODY, true);
        let stranger = Source::new();
        let mut event = signed_event(
            if foreign {
                &stranger.owner
            } else {
                &source.owner
            },
            32,
            BODY,
        );
        if !foreign {
            event.authorization_signature[0] ^= 1;
        }
        install_adversarial(&mut source, &event, 32, 3);
        let before = snapshot(&source.repository);
        assert!(read(&source, &request(64, None)).is_err());
        same_snapshot(&source.repository, &before);
    }
}

// Valid encrypted storage around deliberately invalid content/catalogue bytes.
// No runtime constructor or authority shortcut is added for these controls.
fn malformed_source(mode: u8) -> Source {
    let mut source = Source::new();
    let event = signed_event(&source.owner, 31, BODY);
    install_adversarial(&mut source, &event, 31, mode);
    source
}

fn install_adversarial(source: &mut Source, event: &DmTextEventV1, id: u8, mode: u8) {
    let mut bytes = encode_dm_text_event(event);
    if mode == 0 {
        bytes.push(0);
    }
    let target = handle(id);
    let keys = storage_keys();
    let (mut content, wrapped, nonces) = checked(seal_content_with_capability(
        target,
        &bytes,
        &[0x81; 32],
        &keys,
    ));
    if mode == 1 {
        let mut tampered = content.as_bytes().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        content = checked(SealedState::from_sealed_bytes(&tampered));
    }
    if mode == 2 {
        bytes.push(0);
    }
    let mut mutations = vec![
        RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
        RepositoryMutation::PutRecoverableEncryptedContent {
            record: EncryptedContentRecord::new(target, content, wrapped),
            wrapping_nonce: nonces[1],
        },
    ];
    mutations.extend(checked(
        crate::integration_evidence::recovery_delete::registered_live_catalog_mutations(
            target, 400, &bytes, &keys,
        ),
    ));
    let tx = checked(RepositoryTransaction::new_canonical(
        source.repository.profile(),
        source.repository.anchor(),
        mutations,
    ));
    checked(source.repository.transact(tx));
}

#[test]
fn corrupt_ciphertext_digest_and_noncanonical_plaintext_refuse_without_mutation() {
    for mode in 0..3 {
        let source = malformed_source(mode);
        let before = snapshot(&source.repository);
        assert!(read(&source, &request(64, None)).is_err());
        same_snapshot(&source.repository, &before);
    }
}

#[test]
fn plaintext_identifiers_and_cursor_details_are_absent_from_debug() {
    let mut source = Source::new();
    source.live(31, BODY, true);
    source.live(32, BODY, true);
    let query = request(1, None);
    assert_eq!(format!("{query:?}"), "MessagePageRequestV1([redacted])");
    let mut page = checked(read(&source, &query));
    assert_eq!(format!("{page:?}"), "MessagePageV1([redacted])");
    assert_eq!(
        format!("{:?}", page.messages()[0]),
        "StoredMessageV1([redacted])"
    );
    assert_eq!(
        format!("{:?}", page.take_next_cursor().unwrap()),
        "MessagePageCursorV1([redacted])"
    );
}
