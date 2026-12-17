//! Public fixture pages and actual response codec; no private-output admission.
use super::*;
use crate::integration_evidence::{ClientMessageViewV1, MAX_MESSAGE_PAGE_BYTES_V1};
use std::cell::Cell;
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    decode_canonical_response_v1, encode_response_into_v1, encoded_response_len_v1,
    response::{
        AuthorV1, MAX_RESPONSE_BYTES_V1, ResponseDecodeLimitsV1, UntrustedResponseEnvelopeV1,
        UntrustedResponseV1, UntrustedViewV1,
    },
};
use zeroize::Zeroizing;

const CONVERSATION_REF: [u8; 16] = [211; 16];
const CURSOR_REF: [u8; 16] = [212; 16];

fn reference(kind: ReferenceKindV1, bytes: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    checked(UntrustedReferenceV1::new(kind, bytes))
}

fn signed_text(owner: &Source, conversation: ConversationId, id: u8, body: &str) -> DmTextEventV1 {
    let held = owner.owner.unlocked.as_ref().unwrap();
    let manifest = held.history.current_manifest().manifest();
    let event = EventId::from_bytes([id; 32]);
    let statement = checked(dm_text_authorization_statement(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body,
    ));
    checked(DmTextEventV1::from_signed_parts(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body.to_owned(),
        held.roles.authorization.sign(&statement).to_bytes(),
    ))
}

fn local_text(source: &mut Source, context: &ClientConversationV1, id: u8, body: &str) {
    let event = signed_text(source, context.conversation_id(), id, body);
    install_live(&mut source.repository, &event, handle(id), true);
}

fn project(
    source: &Source,
    context: &ClientConversationV1,
    limit: usize,
) -> (
    ClientMessageViewV1,
    Option<crate::integration_evidence::MessagePageCursorV1>,
) {
    checked(ClientMessageViewV1::from_page(
        context,
        checked(read(source, &query(context, limit))),
    ))
}

fn encode(view: &ClientMessageViewV1, more: bool) -> Zeroizing<Vec<u8>> {
    checked(view.with_view(
        reference(ReferenceKindV1::Conversation, &CONVERSATION_REF),
        more.then(|| reference(ReferenceKindV1::Cursor, &CURSOR_REF)),
        |payload| {
            // Maximal integer widths exercise the COMPLETE response budget.
            let response = checked(UntrustedResponseEnvelopeV1::new(
                &[213; 16],
                UntrustedResponseV1::ViewDelivery {
                    control_number: u64::MAX,
                    view_token: &[214; 16],
                    projection_generation: u64::MAX,
                    remaining_age_ms: 5000,
                    payload,
                },
            ));
            let length = checked(encoded_response_len_v1(&response));
            assert!(length <= MAX_RESPONSE_BYTES_V1);
            let mut bytes = Zeroizing::new(vec![0; length]);
            assert_eq!(
                checked(encode_response_into_v1(&response, &mut bytes)),
                length
            );
            bytes
        },
    ))
}

fn decoded(bytes: &[u8], inspect: impl FnOnce(&UntrustedViewV1<'_>)) {
    let response = checked(decode_canonical_response_v1(
        bytes,
        ResponseDecodeLimitsV1::default(),
    ));
    let UntrustedResponseV1::ViewDelivery { payload, .. } = response.record() else {
        panic!("fixture response kind differs")
    };
    inspect(payload);
}

#[test]
fn literal_local_and_peer_bodies_move_without_copy_or_deletion_authority() {
    let (mut local, peer, context) = pair();
    let local_body = "<script>literal</script>\n$(not-a-command)";
    let peer_body = "peer \u{202e}literal\u{202c} 界\0suffix";
    local_text(&mut local, &context, 31, local_body);
    let event = signed_text(&peer, context.conversation_id(), 32, peer_body);
    install_live(&mut local.repository, &event, handle(32), true);
    let before = snapshot(&local.repository);
    let page = checked(read(&local, &query(&context, 64)));
    let pointers: Vec<_> = page
        .messages()
        .iter()
        .map(|item| item.body().as_ptr())
        .collect();
    let (view, next) = checked(ClientMessageViewV1::from_page(&context, page));
    assert!(next.is_none());
    assert_eq!(view.len(), 2);
    assert!(!view.is_empty());
    checked(view.with_view(
        reference(ReferenceKindV1::Conversation, &CONVERSATION_REF),
        None,
        |value| {
            let UntrustedViewV1::MessagePage { items, .. } = value else {
                panic!("wrong fixture view")
            };
            for (index, pointer) in pointers.iter().enumerate() {
                assert_eq!(items.get(index).unwrap().body.as_ptr(), *pointer);
            }
        },
    ));
    let encoded = encode(&view, false);
    decoded(&encoded, |value| {
        let UntrustedViewV1::MessagePage {
            conversation,
            items,
            cursor,
        } = value
        else {
            panic!("wrong fixture view")
        };
        assert_eq!(conversation.opaque(), &CONVERSATION_REF);
        assert!(cursor.is_none());
        for (index, (body, author)) in [
            (local_body, AuthorV1::SelfAuthored),
            (peer_body, AuthorV1::Peer),
        ]
        .iter()
        .enumerate()
        {
            let item = items.get(index).unwrap();
            assert_eq!(usize::from(item.ordinal), index + 1);
            assert_eq!(item.author, *author);
            assert_eq!(item.body, *body);
            assert!(item.owned_event.is_none());
        }
    });
    assert_eq!(format!("{view:?}"), "ClientMessageViewV1([redacted])");
    same_snapshot(&local.repository, &before);
}

#[test]
fn raw_and_different_local_device_root_peer_or_conversation_pages_cannot_be_relabelled() {
    let (local, _, context) = pair();
    let stranger = Source::new();
    let raw = checked(MessagePageRequestV1::new(
        context.conversation_id(),
        64,
        None,
    ));
    assert!(ClientMessageViewV1::from_page(&context, checked(read(&local, &raw))).is_err());
    for mode in 0..4 {
        let mut different = ClientConversationV1 {
            binding: context.binding,
        };
        match mode {
            0 => different.binding.local = verified(&stranger.owner).identity_root(),
            1 => different.binding.device = stranger.owner.local_device().unwrap(),
            2 => different.binding.peer = verified(&stranger.owner).identity_root(),
            _ => different.binding.conversation = ConversationId::from_bytes([41; 32]),
        }
        let page = checked(read(&local, &query(&context, 64)));
        assert!(ClientMessageViewV1::from_page(&different, page).is_err());
    }
    let (view, next) = project(&local, &context, 64);
    assert!(view.is_empty() && next.is_none());
    assert!(!encode(&view, false).is_empty());
}

#[test]
fn maximum_item_count_uses_page_local_ordinals_and_complete_wire_budget() {
    let (mut local, _, context) = pair();
    for id in 31..95 {
        local_text(&mut local, &context, id, BODY);
    }
    let (view, next) = project(&local, &context, 64);
    assert_eq!(view.len(), 64);
    assert!(next.is_none());
    decoded(&encode(&view, false), |value| {
        let UntrustedViewV1::MessagePage { items, .. } = value else {
            panic!("wrong fixture view")
        };
        assert_eq!(items.len(), 64);
        for index in 0..64 {
            let item = items.get(index).unwrap();
            assert_eq!(usize::from(item.ordinal), index + 1);
            assert_eq!(item.author, AuthorV1::SelfAuthored);
            assert_eq!(item.body, BODY);
            assert!(item.owned_event.is_none());
        }
    });
}

#[test]
fn maximum_utf8_bodies_keep_every_byte_and_native_pagination() {
    let (mut local, _, context) = pair();
    let body = "界".repeat(2730) + "!?";
    assert_eq!(body.len(), 8192);
    for id in 31..38 {
        local_text(&mut local, &context, id, &body);
    }
    let page = checked(read(&local, &query(&context, 64)));
    assert!(page.plaintext_bytes() <= MAX_MESSAGE_PAGE_BYTES_V1);
    let (view, next) = checked(ClientMessageViewV1::from_page(&context, page));
    assert_eq!(view.len(), 5);
    assert!(next.is_some());
    decoded(&encode(&view, true), |value| {
        let UntrustedViewV1::MessagePage { items, cursor, .. } = value else {
            panic!("wrong fixture view")
        };
        assert_eq!(cursor.as_ref().unwrap().opaque(), &CURSOR_REF);
        for index in 0..items.len() {
            assert_eq!(items.get(index).unwrap().body, body);
        }
    });
    let request = checked(MessagePageRequestV1::for_conversation(&context, 64, next));
    let (last, end) = checked(ClientMessageViewV1::from_page(
        &context,
        checked(read(&local, &request)),
    ));
    assert_eq!(last.len(), 2);
    assert!(end.is_none());
    decoded(&encode(&last, false), |value| {
        let UntrustedViewV1::MessagePage { items, cursor, .. } = value else {
            panic!("wrong fixture view")
        };
        assert!(cursor.is_none());
        assert_eq!(items.get(0).unwrap().ordinal, 1);
        for index in 0..items.len() {
            assert_eq!(items.get(index).unwrap().body, body);
        }
    });
}

#[test]
fn moved_continuation_cannot_be_disguised_as_end_of_history() {
    let (mut local, _, context) = pair();
    for id in 31..33 {
        local_text(&mut local, &context, id, BODY);
    }
    let mut page = checked(read(&local, &query(&context, 1)));
    let cursor = page.take_next_cursor();
    assert!(cursor.is_some());
    assert!(ClientMessageViewV1::from_page(&context, page).is_err());
    let request = checked(MessagePageRequestV1::for_conversation(&context, 1, cursor));
    let mut last = checked(read(&local, &request));
    assert!(last.take_next_cursor().is_none());
    let (view, next) = checked(ClientMessageViewV1::from_page(&context, last));
    assert_eq!(view.len(), 1);
    assert!(next.is_none());
}

#[test]
fn bounded_empty_scan_keeps_progress_and_refuses_missing_cursor_before_callback() {
    let (mut local, _, context) = pair();
    for id in 1..=130 {
        local.live(id, BODY, true);
    }
    let (view, next) = project(&local, &context, 64);
    assert!(view.is_empty() && next.is_some());
    assert!(
        view.with_view(
            reference(ReferenceKindV1::Conversation, &CONVERSATION_REF),
            None,
            |_| panic!("missing cursor reached callback")
        )
        .is_err()
    );
    decoded(&encode(&view, true), |value| {
        let UntrustedViewV1::MessagePage { items, cursor, .. } = value else {
            panic!("wrong fixture view")
        };
        assert!(items.is_empty() && cursor.is_some());
    });
    let request = checked(MessagePageRequestV1::for_conversation(&context, 64, next));
    let (last, end) = checked(ClientMessageViewV1::from_page(
        &context,
        checked(read(&local, &request)),
    ));
    assert!(last.is_empty() && end.is_none());
    assert!(!encode(&last, false).is_empty());
}

#[test]
fn invalid_reference_kind_presence_or_alias_never_calls_view_callback() {
    let (mut local, _, context) = pair();
    for id in 31..33 {
        local_text(&mut local, &context, id, BODY);
    }
    let (first, _) = project(&local, &context, 1);
    let (last, _) = project(&local, &context, 64);
    let called = Cell::new(false);
    for (view, conversation_kind, cursor) in [
        (
            &first,
            ReferenceKindV1::Contact,
            Some((ReferenceKindV1::Cursor, &CURSOR_REF)),
        ),
        (
            &first,
            ReferenceKindV1::Conversation,
            Some((ReferenceKindV1::OwnedEvent, &CURSOR_REF)),
        ),
        (
            &first,
            ReferenceKindV1::Conversation,
            Some((ReferenceKindV1::Cursor, &CONVERSATION_REF)),
        ),
        (&first, ReferenceKindV1::Conversation, None),
        (
            &last,
            ReferenceKindV1::Conversation,
            Some((ReferenceKindV1::Cursor, &CURSOR_REF)),
        ),
    ] {
        let result = view.with_view(
            reference(conversation_kind, &CONVERSATION_REF),
            cursor.map(|(kind, bytes)| reference(kind, bytes)),
            |_| called.set(true),
        );
        assert!(result.is_err());
        assert!(!called.get());
    }
    checked(last.with_view(
        reference(ReferenceKindV1::Conversation, &CONVERSATION_REF),
        None,
        |_| called.set(true),
    ));
    assert!(called.get());
}

#[test]
fn output_buffer_shortage_writes_nothing_and_keeps_the_literal_snapshot() {
    let (mut local, _, context) = pair();
    local_text(&mut local, &context, 31, BODY);
    let (view, _) = project(&local, &context, 64);
    let before = encode(&view, false);
    checked(view.with_view(
        reference(ReferenceKindV1::Conversation, &CONVERSATION_REF),
        None,
        |payload| {
            let response = checked(UntrustedResponseEnvelopeV1::new(
                &[213; 16],
                UntrustedResponseV1::ViewDelivery {
                    control_number: u64::MAX,
                    view_token: &[214; 16],
                    projection_generation: u64::MAX,
                    remaining_age_ms: 5000,
                    payload,
                },
            ));
            let mut short = vec![0xA5; checked(encoded_response_len_v1(&response)) - 1];
            assert!(encode_response_into_v1(&response, &mut short).is_err());
            assert!(short.iter().all(|byte| *byte == 0xA5));
        },
    ));
    assert_eq!(before, encode(&view, false));
}

#[cfg(feature = "native-linux-client-attachment-evidence")]
#[test]
fn encoded_projection_obeys_actual_attachment_storage_revocation() {
    use wobbegong_secure_client_session::{BufferClassV1, StoragePoolV1};
    const CHILD: &str = "WOBBEGONG_ENCODED_PROJECTION_STORAGE_REVOCATION_CHILD";
    const MARKER: &str = "encoded projection storage revocation passed";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::encoded_projection_obeys_actual_attachment_storage_revocation"
        );
        let name = name.strip_prefix("wobbegong_secure_endpoint::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated encoded projection storage revocation failed: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(MARKER));
        return;
    }
    let (mut local, _, context) = pair();
    local_text(&mut local, &context, 31, BODY);
    let (view, _) = project(&local, &context, 64);
    let bytes = encode(&view, false);
    let mut pool = checked(StoragePoolV1::new());
    let mut storage = checked(pool.attach());
    let retained = checked(storage.copy_from(BufferClassV1::Data, &bytes));
    checked(storage.with_bytes(&retained, |value| {
        assert_eq!(value, bytes.as_slice());
        Ok(())
    }));
    assert!(
        storage
            .with_bytes(&retained, |_| {
                pool.close();
                Ok(())
            })
            .is_err()
    );
    assert!(storage.is_closed());
    assert!(
        storage
            .with_bytes::<()>(&retained, |_| panic!("retired plaintext reached callback"))
            .is_err()
    );
    println!("{MARKER}");
}
