//! Authenticated portable histories and actual response codec, not GUI authority.
use super::*;
use crate::integration_evidence::ClientConversationViewV1;
use std::cell::Cell;
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    decode_canonical_response_v1, encode_response_into_v1, encoded_response_len_v1,
    response::{
        MAX_RESPONSE_BYTES_V1, ResponseDecodeLimitsV1, UntrustedResponseEnvelopeV1,
        UntrustedResponseV1, UntrustedViewV1,
    },
};
use zeroize::Zeroizing;

const CURSOR: [u8; 16] = [231; 16];

fn reference(kind: ReferenceKindV1, bytes: &[u8; 16]) -> UntrustedReferenceV1<'_> {
    checked(UntrustedReferenceV1::new(kind, bytes))
}

fn names(count: usize) -> Vec<[u8; 16]> {
    (0..count)
        .map(|index| [u8::try_from(index + 1).unwrap(); 16])
        .collect()
}

fn refs(names: &[[u8; 16]]) -> Vec<UntrustedReferenceV1<'_>> {
    names
        .iter()
        .map(|name| reference(ReferenceKindV1::Conversation, name))
        .collect()
}

fn encode(view: &ClientConversationViewV1, more: bool) -> Zeroizing<Vec<u8>> {
    let names = names(view.len());
    checked(view.with_view(
        &refs(&names),
        more.then(|| reference(ReferenceKindV1::Cursor, &CURSOR)),
        |payload| {
            let response = checked(UntrustedResponseEnvelopeV1::new(
                &[232; 16],
                UntrustedResponseV1::ViewDelivery {
                    control_number: u64::MAX,
                    view_token: &[233; 16],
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

fn roundtrip(view: &ClientConversationViewV1, more: bool) {
    let bytes = encode(view, more);
    let decoded = checked(decode_canonical_response_v1(
        &bytes,
        ResponseDecodeLimitsV1::default(),
    ));
    let UntrustedResponseV1::ViewDelivery {
        payload: UntrustedViewV1::ConversationList { entries, cursor },
        ..
    } = decoded.record()
    else {
        panic!("wrong catalogue fixture response")
    };
    assert_eq!(entries.len(), view.len());
    assert_eq!(cursor.is_some(), more);
    if let Some(cursor) = cursor {
        assert_eq!(cursor.opaque(), &CURSOR);
    }
    let names = names(view.len());
    for (index, descriptor) in view.conversations().iter().enumerate() {
        let entry = entries.get(index).unwrap();
        assert_eq!(usize::from(entry.ordinal), index + 1);
        assert_eq!(entry.conversation.kind(), ReferenceKindV1::Conversation);
        assert_eq!(entry.conversation.opaque(), &names[index]);
        assert_eq!(entry.peer_identity, &descriptor.peer_identity().to_bytes());
        for private in [
            descriptor.local_identity().to_bytes(),
            descriptor.binding.device.to_bytes(),
            descriptor.conversation_id().to_bytes(),
        ] {
            assert!(!bytes.windows(private.len()).any(|window| window == private));
        }
    }
    assert!(entries.get(view.len()).is_none());
}

#[test]
fn intact_catalogue_moves_descriptors_and_encodes_only_ordered_peer_data() {
    let source = catalogue_pair();
    let before = snapshot(&source.repository);
    let page = checked(catalogue(&source, &catalogue_request(32, None)));
    let allocation = page.conversations().as_ptr();
    let expected: Vec<_> = page
        .conversations()
        .iter()
        .map(|value| value.binding)
        .collect();
    let (view, cursor) = checked(ClientConversationViewV1::from_page(page));
    assert_eq!(view.conversations().as_ptr(), allocation);
    assert_eq!(view.len(), 2);
    assert!(!view.is_empty() && cursor.is_none());
    for (actual, expected) in view.conversations().iter().zip(expected) {
        assert!(actual.binding == expected);
        assert!(
            checked(read(&source, &query(actual, 1)))
                .messages()
                .is_empty()
        );
    }
    roundtrip(&view, false);
    assert_eq!(format!("{view:?}"), "ClientConversationViewV1([redacted])");
    same_snapshot(&source.repository, &before);
}

#[test]
fn empty_catalogue_encodes_exact_empty_page_and_refuses_invented_entries_or_cursor() {
    let source = Source::new();
    let page = checked(catalogue(&source, &catalogue_request(1, None)));
    let (view, next) = checked(ClientConversationViewV1::from_page(page));
    assert!(view.is_empty() && next.is_none());
    roundtrip(&view, false);
    let called = Cell::new(false);
    assert!(
        view.with_view(
            &[],
            Some(reference(ReferenceKindV1::Cursor, &CURSOR)),
            |_| called.set(true)
        )
        .is_err()
    );
    assert!(
        view.with_view(&refs(&names(1)), None, |_| called.set(true))
            .is_err()
    );
    assert!(!called.get());
}

#[test]
fn extracted_native_cursor_or_eof_cannot_be_relabelled_as_an_intact_page() {
    for limit in [1, 32] {
        let source = catalogue_pair();
        let mut page = checked(catalogue(&source, &catalogue_request(limit, None)));
        let next = page.take_next_cursor();
        assert_eq!(next.is_some(), limit == 1);
        assert!(page.take_next_cursor().is_none());
        assert!(ClientConversationViewV1::from_page(page).is_err());
        if let Some(next) = next {
            let second = checked(catalogue(&source, &catalogue_request(32, Some(next))));
            let (view, next) = checked(ClientConversationViewV1::from_page(second));
            assert_eq!(view.len(), 1);
            assert!(next.is_none());
            roundtrip(&view, false);
        }
    }
    let empty = Source::new();
    let mut page = checked(catalogue(&empty, &catalogue_request(1, None)));
    assert!(page.take_next_cursor().is_none());
    assert!(ClientConversationViewV1::from_page(page).is_err());
}

#[test]
fn full_page_and_native_continuation_roundtrip_without_missing_or_duplicate_descriptors() {
    let mut source = Source::new();
    let mut expected = std::collections::BTreeMap::new();
    for _ in 0..=MAX_CLIENT_CONVERSATION_ITEMS_V1 {
        let peer = Source::new();
        pin(&mut source, &peer);
        let root = verified(&peer.owner).identity_root();
        expected.insert(checked(identity_commitment(root)), root);
    }
    let before = snapshot(&source.repository);
    let page = checked(catalogue(&source, &catalogue_request(32, None)));
    let (first, cursor) = checked(ClientConversationViewV1::from_page(page));
    assert_eq!(first.len(), 32);
    roundtrip(&first, true);
    let reopened = Source::restored(&source.repository);
    let page = checked(catalogue(
        &reopened,
        &catalogue_request(32, Some(cursor.unwrap())),
    ));
    let (last, next) = checked(ClientConversationViewV1::from_page(page));
    assert_eq!(last.len(), 1);
    assert!(next.is_none());
    roundtrip(&last, false);
    let actual: Vec<_> = first
        .conversations()
        .iter()
        .chain(last.conversations())
        .map(ClientConversationV1::peer_identity)
        .collect();
    assert_eq!(actual, expected.into_values().collect::<Vec<_>>());
    same_snapshot(&source.repository, &before);
    same_snapshot(&reopened.repository, &before);
}

#[test]
fn byte_limited_page_keeps_native_continuation_and_restarts_display_ordinals() {
    let source = catalogue_pair();
    let costs: Vec<_> = source
        .repository
        .pinned_contact_histories()
        .map(|record| record.sealed_history().as_bytes().len())
        .collect();
    let page = checked(catalogue_budget(
        &source,
        &catalogue_request(32, None),
        costs[0],
    ));
    let (first, cursor) = checked(ClientConversationViewV1::from_page(page));
    assert_eq!(first.len(), 1);
    roundtrip(&first, true);
    let second = checked(catalogue_budget(
        &source,
        &catalogue_request(32, Some(cursor.unwrap())),
        costs[1],
    ));
    let (second, next) = checked(ClientConversationViewV1::from_page(second));
    assert_eq!(second.len(), 1);
    assert!(next.is_none());
    roundtrip(&second, false);
    assert!(first.conversations()[0].binding != second.conversations()[0].binding);
}

#[test]
fn wrong_reference_count_kind_duplicates_and_cursor_alias_never_invoke_callback() {
    let source = catalogue_pair();
    let (view, _) = checked(ClientConversationViewV1::from_page(checked(catalogue(
        &source,
        &catalogue_request(32, None),
    ))));
    let called = Cell::new(false);
    for count in [0, 1, 3, 33] {
        assert!(
            view.with_view(&refs(&names(count)), None, |_| called.set(true))
                .is_err()
        );
    }
    for bad in [
        ReferenceKindV1::Profile,
        ReferenceKindV1::Request,
        ReferenceKindV1::Cursor,
    ] {
        let names = names(2);
        let mut refs = refs(&names);
        refs[1] = reference(bad, &names[1]);
        assert!(view.with_view(&refs, None, |_| called.set(true)).is_err());
    }
    assert!(
        view.with_view(&refs(&[[1; 16], [1; 16]]), None, |_| called.set(true))
            .is_err()
    );
    assert!(
        view.with_view(
            &refs(&names(2)),
            Some(reference(ReferenceKindV1::Cursor, &CURSOR)),
            |_| called.set(true)
        )
        .is_err()
    );
    let (continuing, cursor) = checked(ClientConversationViewV1::from_page(checked(catalogue(
        &source,
        &catalogue_request(1, None),
    ))));
    assert!(cursor.is_some());
    assert!(
        continuing
            .with_view(&refs(&names(1)), None, |_| called.set(true))
            .is_err()
    );
    assert!(
        continuing
            .with_view(
                &refs(&names(1)),
                Some(reference(ReferenceKindV1::Conversation, &CURSOR)),
                |_| called.set(true)
            )
            .is_err()
    );
    assert!(
        continuing
            .with_view(
                &refs(&names(1)),
                Some(reference(ReferenceKindV1::Cursor, &[1; 16])),
                |_| called.set(true)
            )
            .is_err()
    );
    assert!(!called.get());
    roundtrip(&view, false);
    roundtrip(&continuing, true);
}

#[test]
fn retained_projection_is_inert_data_not_a_live_unlock_or_reference_issuer() {
    let mut source = catalogue_pair();
    let (view, _) = checked(ClientConversationViewV1::from_page(checked(catalogue(
        &source,
        &catalogue_request(32, None),
    ))));
    source.owner.lock();
    // Conversion intentionally cannot certify live custody. The future core
    // join must refuse stale private output; a data-only callback is not that join.
    roundtrip(&view, false);
    let fabricated = [[51; 16], [52; 16]];
    checked(view.with_view(&refs(&fabricated), None, |value| {
        let UntrustedViewV1::ConversationList { entries, .. } = value else {
            panic!("wrong fixture shape")
        };
        assert_eq!(
            entries.get(0).unwrap().conversation.opaque(),
            &fabricated[0]
        );
    }));
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn reservation_native_parts_enforce_original_limit_without_truncating_actual_page() {
    use crate::integration_evidence::client_catalogue_resources::native_parts;
    let source = catalogue_pair();
    for limit in [0, 1, 33, usize::MAX] {
        let page = checked(catalogue(&source, &catalogue_request(32, None)));
        assert!(native_parts(page, limit).is_err());
    }
    for limit in [2, 32] {
        let page = checked(catalogue(&source, &catalogue_request(32, None)));
        let allocation = page.conversations().as_ptr();
        let (view, cursor) = checked(native_parts(page, limit));
        assert_eq!(view.conversations().as_ptr(), allocation);
        assert!(cursor.is_none());
        roundtrip(&view, false);
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn reservation_native_parts_keep_exact_continuation_and_refuse_extracted_cursor() {
    use crate::integration_evidence::client_catalogue_resources::native_parts;
    let source = catalogue_pair();
    let page = checked(catalogue(&source, &catalogue_request(1, None)));
    let (first, cursor) = checked(native_parts(page, 1));
    roundtrip(&first, true);
    let page = checked(catalogue(
        &source,
        &catalogue_request(1, Some(cursor.unwrap())),
    ));
    let (second, end) = checked(native_parts(page, 1));
    assert!(end.is_none());
    roundtrip(&second, false);
    assert!(first.conversations()[0].binding != second.conversations()[0].binding);
    let mut page = checked(catalogue(&source, &catalogue_request(1, None)));
    let _held = page.take_next_cursor();
    assert!(native_parts(page, 1).is_err());
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[test]
fn reservation_native_parts_preserve_actual_empty_catalogue() {
    use crate::integration_evidence::client_catalogue_resources::native_parts;
    let source = Source::new();
    let before = snapshot(&source.repository);
    let page = checked(catalogue(&source, &catalogue_request(32, None)));
    let (view, cursor) = checked(native_parts(page, 32));
    assert!(view.is_empty() && cursor.is_none());
    roundtrip(&view, false);
    same_snapshot(&source.repository, &before);
}
