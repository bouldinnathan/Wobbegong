//! Real portable history/pin authentication; no native custody or GUI permission.
use super::*;
use crate::integration_evidence::{
    ClientMessageDraftRequestV1, ClientMessageDraftV1, client_message_draft,
};

fn request(context: &ClientConversationV1, body: &str) -> ClientMessageDraftRequestV1 {
    checked(ClientMessageDraftRequestV1::new(context, body))
}
fn prepare(
    source: &Source,
    request: ClientMessageDraftRequestV1,
) -> Result<ClientMessageDraftV1, EndpointError> {
    client_message_draft::prepare(
        &source.repository,
        source.repository.anchor(),
        source.owner.identity_history().unwrap(),
        source.owner.local_device().unwrap(),
        request,
        &storage_keys(),
    )
}

#[test]
fn draft_preserves_literal_text_and_bounds_bytes_before_copying() {
    let (source, peer, context) = pair();
    let before = snapshot(&source.repository);
    assert!(ClientMessageDraftRequestV1::new(&context, "").is_err());
    assert!(
        ClientMessageDraftRequestV1::new(&context, &"x".repeat(crate::MAX_TEXT_BODY_BYTES + 1))
            .is_err()
    );
    let mut body = "Café e\u{301}\0 <b>literal</b>\n".to_owned();
    let accepted = request(&context, &body);
    assert_eq!(
        format!("{accepted:?}"),
        "ClientMessageDraftRequestV1([redacted])"
    );
    body.clear();
    let draft = checked(prepare(&source, accepted));
    assert_eq!(draft.body(), "Café e\u{301}\0 <b>literal</b>\n");
    assert_eq!(format!("{draft:?}"), "ClientMessageDraftV1([redacted])");
    assert_eq!(
        draft.conversation().conversation_id(),
        context.conversation_id()
    );
    assert_eq!(
        draft.conversation().local_identity(),
        context.local_identity()
    );
    assert_eq!(
        draft.conversation().peer_identity(),
        context.peer_identity()
    );
    assert_eq!(
        draft.author_manifest_generation(),
        source.owner.manifest().unwrap().generation()
    );
    assert_eq!(
        draft.author_manifest_hash(),
        source.owner.manifest().unwrap().manifest_hash()
    );
    assert_eq!(
        draft.peer_manifest_hash(),
        peer.owner.manifest().unwrap().manifest_hash()
    );
    let exact = "é".repeat(crate::MAX_TEXT_BODY_BYTES / 2);
    assert_eq!(
        checked(prepare(&source, request(&context, &exact))).body(),
        exact
    );
    assert!(ClientMessageDraftRequestV1::new(&context, &(exact + "x")).is_err());
    same_snapshot(&source.repository, &before);
}

#[test]
fn draft_reauthenticates_missing_pin_wrong_keys_anchor_and_local_history() {
    let mut source = Source::new();
    let unpinned = reopened(&source.repository);
    let peer = Source::new();
    pin(&mut source, &peer);
    let context = checked(resolve(&source, verified(&peer.owner)));
    let before = snapshot(&source.repository);
    for fault in 0..3 {
        assert!(
            client_message_draft::prepare(
                &source.repository,
                if fault == 0 {
                    unpinned.anchor()
                } else {
                    source.repository.anchor()
                },
                if fault == 1 {
                    peer.owner.identity_history().unwrap()
                } else {
                    source.owner.identity_history().unwrap()
                },
                source.owner.local_device().unwrap(),
                request(&context, "literal"),
                &if fault == 2 {
                    target_keys()
                } else {
                    storage_keys()
                }
            )
            .is_err()
        );
    }
    same_snapshot(&source.repository, &before);
    source.repository = unpinned;
    assert!(prepare(&source, request(&context, "literal")).is_err());
}

#[test]
fn draft_refuses_substituted_account_device_peer_and_conversation() {
    let (source, _, context) = pair();
    let stranger = Source::new();
    let before = snapshot(&source.repository);
    for fault in 0..4 {
        // Deliberately forged private descriptor, unavailable through the public API.
        let mut forged = ClientConversationV1 {
            binding: context.binding,
        };
        match fault {
            0 => forged.binding.local = verified(&stranger.owner).identity_root(),
            1 => forged.binding.device = stranger.owner.local_device().unwrap(),
            2 => forged.binding.peer = verified(&stranger.owner).identity_root(),
            _ => forged.binding.conversation = ConversationId::from_bytes([79; 32]),
        }
        assert!(prepare(&source, request(&forged, "literal")).is_err());
    }
    same_snapshot(&source.repository, &before);
}

#[test]
fn draft_uses_both_authenticated_role_histories_without_mutation() {
    for kind in [Kind::First, Kind::Recovered] {
        let case = Case::new(kind);
        let context = checked(client_conversation::resolve(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            verified(&case.sender.owner),
            &kind.keys(),
        ));
        let before = snapshot(&case.model);
        let draft = checked(client_message_draft::prepare(
            &case.model,
            case.model.anchor(),
            case.owner.history(),
            case.owner.device(),
            request(&context, "ordinary role"),
            &kind.keys(),
        ));
        assert_eq!(draft.body(), "ordinary role");
        assert_eq!(
            draft.author_manifest_hash(),
            case.owner
                .history()
                .current_manifest()
                .manifest()
                .manifest_hash()
        );
        assert_eq!(
            draft.peer_manifest_hash(),
            case.sender.owner.manifest().unwrap().manifest_hash()
        );
        same_snapshot(&case.model, &before);
    }
}

#[test]
fn draft_rejects_changed_pin_ciphertext_metadata_nonce_and_oversized_history() {
    for fault in 0..4 {
        let mut source = Source::new();
        let peer = Source::new();
        let unpinned = reopened(&source.repository);
        pin(&mut source, &peer);
        let context = checked(resolve(&source, verified(&peer.owner)));
        source.repository = unpinned;
        let record = checked(seal_pinned_history_record_v2_for_import(
            peer.owner.identity_history().unwrap(),
            &storage_keys(),
        ));
        let mut bytes = record.sealed_history().as_bytes().to_vec();
        let mut manifest = record.current_manifest_digest();
        let mut nonce = record.history_nonce();
        match fault {
            0 => *bytes.last_mut().unwrap() ^= 1,
            1 => manifest = handle(221),
            2 => nonce = checked(StateAeadNonce::from_opaque_bytes([221; 12])),
            _ => bytes.resize(150 * 1024, 1),
        }
        install_catalogue_record(
            &mut source,
            checked(PinnedContactHistoryRecord::new(
                record.contact_identity_commitment(),
                record.current_generation(),
                manifest,
                record.history_digest(),
                checked(sealed_state(&bytes)),
                nonce,
            )),
        );
        let before = snapshot(&source.repository);
        assert!(prepare(&source, request(&context, "literal")).is_err());
        same_snapshot(&source.repository, &before);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn draft_preview_roundtrips_literal_text_and_refuses_wrong_or_aliased_names() {
    use wobbegong_secure_client_contract::{
        command::{ReferenceKindV1 as Kind, UntrustedReferenceV1},
        decode_canonical_response_v1, encode_response_into_v1, encoded_response_len_v1,
        response::{
            ResponseDecodeLimitsV1, UntrustedResponseEnvelopeV1, UntrustedResponseV1,
            UntrustedViewV1,
        },
    };
    let (source, _, context) = pair();
    let draft = checked(prepare(
        &source,
        request(&context, "literal \0 é <b>text</b>"),
    ));
    let name = [3; 16];
    let other = [4; 16];
    let reference = |kind, value| UntrustedReferenceV1::new(kind, value).unwrap();
    checked(draft.with_view(
        reference(Kind::Draft, &name),
        reference(Kind::Conversation, &other),
        |view| {
            let response = checked(UntrustedResponseEnvelopeV1::new(
                &[5; 16],
                UntrustedResponseV1::ViewDelivery {
                    control_number: 1,
                    view_token: &[6; 16],
                    projection_generation: 1,
                    remaining_age_ms: 1000,
                    payload: view,
                },
            ));
            let mut bytes =
                zeroize::Zeroizing::new(vec![0; checked(encoded_response_len_v1(&response))]);
            checked(encode_response_into_v1(&response, &mut bytes));
            let decoded = checked(decode_canonical_response_v1(
                &bytes,
                ResponseDecodeLimitsV1::default(),
            ));
            let UntrustedResponseV1::ViewDelivery {
                payload:
                    UntrustedViewV1::DraftPreview {
                        draft: d,
                        conversation: c,
                        body,
                    },
                ..
            } = decoded.record()
            else {
                panic!("wrong preview")
            };
            assert_eq!(d.opaque(), &name);
            assert_eq!(c.opaque(), &other);
            assert_eq!(*body, draft.body());
        },
    ));
    for (a, b, alias) in [
        (Kind::Contact, Kind::Conversation, false),
        (Kind::Draft, Kind::Contact, false),
        (Kind::Draft, Kind::Conversation, true),
    ] {
        assert!(
            draft
                .with_view(
                    reference(a, &name),
                    reference(b, if alias { &name } else { &other }),
                    |_| panic!("invalid names reached callback")
                )
                .is_err()
        );
    }
}
