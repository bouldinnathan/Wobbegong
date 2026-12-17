//! Safe plaintext-owner checks, not physical-memory erasure evidence.

use super::*;
use zeroize::{Zeroize, ZeroizeOnDrop};

fn protected<T: ZeroizeOnDrop>(_: &T) {}

#[test]
fn dm_body_and_clones_keep_independent_zeroizing_owners_in_default_builds() {
    let mut event = DmTextEventV1::from_signed_parts(
        ConversationId::from_bytes([1; 32]),
        EventId::from_bytes([2; 32]),
        IdentityRoot::from_bytes([3; 32]).unwrap(),
        DeviceId::from_bytes([4; 32]),
        1,
        "public synthetic body".to_owned(),
        [5; 64],
    )
    .unwrap();
    protected(&event.body);
    let clone = event.clone();
    assert_ne!(event.body.as_ptr(), clone.body.as_ptr());
    event.body.zeroize();
    assert_eq!(event.body().len(), 0);
    assert_eq!(clone.body(), "public synthetic body");
    assert!(!format!("{clone:?}").contains("public synthetic body"));
}

#[test]
fn rejected_body_and_signature_constructors_return_only_bounded_errors() {
    for (body, generation, signature, expected) in [
        (String::new(), 1, [5; 64], EndpointError::TextBounds),
        (
            "a".repeat(MAX_TEXT_BODY_BYTES + 1),
            1,
            [5; 64],
            EndpointError::TextBounds,
        ),
        (
            "synthetic".to_owned(),
            0,
            [5; 64],
            EndpointError::AuthorizationRejected,
        ),
        (
            "synthetic".to_owned(),
            1,
            [0; 64],
            EndpointError::AuthorizationRejected,
        ),
    ] {
        assert_eq!(
            DmTextEventV1::from_signed_parts(
                ConversationId::from_bytes([1; 32]),
                EventId::from_bytes([2; 32]),
                IdentityRoot::from_bytes([3; 32]).unwrap(),
                DeviceId::from_bytes([4; 32]),
                generation,
                body,
                signature,
            ),
            Err(expected)
        );
    }
}

#[cfg(feature = "integration-evidence")]
#[test]
fn authorization_statements_are_guarded_with_capacity_before_plaintext_copy() {
    for body in [
        "a".to_owned(),
        "x".repeat(MAX_TEXT_BODY_BYTES),
        "🦈".repeat(MAX_TEXT_BODY_BYTES / 4),
    ] {
        let mut statement = integration_evidence::dm_text_authorization_statement(
            ConversationId::from_bytes([1; 32]),
            EventId::from_bytes([2; 32]),
            IdentityRoot::from_bytes([3; 32]).unwrap(),
            DeviceId::from_bytes([4; 32]),
            u64::MAX,
            &body,
        )
        .unwrap();
        protected(&statement);
        let initial = b"wobbegong.secure-v1.dm-text-authorization\0".len() + body.len() + 256;
        assert_eq!(statement.capacity(), initial);
        assert!(statement.ends_with(body.as_bytes()));
        statement.zeroize();
        assert!(statement.is_empty());
    }
}
