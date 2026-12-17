//! Description data are never fresh consent or native authority.
use super::*;
use crate::integration_evidence::{
    ContactJournalRequestV1,
    contact_confirmation_intent::{recovery, tests::journal_model},
    tests::storage_keys,
};
use wobbegong_secure_repository::ContactConfirmationPhaseV1;

fn entries(count: usize) -> Vec<crate::integration_evidence::ContactJournalEntryV1> {
    let model = journal_model(count);
    recovery::read(
        &model,
        model.anchor(),
        &ContactJournalRequestV1::first(),
        &storage_keys(),
    )
    .unwrap()
    .into_parts()
    .0
}

#[test]
fn abandonment_description_keeps_prepared_identity_and_refuses_terminal_records() {
    let entries = entries(4);
    let mut prepared = 0;
    let mut refused = 0;
    for entry in &entries {
        if entry.phase() == ContactConfirmationPhaseV1::Prepared {
            let view = NativeAbandonmentConsentViewV1::from_entry(entry).unwrap();
            assert_eq!(
                view.peer_identity_commitment(),
                &entry.binding().peer_identity().as_bytes()
            );
            let repeated = NativeAbandonmentConsentViewV1::from_entry(entry).unwrap();
            assert_eq!(view, repeated);
            assert_eq!(view.digest(), repeated.digest());
            assert_eq!(
                format!("{view:?}"),
                "NativeAbandonmentConsentViewV1([redacted])"
            );
            prepared += 1;
        } else {
            assert!(NativeAbandonmentConsentViewV1::from_entry(entry).is_err());
            refused += 1;
        }
    }
    assert_eq!((prepared, refused), (1, 3));
}

#[test]
fn abandonment_description_is_exact_bounded_data_with_no_trailing_or_empty_fields() {
    let entry = entries(1).pop().unwrap();
    let view = NativeAbandonmentConsentViewV1::from_entry(&entry).unwrap();
    let mut encoded = Vec::new();
    view.encode_into(&mut encoded).unwrap();
    assert_eq!(encoded.len(), BYTES);
    assert_eq!(
        NativeAbandonmentConsentViewV1::parse(&encoded).unwrap(),
        view
    );
    for length in 0..BYTES {
        assert!(NativeAbandonmentConsentViewV1::parse(&encoded[..length]).is_err());
    }
    for at in [0, 32] {
        let mut zeroed = encoded.clone();
        zeroed[at..at + 32].fill(0);
        assert!(NativeAbandonmentConsentViewV1::parse(&zeroed).is_err());
    }
    encoded.push(0);
    assert!(NativeAbandonmentConsentViewV1::parse(&encoded).is_err());
}

#[test]
fn abandonment_description_digest_covers_each_displayed_byte() {
    let entry = entries(1).pop().unwrap();
    let view = NativeAbandonmentConsentViewV1::from_entry(&entry).unwrap();
    let expected = view.digest();
    let mut encoded = Vec::new();
    view.encode_into(&mut encoded).unwrap();
    for index in 0..BYTES {
        let mut changed = encoded.clone();
        changed[index] ^= 1;
        let parsed = NativeAbandonmentConsentViewV1::parse(&changed).unwrap();
        // Parsing only describes bytes. Original-purpose binding must reject
        // this changed description; it cannot be used as a consent receipt.
        assert_ne!(parsed.digest(), expected);
    }
}
