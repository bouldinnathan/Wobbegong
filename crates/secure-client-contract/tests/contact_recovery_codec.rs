//! Literal synthetic candidates; no native journal or fresh authentication is forged.
#![cfg(feature = "response-contract-evidence")]
use wobbegong_secure_client_contract::{
    command::{
        CommandKindV1, ReferenceKindV1 as K, UntrustedCommandV1 as C, UntrustedReferenceV1 as Ref,
        UntrustedRequestV1,
    },
    response::*,
    *,
};
const SCOPE: [u8; 16] = [0x51; 16];
const PEER: [u8; 32] = [0x52; 32];
fn reference(kind: K, name: &[u8; 16]) -> Ref<'_> {
    Ref::new(kind, name).unwrap()
}
fn page<'a>(
    entries: &'a [ContactOperationEntryV1<'a>],
    cursor: Option<Ref<'a>>,
) -> Result<UntrustedResponseEnvelopeV1<'a>, ResponseWireErrorV1> {
    UntrustedResponseEnvelopeV1::new(
        &SCOPE,
        UntrustedResponseV1::ViewDelivery {
            control_number: 1,
            view_token: &SCOPE,
            projection_generation: 1,
            remaining_age_ms: 5000,
            payload: UntrustedViewV1::ContactOperationList {
                entries: ContactOperationEntriesV1::new(entries)?,
                cursor,
            },
        },
    )
}
fn encoded(value: &UntrustedResponseEnvelopeV1<'_>) -> Vec<u8> {
    let mut bytes = vec![0; encoded_response_len_v1(value).unwrap()];
    encode_response_into_v1(value, &mut bytes).unwrap();
    bytes
}
fn names() -> [[u8; 16]; 33] {
    core::array::from_fn(|i| u128::try_from(i + 1).unwrap().to_be_bytes())
}
fn entries(names: &[[u8; 16]]) -> Vec<ContactOperationEntryV1<'_>> {
    names
        .iter()
        .enumerate()
        .map(|(i, name)| ContactOperationEntryV1 {
            operation: reference(K::ContactOperation, name),
            ordinal: u8::try_from(i + 1).unwrap(),
            peer_identity: &PEER,
            phase: ContactOperationPhaseV1::try_from(1 + u64::try_from(i % 4).unwrap()).unwrap(),
        })
        .collect()
}

#[test]
fn journal_pages_borrow_repeated_peers_and_all_historical_phases_with_lower_limits() {
    let names = names();
    let values = entries(&names[..32]);
    let value = page(&values, Some(reference(K::Cursor, &names[32]))).unwrap();
    let bytes = encoded(&value);
    let decoded = decode_canonical_response_v1(&bytes, ResponseDecodeLimitsV1::default()).unwrap();
    let UntrustedResponseV1::ViewDelivery {
        payload: UntrustedViewV1::ContactOperationList { entries, cursor },
        ..
    } = decoded.record()
    else {
        panic!("wrong fixture family")
    };
    assert_eq!(entries.len(), 32);
    assert!(cursor.is_some());
    assert!(entries.get(32).is_none());
    for i in 0..32 {
        let entry = entries.get(i).unwrap();
        assert!(entry.operation.opaque().eq(&names[i]));
        assert_eq!(entry.phase, values[i].phase);
        assert!(entry.peer_identity.eq(&PEER));
        assert!(bytes.as_ptr_range().contains(&entry.peer_identity.as_ptr()));
    }
    assert!(
        decode_canonical_response_v1(
            &bytes,
            ResponseDecodeLimitsV1::new(65536, 8192, 31).unwrap()
        )
        .is_err()
    );
    assert!(
        decode_canonical_response_v1(
            &bytes,
            ResponseDecodeLimitsV1::new(bytes.len() - 1, 8192, 32).unwrap()
        )
        .is_err()
    );
    assert!(
        decode_canonical_response_v1(
            &bytes,
            ResponseDecodeLimitsV1::new(bytes.len(), 8192, 32).unwrap()
        )
        .is_ok()
    );
    assert_eq!(
        format!("{entries:?}"),
        "ContactOperationEntriesV1([redacted])"
    );
}

#[test]
fn fixed_continuation_requires_full_page_and_distinct_issued_name_syntax() {
    let names = names();
    let values = entries(&names);
    assert!(ContactOperationEntriesV1::new(&values).is_err());
    assert!(page(&[], None).is_ok());
    for count in [0, 1, 31] {
        assert!(page(&values[..count], None).is_ok());
        assert!(page(&values[..count], Some(reference(K::Cursor, &names[32]))).is_err());
    }
    assert!(page(&values[..32], Some(reference(K::Cursor, &names[0]))).is_err());
    assert!(
        page(
            &values[..32],
            Some(reference(K::ContactOperation, &names[32]))
        )
        .is_err()
    );
    assert!(page(&values[..32], Some(reference(K::Cursor, &names[32]))).is_ok());
}

#[test]
fn operation_alias_order_and_cross_domain_references_are_rejected() {
    let names = names();
    for kind in 1..=14 {
        let kind = K::try_from(kind).unwrap();
        let mut values = entries(&names[..2]);
        values[0].operation = reference(kind, &names[0]);
        assert_eq!(page(&values, None).is_ok(), kind == K::ContactOperation);
    }
    let mut values = entries(&names[..2]);
    values[1].operation = reference(K::ContactOperation, &names[0]);
    assert!(page(&values, None).is_err());
    for ordinal in [0, 1, 33] {
        let mut values = entries(&names[..2]);
        values[1].ordinal = ordinal;
        assert!(page(&values, None).is_err());
    }
    for number in [0, 5, u64::MAX] {
        assert!(ContactOperationPhaseV1::try_from(number).is_err());
    }
}

#[test]
fn recovery_commands_accept_only_their_distinct_typed_positions() {
    for kind in 1..=14 {
        let kind = K::try_from(kind).unwrap();
        for selector in [31, 32, 33] {
            let command = match selector {
                31 => C::ListContactOperations {
                    cursor: Some(reference(kind, &SCOPE)),
                },
                32 => C::PrepareContactAbandonment {
                    operation: reference(kind, &SCOPE),
                },
                _ => C::AbandonContactOperation {
                    intent: reference(kind, &SCOPE),
                },
            };
            let expected = kind
                == match selector {
                    31 => K::Cursor,
                    32 => K::ContactOperation,
                    _ => K::Intent,
                };
            assert_eq!(
                UntrustedRequestV1::new(&SCOPE, 1, command).is_ok(),
                expected
            );
        }
    }
    assert!(UntrustedRequestV1::new(&SCOPE, 1, C::ListContactOperations { cursor: None }).is_ok());
    assert_eq!(
        ViewKindV1::for_command(CommandKindV1::AbandonContactOperation),
        ViewKindV1::ContactAbandonmentOutcome
    );
}

#[test]
fn preview_and_outcome_cannot_be_send_or_verified_contact_references() {
    for kind in 1..=14 {
        let kind = K::try_from(kind).unwrap();
        for preview in [false, true] {
            let payload = if preview {
                UntrustedViewV1::ContactAbandonmentPreview {
                    intent: reference(K::Intent, &SCOPE),
                    operation: reference(kind, &SCOPE),
                    peer_identity: &PEER,
                }
            } else {
                UntrustedViewV1::ContactAbandonmentOutcome {
                    operation: reference(kind, &SCOPE),
                }
            };
            let value = UntrustedResponseEnvelopeV1::new(
                &SCOPE,
                UntrustedResponseV1::ViewDelivery {
                    control_number: 1,
                    view_token: &SCOPE,
                    projection_generation: 1,
                    remaining_age_ms: 1,
                    payload,
                },
            );
            assert_eq!(value.is_ok(), kind == K::ContactOperation);
        }
    }
}
