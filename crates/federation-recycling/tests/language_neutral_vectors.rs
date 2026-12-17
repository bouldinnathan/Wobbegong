use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use wobbegong_federation_recycling::{
    CommandCodecError, CompensationSourceId, ContributionAuthorizationCommitment,
    ContributionReward, ContributionSourceId, LockId, LockPosition, ObligationId,
    ObligationPurposeCommitment, OwnerCommitment, PositionId, PublicRandomness, RandomnessId,
    RecyclingCommand, ReleaseId, ReleasePosition, ResourceClassId, StatePoint, StateRoot,
    TaxedTransfer, TransferId, TransferPurpose,
};

const VECTOR_SOURCE: &str =
    include_str!("../../../test-vectors/legacy-m0/federation-recycling/recycling-command-v1.json");

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .as_object()
        .unwrap_or_else(|| panic!("expected object while reading {key}"))
        .get(key)
        .unwrap_or_else(|| panic!("missing vector field {key}"))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("vector field {key} must be a string"))
}

fn unsigned(value: &Value, key: &str) -> u64 {
    field(value, key)
        .as_u64()
        .unwrap_or_else(|| panic!("vector field {key} must be an unsigned integer"))
}

fn unsigned_usize(value: &Value, key: &str) -> usize {
    usize::try_from(unsigned(value, key))
        .unwrap_or_else(|_| panic!("vector field {key} does not fit this platform's usize"))
}

fn decimal(value: &Value, key: &str) -> u64 {
    text(value, key)
        .parse()
        .unwrap_or_else(|_| panic!("vector field {key} must be a canonical u64 decimal string"))
}

fn hex_bytes(encoded: &str) -> Vec<u8> {
    assert_eq!(encoded.len() % 2, 0, "hex input must have even length");
    encoded
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex must be ASCII");
            u8::from_str_radix(pair, 16).expect("hex must contain only hexadecimal digits")
        })
        .collect()
}

fn fixed_32(value: &Value, key: &str) -> [u8; 32] {
    hex_bytes(text(value, key))
        .try_into()
        .unwrap_or_else(|bytes: Vec<u8>| {
            panic!(
                "vector field {key} must contain 32 bytes, got {}",
                bytes.len()
            )
        })
}

fn state_point(value: &Value) -> StatePoint {
    StatePoint {
        revision: decimal(value, "revision_decimal"),
        root: StateRoot::new(fixed_32(value, "root_hex")),
    }
}

fn command_from_source(source: &Value) -> RecyclingCommand {
    match text(source, "kind") {
        "reward" => {
            let randomness = match field(source, "randomness") {
                Value::Null => None,
                value => Some(PublicRandomness {
                    randomness_id: RandomnessId::new(fixed_32(value, "randomness_id_hex")),
                    reclamation_epoch: decimal(value, "reclamation_epoch_decimal"),
                    words: field(value, "words_decimal")
                        .as_array()
                        .expect("words_decimal must be an array")
                        .iter()
                        .map(|word| {
                            word.as_str()
                                .expect("random word must be a decimal string")
                                .parse()
                                .expect("random word must be a canonical u64")
                        })
                        .collect(),
                    evidence: hex_bytes(text(value, "evidence_hex")),
                }),
            };
            RecyclingCommand::Reward(ContributionReward {
                source_id: ContributionSourceId::new(fixed_32(source, "source_id_hex")),
                compensation_source_id: CompensationSourceId::new(fixed_32(
                    source,
                    "compensation_source_id_hex",
                )),
                resource_class: ResourceClassId::new(fixed_32(source, "resource_class_hex")),
                units: decimal(source, "units_decimal"),
                output_position_id: PositionId::new(fixed_32(source, "output_position_id_hex")),
                beneficiary: OwnerCommitment::new(fixed_32(source, "beneficiary_hex")),
                authorization_commitment: ContributionAuthorizationCommitment::new(fixed_32(
                    source,
                    "authorization_commitment_hex",
                )),
                verification_evidence: hex_bytes(text(source, "verification_evidence_hex")),
                randomness,
                expected_state: state_point(field(source, "expected_state")),
                next_state_root: StateRoot::new(fixed_32(source, "next_state_root_hex")),
            })
        }
        "transfer" => {
            let purpose = field(source, "purpose");
            let purpose = match text(purpose, "kind") {
                "ordinary" => TransferPurpose::Ordinary,
                "direct_service" => TransferPurpose::DirectService(CompensationSourceId::new(
                    fixed_32(purpose, "compensation_source_id_hex"),
                )),
                other => panic!("unsupported transfer purpose {other}"),
            };
            RecyclingCommand::Transfer(TaxedTransfer {
                transfer_id: TransferId::new(fixed_32(source, "transfer_id_hex")),
                purpose,
                resource_class: ResourceClassId::new(fixed_32(source, "resource_class_hex")),
                input_position_id: PositionId::new(fixed_32(source, "input_position_id_hex")),
                output_position_id: PositionId::new(fixed_32(source, "output_position_id_hex")),
                beneficiary: OwnerCommitment::new(fixed_32(source, "beneficiary_hex")),
                gross_units: decimal(source, "gross_units_decimal"),
                authorization_evidence: hex_bytes(text(source, "authorization_evidence_hex")),
                expected_state: state_point(field(source, "expected_state")),
                next_state_root: StateRoot::new(fixed_32(source, "next_state_root_hex")),
            })
        }
        "lock" => RecyclingCommand::Lock(LockPosition {
            lock_id: LockId::new(fixed_32(source, "lock_id_hex")),
            obligation_id: ObligationId::new(fixed_32(source, "obligation_id_hex")),
            purpose_commitment: ObligationPurposeCommitment::new(fixed_32(
                source,
                "purpose_commitment_hex",
            )),
            terminal_epoch: decimal(source, "terminal_epoch_decimal"),
            resource_class: ResourceClassId::new(fixed_32(source, "resource_class_hex")),
            position_id: PositionId::new(fixed_32(source, "position_id_hex")),
            units: decimal(source, "units_decimal"),
            authorization_evidence: hex_bytes(text(source, "authorization_evidence_hex")),
            expected_state: state_point(field(source, "expected_state")),
            next_state_root: StateRoot::new(fixed_32(source, "next_state_root_hex")),
        }),
        "release" => RecyclingCommand::Release(ReleasePosition {
            release_id: ReleaseId::new(fixed_32(source, "release_id_hex")),
            lock_id: LockId::new(fixed_32(source, "lock_id_hex")),
            authorization_evidence: hex_bytes(text(source, "authorization_evidence_hex")),
            expected_state: state_point(field(source, "expected_state")),
            next_state_root: StateRoot::new(fixed_32(source, "next_state_root_hex")),
        }),
        other => panic!("unsupported recycling command kind {other}"),
    }
}

fn vector_cases() -> Value {
    serde_json::from_str(VECTOR_SOURCE).expect("committed vector set must be valid JSON")
}

#[test]
fn positive_language_neutral_vectors_match_the_public_codec() {
    let document = vector_cases();
    let cases = field(&document, "cases")
        .as_array()
        .expect("cases must be an array");
    let positives: Vec<_> = cases
        .iter()
        .filter(|case| text(case, "case_type") == "positive")
        .collect();
    assert_eq!(positives.len(), 4, "expected all four positive commands");
    let actual_kinds: BTreeSet<_> = positives
        .iter()
        .map(|case| text(field(case, "source"), "kind"))
        .collect();
    let expected_kinds: BTreeSet<_> = ["reward", "transfer", "lock", "release"]
        .into_iter()
        .collect();
    assert_eq!(actual_kinds, expected_kinds, "positive command-kind drift");

    for case in positives {
        let id = text(case, "id");
        let command = command_from_source(field(case, "source"));
        let expected = hex_bytes(text(case, "input_hex"));
        assert_eq!(
            expected.len(),
            unsigned_usize(case, "input_length"),
            "length mismatch for {id}"
        );
        assert_eq!(
            command.encode_canonical().expect("fixture must encode"),
            expected,
            "encoding mismatch for {id}"
        );
        let decoded = RecyclingCommand::decode_canonical(&expected)
            .unwrap_or_else(|error| panic!("positive vector {id} failed to decode: {error}"));
        assert_eq!(decoded, command, "typed decode mismatch for {id}");
        assert_eq!(
            decoded
                .encode_canonical()
                .expect("decoded fixture must encode"),
            expected,
            "decode/re-encode mismatch for {id}"
        );
    }
}

#[test]
fn negative_language_neutral_vectors_match_typed_errors_and_mutations() {
    let document = vector_cases();
    let cases = field(&document, "cases")
        .as_array()
        .expect("cases must be an array");
    let bases: BTreeMap<_, _> = cases
        .iter()
        .filter(|case| text(case, "case_type") == "positive")
        .map(|case| {
            (
                text(case, "id").to_owned(),
                hex_bytes(text(case, "input_hex")),
            )
        })
        .collect();
    assert_eq!(bases.len(), 4, "expected four distinct positive base cases");

    let negatives: Vec<_> = cases
        .iter()
        .filter(|case| text(case, "case_type") == "negative")
        .collect();
    assert_eq!(negatives.len(), 5, "expected all five negative cases");
    let actual_errors: BTreeSet<_> = negatives
        .iter()
        .map(|case| text(field(case, "expected"), "rust_error"))
        .collect();
    let expected_errors: BTreeSet<_> = [
        "UnknownVersion",
        "UnknownKind",
        "Truncated",
        "TrailingBytes",
        "NonCanonical",
    ]
    .into_iter()
    .collect();
    assert_eq!(actual_errors, expected_errors, "negative error-class drift");
    for case in negatives {
        let id = text(case, "id");
        let input = hex_bytes(text(case, "input_hex"));
        assert_eq!(
            input.len(),
            unsigned_usize(case, "input_length"),
            "length mismatch for {id}"
        );

        let mutation = field(case, "mutation");
        let offset = unsigned_usize(mutation, "offset");
        let delete_length = unsigned_usize(mutation, "delete_length");
        let mut reconstructed = bases
            .get(text(case, "base_id"))
            .unwrap_or_else(|| panic!("unknown base vector for {id}"))
            .clone();
        let mutation_end = offset
            .checked_add(delete_length)
            .unwrap_or_else(|| panic!("mutation range overflows for {id}"));
        assert!(
            mutation_end <= reconstructed.len(),
            "mutation range is out of bounds for {id}"
        );
        reconstructed.splice(
            offset..mutation_end,
            hex_bytes(text(mutation, "insert_hex")),
        );
        assert_eq!(reconstructed, input, "mutation mismatch for {id}");

        let actual = RecyclingCommand::decode_canonical(&input)
            .expect_err("negative vector must be rejected");
        let expected = field(case, "expected");
        let matches = match (text(expected, "rust_error"), actual) {
            ("UnknownVersion", CommandCodecError::UnknownVersion(version)) => {
                version.to_string() == text(expected, "detail_decimal")
            }
            ("UnknownKind", CommandCodecError::UnknownKind(kind)) => {
                kind.to_string() == text(expected, "detail_decimal")
            }
            ("Truncated", CommandCodecError::Truncated)
            | ("TrailingBytes", CommandCodecError::TrailingBytes)
            | ("NonCanonical", CommandCodecError::NonCanonical) => true,
            _ => false,
        };
        assert!(matches, "typed error mismatch for {id}");
    }
}
