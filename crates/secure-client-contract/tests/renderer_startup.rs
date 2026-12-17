//! Literal synthetic syntax only; no transport, renderer or admission evidence.
#![cfg(feature = "renderer-startup-evidence")]
#![forbid(unsafe_code)]

use wobbegong_secure_client_contract::{
    command::{CommandDecodeLimitsV1, UntrustedCommandV1, UntrustedRequestV1},
    renderer_startup::*,
    response::{
        ControlDispositionV1, ControlKindV1, ProtocolLaneV1, ProtocolRoleV1,
        ResponseDecodeLimitsV1, ResponseWireErrorCodeV1 as Code, ResponseWireErrorV1,
        UntrustedControlRequestV1, UntrustedControlV1, UntrustedProtocolHelloV1,
        UntrustedResponseEnvelopeV1, UntrustedResponseV1,
    },
    *,
};

const ATTACHMENT: &[u8; 16] = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";
// Independent complete canonical CBOR literals. No codec or exported domain/
// selector constant constructs these expected bytes.
const CORE_CONTROL: &[u8] = b"\xa6\x00\x58\x2dorg.wobbegong.secure-client.renderer-protocol\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x01\x04\x01\x05\x01";
const CORE_DATA: &[u8] = b"\xa6\x00\x58\x2dorg.wobbegong.secure-client.renderer-protocol\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x01\x04\x02\x05\x01";
const GUI_CONTROL: &[u8] = b"\xa6\x00\x58\x2dorg.wobbegong.secure-client.renderer-protocol\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x02\x04\x01\x05\x01";
const GUI_DATA: &[u8] = b"\xa6\x00\x58\x2dorg.wobbegong.secure-client.renderer-protocol\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x02\x04\x02\x05\x01";
const REPORT: &[u8] = b"\xa4\x00\x58\x2corg.wobbegong.secure-client.renderer-startup\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x01";
const ACCEPTED: &[u8] = b"\xa4\x00\x58\x2corg.wobbegong.secure-client.renderer-startup\x01\x01\x02\x50\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x03\x02";
const HELLOS: [(&[u8], ProtocolRoleV1, ProtocolLaneV1); 4] = [
    (CORE_CONTROL, ProtocolRoleV1::Core, ProtocolLaneV1::Control),
    (CORE_DATA, ProtocolRoleV1::Core, ProtocolLaneV1::Data),
    (GUI_CONTROL, ProtocolRoleV1::Gui, ProtocolLaneV1::Control),
    (GUI_DATA, ProtocolRoleV1::Gui, ProtocolLaneV1::Data),
];
const STARTUPS: [(&[u8], RendererStartupKindV1); 2] = [
    (REPORT, RendererStartupKindV1::Report),
    (ACCEPTED, RendererStartupKindV1::Accepted),
];

#[derive(Clone, Copy)]
enum Record {
    Hello,
    Startup,
}
impl Record {
    fn decode(self, bytes: &[u8], maximum: usize) -> Result<(), ResponseWireErrorV1> {
        match self {
            Self::Hello => decode_canonical_renderer_protocol_hello_v1(bytes, maximum).map(|_| ()),
            Self::Startup => decode_canonical_renderer_startup_v1(bytes, maximum).map(|_| ()),
        }
    }
    fn fields(self) -> &'static [(usize, usize)] {
        match self {
            Self::Hello => &[(1, 49), (49, 51), (51, 69), (69, 71), (71, 73), (73, 75)],
            Self::Startup => &[(1, 48), (48, 50), (50, 68), (68, 70)],
        }
    }
    fn attachment_start(self) -> usize {
        match self {
            Self::Hello => 53,
            Self::Startup => 52,
        }
    }
}
const RECORDS: [(Record, &[u8]); 6] = [
    (Record::Hello, CORE_CONTROL),
    (Record::Hello, CORE_DATA),
    (Record::Hello, GUI_CONTROL),
    (Record::Hello, GUI_DATA),
    (Record::Startup, REPORT),
    (Record::Startup, ACCEPTED),
];

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "fixed synthetic syntax changed");
}
fn replaced(bytes: &[u8], start: usize, end: usize, replacement: &[u8]) -> Vec<u8> {
    [&bytes[..start], replacement, &bytes[end..]].concat()
}
fn refused(record: Record, bytes: &[u8]) {
    assert!(
        record.decode(bytes, 1024).is_err(),
        "malformed syntax accepted"
    );
}
fn error_code(record: Record, bytes: &[u8], maximum: usize, expected: Code) {
    assert_eq!(record.decode(bytes, maximum).unwrap_err().code(), expected);
}
fn encoding(expected: &[u8], encode: impl Fn(&mut [u8]) -> Result<usize, ResponseWireErrorV1>) {
    for size in 0..expected.len() {
        let mut output = vec![0x5a; expected.len() + 7];
        assert_eq!(
            encode(&mut output[..size]).unwrap_err().code(),
            Code::BufferTooSmall
        );
        assert!(output.iter().all(|byte| *byte == 0x5a));
    }
    for size in [expected.len(), expected.len() + 1, 1024, 1040] {
        let mut output = vec![0x5a; size];
        assert_eq!(encode(&mut output), Ok(expected.len()));
        same(&output[..expected.len()], expected);
        assert!(output[expected.len()..].iter().all(|byte| *byte == 0x5a));
    }
}

#[test]
fn literal_hellos_cover_every_role_lane_and_borrow_input_attachment() {
    same(
        RENDERER_PROTOCOL_DOMAIN_V1,
        b"org.wobbegong.secure-client.renderer-protocol",
    );
    assert_eq!(MAX_RENDERER_STARTUP_BYTES_V1, 1024);
    for (literal, role, lane) in HELLOS {
        assert_eq!(literal.len(), 75);
        let input = literal.to_vec();
        let decoded = decode_canonical_renderer_protocol_hello_v1(&input, input.len()).unwrap();
        same(decoded.attachment(), ATTACHMENT);
        assert!(decoded.attachment().as_ptr().eq(&input[53..].as_ptr()));
        assert_eq!(decoded.role(), role);
        assert_eq!(decoded.lane(), lane);
        let value = UntrustedRendererProtocolHelloV1::new(ATTACHMENT, role, lane).unwrap();
        assert_eq!(
            encoded_renderer_protocol_hello_len_v1(&value),
            Ok(literal.len())
        );
        encoding(literal, |output| {
            encode_renderer_protocol_hello_into_v1(&value, output)
        });
        encoding(literal, |output| {
            encode_renderer_protocol_hello_into_v1(&decoded, output)
        });
    }
}

#[test]
fn literal_startup_kinds_borrow_input_and_preflight_every_output_length() {
    same(
        RENDERER_STARTUP_DOMAIN_V1,
        b"org.wobbegong.secure-client.renderer-startup",
    );
    for (literal, kind) in STARTUPS {
        assert_eq!(literal.len(), 70);
        let input = literal.to_vec();
        let decoded = decode_canonical_renderer_startup_v1(&input, input.len()).unwrap();
        same(decoded.attachment(), ATTACHMENT);
        assert!(decoded.attachment().as_ptr().eq(&input[52..].as_ptr()));
        assert_eq!(decoded.kind(), kind);
        assert_eq!(kind.number(), literal[69]);
        let value = UntrustedRendererStartupV1::new(ATTACHMENT, kind).unwrap();
        assert_eq!(encoded_renderer_startup_len_v1(&value), Ok(literal.len()));
        encoding(literal, |output| {
            encode_renderer_startup_into_v1(&value, output)
        });
        encoding(literal, |output| {
            encode_renderer_startup_into_v1(&decoded, output)
        });
    }
}

#[test]
fn every_truncated_prefix_and_trailing_byte_refuses() {
    for (record, literal) in RECORDS {
        for end in 0..literal.len() {
            refused(record, &literal[..end]);
        }
        for suffix in [&b"\x00"[..], &b"\xff"[..], literal] {
            error_code(
                record,
                &[literal, suffix].concat(),
                1024,
                Code::TrailingBytes,
            );
        }
    }
}

#[test]
fn caller_limits_are_exact_and_cannot_raise_the_hard_ceiling() {
    for (record, literal) in RECORDS {
        for maximum in [0, 1025, usize::MAX] {
            error_code(record, literal, maximum, Code::InvalidLimits);
        }
        for maximum in 1..literal.len() {
            error_code(record, literal, maximum, Code::RecordLimit);
        }
        assert!(record.decode(literal, literal.len()).is_ok());
        assert!(record.decode(literal, 1024).is_ok());
        error_code(record, &[0; 1025], 1024, Code::RecordLimit);
    }
}

#[test]
fn every_missing_duplicate_reordered_or_unknown_map_key_refuses() {
    for (record, literal) in RECORDS {
        let fields = record.fields();
        assert_eq!(fields.last().unwrap().1, literal.len());
        for &(start, end) in fields {
            let mut missing = replaced(literal, start, end, &[]);
            refused(record, &missing);
            missing[0] -= 1;
            refused(record, &missing);
            let mut duplicate = replaced(literal, end, end, &literal[start..end]);
            refused(record, &duplicate);
            duplicate[0] += 1;
            refused(record, &duplicate);
            refused(record, &replaced(literal, start, start + 1, &[9]));
        }
        for adjacent in fields.windows(2) {
            let [(start, middle), (_, end)] = adjacent else {
                unreachable!()
            };
            let swapped = [&literal[*middle..*end], &literal[*start..*middle]].concat();
            refused(record, &replaced(literal, *start, *end, &swapped));
            // A duplicate key without increasing map length is also invalid.
            refused(
                record,
                &replaced(literal, *middle, *middle + 1, &literal[*start..=*start]),
            );
        }
    }
}

#[test]
fn wrong_domain_version_suite_and_attachment_shape_refuse() {
    for (record, literal) in RECORDS {
        let mut domain = literal.to_vec();
        domain[4] ^= 1;
        error_code(record, &domain, 1024, Code::UnsupportedDomain);
        for value in [0, 2, 23] {
            let version = record.fields()[1].0 + 1;
            error_code(
                record,
                &replaced(literal, version, version + 1, &[value]),
                1024,
                Code::UnsupportedVersion,
            );
            if matches!(record, Record::Hello) {
                error_code(
                    record,
                    &replaced(literal, 74, 75, &[value]),
                    1024,
                    Code::UnsupportedVersion,
                );
            }
        }
        let start = record.attachment_start();
        error_code(
            record,
            &replaced(literal, start, start + 16, &[0; 16]),
            1024,
            Code::InvalidField,
        );
        for size in [0, 15, 17] {
            let mut field = vec![0x40 + u8::try_from(size).unwrap()];
            field.extend(std::iter::repeat_n(1, size));
            refused(record, &replaced(literal, start - 1, start + 16, &field));
        }
        refused(record, &replaced(literal, 2, 3, &[0x78])); // Text domain, not bytes.
        refused(record, &replaced(literal, start - 1, start, &[0x70])); // Text scope.
    }
}

#[test]
fn selectors_are_closed_and_zero_scope_constructors_refuse() {
    let invalid: &[&[u8]] = &[
        b"\x00",
        b"\x03",
        b"\x17",
        b"\x18\x18",
        b"\x18\xff",
        b"\x1b\xff\xff\xff\xff\xff\xff\xff\xff",
    ];
    for (record, literal) in RECORDS {
        let selectors: &[usize] = match record {
            Record::Hello => &[70, 72],
            Record::Startup => &[69],
        };
        for &index in selectors {
            for value in invalid {
                error_code(
                    record,
                    &replaced(literal, index, index + 1, value),
                    1024,
                    Code::UnknownSelector,
                );
            }
        }
    }
    for (_, role, lane) in HELLOS {
        assert_eq!(
            UntrustedRendererProtocolHelloV1::new(&[0; 16], role, lane)
                .unwrap_err()
                .code(),
            Code::InvalidField
        );
    }
    for (_, kind) in STARTUPS {
        assert_eq!(
            UntrustedRendererStartupV1::new(&[0; 16], kind)
                .unwrap_err()
                .code(),
            Code::InvalidField
        );
    }
    for value in [0, 3, 23, 24, 255, u64::MAX] {
        assert_eq!(
            RendererStartupKindV1::try_from(value).unwrap_err().code(),
            Code::UnknownSelector
        );
    }
}

fn nonminimal_heads(record: Record, literal: &[u8]) {
    let mut scalar_positions: Vec<_> = record.fields().iter().map(|field| field.0).collect();
    scalar_positions.push(record.fields()[1].0 + 1);
    scalar_positions.push(literal.len() - 1);
    if matches!(record, Record::Hello) {
        scalar_positions.extend([70, 72]);
    }
    for index in scalar_positions {
        let value = literal[index];
        for width in [1, 2, 4, 8] {
            let head = match width {
                1 => 0x18,
                2 => 0x19,
                4 => 0x1a,
                _ => 0x1b,
            };
            let mut replacement = vec![head];
            replacement.extend_from_slice(&u64::from(value).to_be_bytes()[8 - width..]);
            error_code(
                record,
                &replaced(literal, index, index + 1, &replacement),
                1024,
                Code::NonCanonicalEncoding,
            );
        }
    }
    error_code(
        record,
        &replaced(literal, 0, 1, &[0xb8, literal[0] & 31]),
        1024,
        Code::NonCanonicalEncoding,
    );
    error_code(
        record,
        &replaced(literal, 2, 4, &[0x59, 0, literal[3]]),
        1024,
        Code::NonCanonicalEncoding,
    );
    let start = record.attachment_start();
    error_code(
        record,
        &replaced(literal, start - 1, start, &[0x58, 16]),
        1024,
        Code::NonCanonicalEncoding,
    );
}

#[test]
fn nonminimal_indefinite_tagged_and_wrong_major_types_refuse() {
    for (record, literal) in RECORDS {
        nonminimal_heads(record, literal);
        let indefinite_map = [&b"\xbf"[..], &literal[1..], &b"\xff"[..]].concat();
        refused(record, &indefinite_map);
        for (index, end) in [
            (2, record.fields()[0].1),
            (
                record.attachment_start() - 1,
                record.attachment_start() + 16,
            ),
        ] {
            // Complete indefinite byte strings containing one definite chunk.
            let indefinite = [&b"\x5f"[..], &literal[index..end], &b"\xff"[..]].concat();
            refused(record, &replaced(literal, index, end, &indefinite));
            refused(record, &replaced(literal, index, index, &[0xc0]));
        }
        refused(record, &[&b"\xc0"[..], literal].concat());
        for &index in &[0, 1, record.fields()[1].0 + 1, literal.len() - 1] {
            for value in [
                &b"\x20"[..],
                &b"\xf5"[..],
                &b"\xf6"[..],
                &b"\x80"[..],
                &b"\xf9\x00\x00"[..],
            ] {
                refused(record, &replaced(literal, index, index + 1, value));
            }
        }
    }
}

#[test]
fn new_domains_cannot_cross_decode_or_enter_any_legacy_family() {
    for (record, literal) in RECORDS {
        let other = match record {
            Record::Hello => Record::Startup,
            Record::Startup => Record::Hello,
        };
        refused(other, literal);
        assert!(decode_canonical_protocol_hello_v1(literal, 1024).is_err());
        assert!(decode_canonical_control_v1(literal, 1024).is_err());
        assert!(decode_canonical_response_v1(literal, ResponseDecodeLimitsV1::default()).is_err());
        assert!(decode_canonical_command_v1(literal, CommandDecodeLimitsV1::default()).is_err());
    }
}

fn refuse_legacy(bytes: &[u8]) {
    refused(Record::Hello, bytes);
    refused(Record::Startup, bytes);
}

#[test]
fn valid_legacy_hellos_commands_controls_and_responses_cannot_enter_new_domains() {
    let mut output = [0; 1024];
    for (_, role, lane) in HELLOS {
        let value = UntrustedProtocolHelloV1::new(ATTACHMENT, role, lane).unwrap();
        let length = encode_protocol_hello_into_v1(&value, &mut output).unwrap();
        assert!(decode_canonical_protocol_hello_v1(&output[..length], 1024).is_ok());
        refuse_legacy(&output[..length]);
    }
    let command = UntrustedRequestV1::new(ATTACHMENT, 1, UntrustedCommandV1::ListProfiles).unwrap();
    let length = encode_command_into_v1(&command, &mut output).unwrap();
    assert!(
        decode_canonical_command_v1(&output[..length], CommandDecodeLimitsV1::default()).is_ok()
    );
    refuse_legacy(&output[..length]);
    let control = UntrustedControlRequestV1::new(
        ATTACHMENT,
        1,
        UntrustedControlV1::ReleaseView {
            view_token: ATTACHMENT,
        },
    )
    .unwrap();
    let length = encode_control_into_v1(&control, &mut output).unwrap();
    assert!(decode_canonical_control_v1(&output[..length], 1024).is_ok());
    refuse_legacy(&output[..length]);
    let response = UntrustedResponseEnvelopeV1::new(
        ATTACHMENT,
        UntrustedResponseV1::ControlReceipt {
            control_number: 1,
            control: ControlKindV1::AcknowledgeTerminal,
            disposition: ControlDispositionV1::Applied,
        },
    )
    .unwrap();
    let length = encode_response_into_v1(&response, &mut output).unwrap();
    assert!(
        decode_canonical_response_v1(&output[..length], ResponseDecodeLimitsV1::default()).is_ok()
    );
    refuse_legacy(&output[..length]);
}

#[test]
fn diagnostic_formatting_never_contains_attachment_or_record_bytes() {
    let hello = UntrustedRendererProtocolHelloV1::new(
        ATTACHMENT,
        ProtocolRoleV1::Gui,
        ProtocolLaneV1::Control,
    )
    .unwrap();
    let startup =
        UntrustedRendererStartupV1::new(ATTACHMENT, RendererStartupKindV1::Report).unwrap();
    assert_eq!(
        format!("{hello:?}"),
        "UntrustedRendererProtocolHelloV1([redacted])"
    );
    assert_eq!(
        format!("{startup:?}"),
        "UntrustedRendererStartupV1([redacted])"
    );
    let error = decode_canonical_renderer_startup_v1(&[0], 1024).unwrap_err();
    assert_eq!(
        format!("{error:?}"),
        "ResponseWireErrorV1(MalformedEncoding)"
    );
    assert_eq!(
        format!("{error}"),
        "secure client response syntax rejected: MalformedEncoding"
    );
}
