#![cfg(feature = "command-contract-evidence")]

//! Pure syntax fixtures. No fixture proves reference issuance, authentication,
//! sequencing, IPC admission, native custody, or a performed command.

use wobbegong_secure_client_contract::command::{
    COMMAND_DOMAIN_V1, COMMAND_VERSION_V1, CommandDecodeLimitsV1, CommandKindV1,
    CommandWireErrorCodeV1 as Code, CommandWireErrorV1, ContactInvitationDirectionV1,
    MAX_ACTION_BYTES_V1, MAX_COMMAND_BYTES_V1, MAX_CONTACT_INVITATION_FILE_BYTES_V1,
    MAX_DRAFT_BYTES_V1, MAX_INVITE_BYTES_V1, MAX_QUERY_BYTES_V1, MAX_RECOVERY_OFFER_BYTES_V1,
    MAX_RECOVERY_REFERENCES_V1, RecoveryReferencesV1, ReferenceKindV1 as Kind,
    UntrustedCommandV1 as Command, UntrustedReferenceV1 as Reference,
    UntrustedRequestV1 as Request,
};
use wobbegong_secure_client_contract::{
    decode_canonical_command_v1 as decode, encode_command_into_v1 as encode,
    encoded_command_len_v1 as encoded_len,
};

const ATTACHMENT: [u8; 16] = [0x11; 16];
const OPAQUE: [u8; 16] = [0x41; 16];
const SECOND: [u8; 16] = [0x42; 16];
const INVITE: &[u8] = b"public opaque invite fixture";
const BODY: &str = "literal fixture \u{1f30a}\n";

#[test]
fn history_import_bounds_are_checked_by_construction_and_independent_wire() {
    for total in [0, 147_457, u32::MAX] {
        assert!(
            Request::new(
                &ATTACHMENT,
                7,
                Command::BeginHistoryImport { total_bytes: total }
            )
            .is_err()
        );
        invalid(&frame(28, map(&[(0, head(0, u64::from(total)))])));
    }
    for (offset, count, valid) in [
        (0, 0, false),
        (0, 32_768, true),
        (0, 32_769, false),
        (147_455, 1, true),
        (147_455, 2, false),
        (147_456, 1, false),
        (u32::MAX, 1, false),
    ] {
        let chunk = vec![0xff; count];
        let request = Request::new(
            &ATTACHMENT,
            7,
            Command::AppendHistoryImport {
                candidate: borrowed_reference(Kind::HistoryCandidate),
                offset,
                bytes: &chunk,
            },
        );
        let raw = frame(
            29,
            map(&[
                (0, reference(9, &OPAQUE)),
                (1, head(0, u64::from(offset))),
                (2, string(2, &chunk)),
            ]),
        );
        assert_eq!(request.is_ok(), valid);
        let decoded = decode(&raw, CommandDecodeLimitsV1::default());
        assert_eq!(decoded.is_ok(), valid);
        if valid {
            let decoded = decoded.unwrap();
            same(&output(&decoded), &raw);
            let Command::AppendHistoryImport { bytes, .. } = decoded.command() else {
                panic!("wrong import command");
            };
            assert_borrowed(&raw, bytes);
        }
    }
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "fixture bytes changed");
}

// Independent, small canonical encoder for the published fixed grammar. None
// of these helpers call the production length/encoder/selector implementation.
fn head(major: u8, number: u64) -> Vec<u8> {
    let prefix = major << 5;
    match number {
        0..=23 => vec![prefix | u8::try_from(number).unwrap()],
        24..=255 => vec![prefix | 0x18, u8::try_from(number).unwrap()],
        256..=65_535 => {
            let mut bytes = vec![prefix | 0x19];
            bytes.extend_from_slice(&u16::try_from(number).unwrap().to_be_bytes());
            bytes
        }
        65_536..=4_294_967_295 => {
            let mut bytes = vec![prefix | 0x1a];
            bytes.extend_from_slice(&u32::try_from(number).unwrap().to_be_bytes());
            bytes
        }
        _ => {
            let mut bytes = vec![prefix | 0x1b];
            bytes.extend_from_slice(&number.to_be_bytes());
            bytes
        }
    }
}

fn string(major: u8, value: &[u8]) -> Vec<u8> {
    let mut bytes = head(major, u64::try_from(value.len()).unwrap());
    bytes.extend_from_slice(value);
    bytes
}

fn reference(kind: u8, opaque: &[u8; 16]) -> Vec<u8> {
    let mut bytes = vec![0x51, kind];
    bytes.extend_from_slice(opaque);
    bytes
}

fn map(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = head(5, u64::try_from(entries.len()).unwrap());
    for (key, value) in entries {
        bytes.extend_from_slice(&head(0, *key));
        bytes.extend_from_slice(value);
    }
    bytes
}

fn array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = head(4, u64::try_from(items.len()).unwrap());
    for item in items {
        bytes.extend_from_slice(item);
    }
    bytes
}

fn root_entries(opcode: u8, arguments: Vec<u8>) -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, string(2, b"org.wobbegong.secure-client.command")),
        (1, head(0, 1)),
        (2, string(2, &ATTACHMENT)),
        (3, head(0, 7)),
        (4, head(0, u64::from(opcode))),
        (5, arguments),
    ]
}

fn frame(opcode: u8, arguments: Vec<u8>) -> Vec<u8> {
    map(&root_entries(opcode, arguments))
}

fn argument_entries(opcode: u8) -> Vec<(u64, Vec<u8>)> {
    let one_ref = |kind| vec![(0, reference(kind, &OPAQUE))];
    match opcode {
        1 | 3..=8 | 25 => vec![],
        35 => vec![(0, head(0, 1))],
        2 => one_ref(1),
        9 => vec![(0, string(2, INVITE)), (1, reference(9, &OPAQUE))],
        10 | 20 | 22 | 24 | 33 => one_ref(8),
        11 => one_ref(2),
        12 => vec![
            (0, reference(3, &OPAQUE)),
            (1, head(0, 64)),
            (2, reference(4, &OPAQUE)),
        ],
        13 => vec![
            (0, reference(3, &OPAQUE)),
            (1, string(3, b"query")),
            (2, head(0, 1)),
        ],
        14 => vec![(0, reference(3, &OPAQUE)), (1, string(3, BODY.as_bytes()))],
        15 => one_ref(5),
        16 | 18 => one_ref(6),
        17 => one_ref(7),
        19 => vec![
            (0, reference(10, &OPAQUE)),
            (1, array(&[reference(3, &OPAQUE), reference(3, &SECOND)])),
            (2, reference(11, &OPAQUE)),
        ],
        21 => one_ref(12),
        23 => one_ref(13),
        26 => vec![(0, string(3, b"inert:fixture"))],
        27 => vec![(0, head(0, 32)), (1, reference(4, &OPAQUE))],
        28 => vec![(0, head(0, 147_456))],
        29 => vec![
            (0, reference(9, &OPAQUE)),
            (1, head(0, 0)),
            (2, string(2, b"chunk")),
        ],
        30 => one_ref(9),
        31 => one_ref(4),
        32 => one_ref(14),
        34 => vec![(0, string(2, b"offer"))],
        36 | 37 => invitation_argument_entries(opcode),
        _ => panic!("invalid fixture selector"),
    }
}

fn borrowed_reference(kind: Kind) -> Reference<'static> {
    Reference::new(kind, &OPAQUE).unwrap()
}

fn fixture_reference(kind: Kind, wrong_kind: bool) -> Reference<'static> {
    borrowed_reference(if wrong_kind {
        if kind == Kind::Profile {
            Kind::Contact
        } else {
            Kind::Profile
        }
    } else {
        kind
    })
}
#[allow(
    clippy::too_many_lines,
    reason = "Keep each constructor adjacent to its independent wire selector fixture."
)]
fn command<'a>(opcode: u8, recovery: &'a [Reference<'a>], wrong_kind: bool) -> Command<'a> {
    let r = |kind| fixture_reference(kind, wrong_kind);
    match opcode {
        1 => Command::ListProfiles,
        2 => Command::SelectProfile {
            profile: r(Kind::Profile),
        },
        3 => Command::CreateIdentity,
        4 => Command::ResumeInitialization,
        5 => Command::Unlock,
        6 => Command::Lock,
        7 => Command::ObserveLifecycle,
        8 => Command::Detach,
        9 => Command::VerifyContact {
            invite: INVITE,
            history: r(Kind::HistoryCandidate),
        },
        10 => Command::ConfirmContact {
            intent: r(Kind::Intent),
        },
        11 => Command::SelectConversation {
            contact: r(Kind::Contact),
        },
        12 => Command::ReadPage {
            conversation: r(Kind::Conversation),
            count: 64,
            cursor: Some(r(Kind::Cursor)),
        },
        13 => Command::Search {
            conversation: r(Kind::Conversation),
            query: "query",
            count: 1,
            cursor: None,
        },
        14 => Command::PrepareDraft {
            conversation: r(Kind::Conversation),
            body: BODY,
        },
        15 => Command::SendDm {
            draft: r(Kind::Draft),
        },
        16 => Command::ObserveDelivery {
            operation: r(Kind::Operation),
        },
        17 => Command::CancelPending {
            request: r(Kind::Request),
        },
        18 => Command::Retry {
            operation: r(Kind::Operation),
        },
        19 => Command::PrepareRecovery {
            candidate: r(Kind::RecoveryCandidate),
            conversations: RecoveryReferencesV1::new(recovery).unwrap(),
            range: r(Kind::Range),
        },
        20 => Command::ConfirmRecovery {
            intent: r(Kind::Intent),
        },
        21 => Command::PrepareRevocation {
            device: r(Kind::Device),
        },
        22 => Command::RevokeDevice {
            intent: r(Kind::Intent),
        },
        23 => Command::PrepareDeletion {
            event: r(Kind::OwnedEvent),
        },
        24 => Command::DeleteOwned {
            intent: r(Kind::Intent),
        },
        25 => Command::ExportDiagnostics,
        26 => Command::OpenExternalAction {
            candidate: "inert:fixture",
        },
        27 => Command::ListConversations {
            count: 32,
            cursor: Some(r(Kind::Cursor)),
        },
        28 => Command::BeginHistoryImport {
            total_bytes: 147_456,
        },
        29 => Command::AppendHistoryImport {
            candidate: r(Kind::HistoryCandidate),
            offset: 0,
            bytes: b"chunk",
        },
        30 => Command::FinishHistoryImport {
            candidate: r(Kind::HistoryCandidate),
        },
        31 => Command::ListContactOperations {
            cursor: Some(r(Kind::Cursor)),
        },
        32 => Command::PrepareContactAbandonment {
            operation: r(Kind::ContactOperation),
        },
        33 => Command::AbandonContactOperation {
            intent: r(Kind::Intent),
        },
        34 => Command::RegisterRecoveryCandidate { offer: b"offer" },
        35 => Command::IssueContactInvitation {
            direction: ContactInvitationDirectionV1::Offer,
        },
        36 | 37 => invitation_command(opcode),
        _ => panic!("invalid fixture selector"),
    }
}

fn invitation_argument_entries(opcode: u8) -> Vec<(u64, Vec<u8>)> {
    match opcode {
        36 => vec![(0, reference(15, &OPAQUE)), (1, head(0, 0))],
        37 => vec![(0, reference(15, &OPAQUE))],
        _ => panic!("invalid invitation selector"),
    }
}

fn invitation_command(opcode: u8) -> Command<'static> {
    match opcode {
        36 => Command::ReadContactInvitation {
            invitation: borrowed_reference(Kind::ContactInvitation),
            offset: 0,
        },
        37 => Command::ReleaseContactInvitation {
            invitation: borrowed_reference(Kind::ContactInvitation),
        },
        _ => panic!("invalid invitation selector"),
    }
}

fn output(request: &Request<'_>) -> Vec<u8> {
    let size = encoded_len(request).unwrap();
    let mut bytes = vec![0; size];
    assert_eq!(encode(request, &mut bytes).unwrap(), size);
    bytes
}

fn invalid(bytes: &[u8]) -> CommandWireErrorV1 {
    decode(bytes, CommandDecodeLimitsV1::default()).unwrap_err()
}

fn assert_borrowed(input: &[u8], borrowed: &[u8]) {
    let offset = (borrowed.as_ptr() as usize)
        .checked_sub(input.as_ptr() as usize)
        .expect("borrowed field must point into input");
    assert!(offset <= input.len(), "borrow outside input");
    assert!(
        borrowed.len() <= input.len() - offset,
        "borrow outside input"
    );
    assert!(core::ptr::eq(borrowed.as_ptr(), input[offset..].as_ptr()));
}

#[test]
fn public_constants_and_closed_selectors_match_the_independent_contract() {
    same(COMMAND_DOMAIN_V1, b"org.wobbegong.secure-client.command");
    assert_eq!(COMMAND_VERSION_V1, 1);
    assert_eq!(MAX_COMMAND_BYTES_V1, 65_536);
    assert_eq!(MAX_DRAFT_BYTES_V1, 8_192);
    assert_eq!(MAX_QUERY_BYTES_V1, 256);
    assert_eq!(MAX_ACTION_BYTES_V1, 2_048);
    assert_eq!(MAX_INVITE_BYTES_V1, 512);
    assert_eq!(MAX_RECOVERY_OFFER_BYTES_V1, 512);
    assert_eq!(MAX_CONTACT_INVITATION_FILE_BYTES_V1, 147_988);
    assert_eq!(MAX_RECOVERY_REFERENCES_V1, 32);
    for number in 1..=37 {
        assert_eq!(
            u64::from(CommandKindV1::try_from(number).unwrap().number()),
            number
        );
    }
    for number in [0, 38, 255, u64::MAX] {
        assert_eq!(
            CommandKindV1::try_from(number).unwrap_err().code(),
            Code::UnknownCommand
        );
    }
    for number in 1..=15 {
        assert_eq!(u64::from(Kind::try_from(number).unwrap().number()), number);
    }
    for number in [0, 16, 255, u64::MAX] {
        assert_eq!(
            Kind::try_from(number).unwrap_err().code(),
            Code::WrongReferenceKind
        );
    }
}

#[test]
fn all_thirty_seven_constructors_match_independent_exact_encodings() {
    let refs = [
        borrowed_reference(Kind::Conversation),
        Reference::new(Kind::Conversation, &SECOND).unwrap(),
    ];
    for opcode in 1..=37 {
        let request = Request::new(&ATTACHMENT, 7, command(opcode, &refs, false)).unwrap();
        let expected = frame(opcode, map(&argument_entries(opcode)));
        same(&output(&request), &expected);
        let decoded = decode(&expected, CommandDecodeLimitsV1::default()).unwrap();
        assert_eq!(decoded.request_id(), 7);
        assert_eq!(decoded.command().kind().number(), opcode);
        same(decoded.attachment(), &ATTACHMENT);
        same(&output(&decoded), &expected);
    }
}

#[test]
fn detach_recovery_intent_uses_an_explicit_canonical_argument() {
    let detached = frame(8, map(&[]));
    assert!(matches!(
        decode(&detached, CommandDecodeLimitsV1::default())
            .unwrap()
            .command(),
        Command::Detach
    ));
    let recovery = frame(8, map(&[(0, head(0, 1))]));
    let request = Request::new(&ATTACHMENT, 7, Command::DetachForRecovery).unwrap();
    same(&output(&request), &recovery);
    assert!(matches!(
        decode(&recovery, CommandDecodeLimitsV1::default())
            .unwrap()
            .command(),
        Command::DetachForRecovery
    ));
    for purpose in [0, 2] {
        assert_eq!(
            invalid(&frame(8, map(&[(0, head(0, purpose))]))).code(),
            Code::InvalidField
        );
    }
}

#[test]
fn invitation_issue_encodes_offer_and_response_as_distinct_closed_values() {
    for (direction, encoded) in [
        (ContactInvitationDirectionV1::Offer, 1),
        (ContactInvitationDirectionV1::Response, 2),
    ] {
        let request = Request::new(
            &ATTACHMENT,
            7,
            Command::IssueContactInvitation { direction },
        )
        .unwrap();
        let expected = frame(35, map(&[(0, head(0, encoded))]));
        same(&output(&request), &expected);
        let decoded = decode(&expected, CommandDecodeLimitsV1::default()).unwrap();
        same(&output(&decoded), &expected);
    }
}

#[test]
fn every_truncation_of_every_command_is_refused() {
    for opcode in 1..=37 {
        let bytes = frame(opcode, map(&argument_entries(opcode)));
        decode(&bytes, CommandDecodeLimitsV1::default()).unwrap();
        for length in 0..bytes.len() {
            invalid(&bytes[..length]);
        }
        for suffix in [0, 0xa0, 0xff] {
            let mut trailing = bytes.clone();
            trailing.push(suffix);
            assert_eq!(invalid(&trailing).code(), Code::TrailingBytes);
        }
    }
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "fixture hex length");
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("fixture hex alphabet"),
            };
            digit(pair[0]) * 16 + digit(pair[1])
        })
        .collect()
}

#[test]
fn published_positive_and_negative_rows_are_consumed_without_normalizing() {
    let published = include_str!("../../../docs/schemas/secure-client-v1/vectors.v1.txt");
    let mut seen = [false; 37];
    let mut positive = 0;
    let mut negative = 0;
    for line in published
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut fields = line.split('|');
        let disposition = fields.next().unwrap();
        let label = fields.next().unwrap();
        assert_ne!(label, "");
        let bytes = hex_bytes(fields.next().unwrap());
        assert!(fields.next().is_none(), "fixture row has extra fields");
        match disposition {
            "ok" => {
                let request = decode(&bytes, CommandDecodeLimitsV1::default()).unwrap();
                seen[usize::from(request.command().kind().number() - 1)] = true;
                same(&output(&request), &bytes);
                positive += 1;
            }
            "bad" => {
                invalid(&bytes);
                negative += 1;
            }
            _ => panic!("fixture row disposition"),
        }
    }
    assert!(positive >= 37);
    assert!(negative > 0);
    assert!(seen.into_iter().all(|item| item));
}

#[test]
fn every_command_refuses_other_versions_without_migration_or_fallback() {
    for opcode in 1..=37 {
        let mut entries = root_entries(opcode, map(&argument_entries(opcode)));
        let original = map(&entries);
        for version in [0, 2, 255, u64::MAX] {
            entries[1].1 = head(0, version);
            assert_eq!(invalid(&map(&entries)).code(), Code::UnsupportedVersion);
        }
        // A refused version cannot poison or silently rewrite the original syntax.
        let decoded = decode(&original, CommandDecodeLimitsV1::default()).unwrap();
        assert_eq!(decoded.command().kind().number(), opcode);
        same(&output(&decoded), &original);
    }
}

#[test]
fn domain_version_opcode_and_nonzero_identifiers_fail_closed() {
    for (slot, value, code) in [
        (
            0,
            string(2, b"org.wobbegong.secure-client.reply"),
            Code::UnsupportedDomain,
        ),
        (1, head(0, 0), Code::UnsupportedVersion),
        (1, head(0, 2), Code::UnsupportedVersion),
        (1, head(0, u64::MAX), Code::UnsupportedVersion),
        (2, string(2, &[0; 16]), Code::InvalidField),
        (3, head(0, 0), Code::InvalidField),
        (4, head(0, 0), Code::UnknownCommand),
        (4, head(0, 38), Code::UnknownCommand),
        (4, head(0, u64::MAX), Code::UnknownCommand),
    ] {
        let mut entries = root_entries(1, map(&[]));
        entries[slot].1 = value;
        assert_eq!(invalid(&map(&entries)).code(), code);
    }
    for bytes in [b"{\"version\":3}".as_slice(), b"WBGF", &[0xa1, 0, 1]] {
        invalid(bytes);
    }
    assert_eq!(
        Request::new(&[0; 16], 1, Command::Lock).unwrap_err().code(),
        Code::InvalidField
    );
    assert_eq!(
        Request::new(&ATTACHMENT, 0, Command::Lock)
            .unwrap_err()
            .code(),
        Code::InvalidField
    );
}

#[test]
fn map_keys_shapes_and_primitive_types_are_not_normalized() {
    let entries = root_entries(1, map(&[]));
    for index in 0..entries.len() {
        let mut missing = entries.clone();
        missing.remove(index);
        invalid(&map(&missing));
        let mut unknown = entries.clone();
        unknown[index].0 = 99;
        invalid(&map(&unknown));
        let mut duplicate = entries.clone();
        duplicate.insert(index, entries[index].clone());
        invalid(&map(&duplicate));
        for value in [
            vec![0xf4],
            vec![0xf6],
            vec![0x20],
            vec![0x80],
            vec![0xc0, 0],
            vec![0xfa, 0, 0, 0, 0],
        ] {
            let mut wrong = entries.clone();
            wrong[index].1 = value;
            invalid(&map(&wrong));
        }
    }
    for index in 0..5 {
        let mut swapped = entries.clone();
        swapped.swap(index, index + 1);
        invalid(&map(&swapped));
    }
    for opcode in 1..=37 {
        let args = argument_entries(opcode);
        let mut extra = args.clone();
        extra.push((99, head(0, 1)));
        invalid(&frame(opcode, map(&extra)));
        for index in 0..args.len() {
            let mut duplicate = args.clone();
            duplicate.insert(index, args[index].clone());
            invalid(&frame(opcode, map(&duplicate)));
        }
        for index in 0..args.len().saturating_sub(1) {
            let mut swapped = args.clone();
            swapped.swap(index, index + 1);
            invalid(&frame(opcode, map(&swapped)));
        }
    }
}

#[test]
fn nonminimal_heads_and_indefinite_or_huge_lengths_are_refused() {
    let original = frame(1, map(&[]));
    for root_head in [
        vec![0xb8, 6],
        vec![0xbf],
        vec![0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ] {
        let mut bytes = root_head;
        bytes.extend_from_slice(&original[1..]);
        invalid(&bytes);
    }
    let entries = root_entries(1, map(&[]));
    for key in 0..6 {
        let mut bytes = vec![0xa6];
        for (index, (_, value)) in entries.iter().enumerate() {
            if index == key {
                bytes.extend_from_slice(&[0x18, u8::try_from(index).unwrap()]);
            } else {
                bytes.push(u8::try_from(index).unwrap());
            }
            bytes.extend_from_slice(value);
        }
        assert_eq!(invalid(&bytes).code(), Code::NonCanonicalEncoding);
    }
    for (slot, value) in [
        (1, vec![0x18, 1]),
        (3, vec![0x18, 7]),
        (4, vec![0x18, 1]),
        (5, vec![0xb8, 0]),
    ] {
        let mut changed = entries.clone();
        changed[slot].1 = value;
        assert_eq!(invalid(&map(&changed)).code(), Code::NonCanonicalEncoding);
    }
    for slot in [0, 2] {
        let mut changed = entries.clone();
        changed[slot].1 = head(2, u64::MAX);
        invalid(&map(&changed));
    }
    for value in [
        vec![0x7f, 0xff],
        vec![0x78, 1, b'x'],
        vec![0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ] {
        invalid(&frame(26, map(&[(0, value)])));
    }
    let mut nonminimal_ref = vec![0x58, 17, 1];
    nonminimal_ref.extend_from_slice(&OPAQUE);
    assert_eq!(
        invalid(&frame(2, map(&[(0, nonminimal_ref)]))).code(),
        Code::NonCanonicalEncoding
    );
}

#[test]
fn each_reference_position_checks_kind_length_and_zero_value() {
    let positions = [
        (2, 0, 1),
        (9, 1, 9),
        (10, 0, 8),
        (11, 0, 2),
        (12, 0, 3),
        (12, 2, 4),
        (13, 0, 3),
        (14, 0, 3),
        (15, 0, 5),
        (16, 0, 6),
        (17, 0, 7),
        (18, 0, 6),
        (19, 0, 10),
        (19, 2, 11),
        (20, 0, 8),
        (21, 0, 12),
        (22, 0, 8),
        (23, 0, 13),
        (24, 0, 8),
    ];
    for (opcode, key, expected) in positions {
        for kind in 0..=15 {
            if kind == expected {
                continue;
            }
            let mut args = argument_entries(opcode);
            args.iter_mut().find(|(k, _)| *k == key).unwrap().1 = reference(kind, &OPAQUE);
            assert_eq!(
                invalid(&frame(opcode, map(&args))).code(),
                Code::WrongReferenceKind
            );
        }
        for value in [
            reference(expected, &[0; 16]),
            string(2, &[]),
            string(2, &[expected; 16]),
            string(2, &[expected; 18]),
        ] {
            let mut args = argument_entries(opcode);
            args.iter_mut().find(|(k, _)| *k == key).unwrap().1 = value;
            invalid(&frame(opcode, map(&args)));
        }
    }
    for number in 1..=15 {
        assert_eq!(
            Reference::new(Kind::try_from(number).unwrap(), &[0; 16])
                .unwrap_err()
                .code(),
            Code::InvalidField
        );
    }
    let refs = [borrowed_reference(Kind::Conversation)];
    for opcode in [
        2, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
    ] {
        assert_eq!(
            Request::new(&ATTACHMENT, 7, command(opcode, &refs, true))
                .unwrap_err()
                .code(),
            Code::WrongReferenceKind
        );
    }
}

#[test]
fn optional_cursors_have_only_absent_and_correctly_typed_present_forms() {
    for (opcode, cursor_key) in [(12, 2), (13, 3)] {
        let mut absent = argument_entries(opcode);
        absent.retain(|(key, _)| *key != cursor_key);
        let mut present = absent.clone();
        present.push((cursor_key, reference(4, &OPAQUE)));
        for args in [&absent, &present] {
            let bytes = frame(opcode, map(args));
            let decoded = decode(&bytes, CommandDecodeLimitsV1::default()).unwrap();
            same(&output(&decoded), &bytes);
        }
        for bad_cursor in [
            vec![0xf6],
            string(2, &[]),
            reference(4, &[0; 16]),
            reference(3, &OPAQUE),
            vec![0xa0],
        ] {
            let mut changed = absent.clone();
            changed.push((cursor_key, bad_cursor));
            invalid(&frame(opcode, map(&changed)));
        }
        let mut wrong_key = absent;
        wrong_key.push((cursor_key + 1, reference(4, &OPAQUE)));
        invalid(&frame(opcode, map(&wrong_key)));
    }
}

#[test]
fn page_counts_obey_constructor_and_wire_bounds() {
    for count in [0, 1, 64, 65, 255] {
        for opcode in [12, 13] {
            let command = if opcode == 12 {
                Command::ReadPage {
                    conversation: borrowed_reference(Kind::Conversation),
                    count,
                    cursor: None,
                }
            } else {
                Command::Search {
                    conversation: borrowed_reference(Kind::Conversation),
                    query: "q",
                    count,
                    cursor: None,
                }
            };
            let result = Request::new(&ATTACHMENT, 1, command);
            assert_eq!(result.is_ok(), (1..=64).contains(&count));
            let mut args = argument_entries(opcode);
            args[if opcode == 12 { 1 } else { 2 }].1 = head(0, u64::from(count));
            assert_eq!(
                decode(&frame(opcode, map(&args)), CommandDecodeLimitsV1::default()).is_ok(),
                (1..=64).contains(&count)
            );
        }
    }
    let mut args = argument_entries(12);
    args[1].1 = head(0, u64::MAX);
    invalid(&frame(12, map(&args)));
}

#[test]
fn recovery_lists_are_bounded_sorted_unique_and_borrowed() {
    let opaque: Vec<[u8; 16]> = (1..=33).map(|number| [number; 16]).collect();
    let refs: Vec<_> = opaque
        .iter()
        .map(|value| Reference::new(Kind::Conversation, value).unwrap())
        .collect();
    for count in [0, 1, 2, 32, 33] {
        let list = RecoveryReferencesV1::new(&refs[..count]);
        assert_eq!(list.is_ok(), (1..=32).contains(&count));
        let items: Vec<_> = opaque[..count]
            .iter()
            .map(|value| reference(3, value))
            .collect();
        let mut args = argument_entries(19);
        args[1].1 = array(&items);
        let bytes = frame(19, map(&args));
        let decoded = decode(&bytes, CommandDecodeLimitsV1::default());
        assert_eq!(decoded.is_ok(), (1..=32).contains(&count));
        if let Ok(request) = decoded {
            let Command::PrepareRecovery { conversations, .. } = request.command() else {
                panic!("wrong fixture command")
            };
            assert_eq!(conversations.len(), count);
            assert!(!conversations.is_empty());
            assert!(conversations.get(count).is_none());
            assert!(conversations.get(usize::MAX).is_none());
            for (index, expected) in opaque.iter().enumerate().take(count) {
                let candidate = conversations.get(index).unwrap();
                assert_eq!(candidate.kind(), Kind::Conversation);
                same(candidate.opaque(), expected);
                assert_borrowed(&bytes, candidate.opaque());
            }
            same(&output(&request), &bytes);
        }
    }
    for items in [
        vec![reference(3, &SECOND), reference(3, &OPAQUE)],
        vec![reference(3, &OPAQUE), reference(3, &OPAQUE)],
        vec![reference(3, &[0; 16])],
        vec![reference(2, &OPAQUE)],
    ] {
        let mut args = argument_entries(19);
        args[1].1 = array(&items);
        invalid(&frame(19, map(&args)));
    }
    for refs in [
        vec![
            Reference::new(Kind::Conversation, &SECOND).unwrap(),
            borrowed_reference(Kind::Conversation),
        ],
        vec![
            borrowed_reference(Kind::Conversation),
            borrowed_reference(Kind::Conversation),
        ],
        vec![borrowed_reference(Kind::Contact)],
    ] {
        assert!(RecoveryReferencesV1::new(&refs).is_err());
    }
    let mut args = argument_entries(19);
    args[1].1 = head(4, u64::MAX);
    invalid(&frame(19, map(&args)));
}

#[test]
fn recovery_fixed_width_items_refuse_alternate_heads_and_count_boundaries() {
    let valid = reference(3, &OPAQUE);
    let mut nonminimal = vec![0x58, 17];
    nonminimal.extend_from_slice(&valid[1..]);
    let mut text_major = valid.clone();
    text_major[0] = 0x71;
    let mut long_declared = valid.clone();
    long_declared[0] = 0x52;
    let mut short_declared = valid.clone();
    short_declared[0] = 0x50;
    for item in [nonminimal, text_major, long_declared, short_declared] {
        let mut args = argument_entries(19);
        args[1].1 = array(&[item]);
        invalid(&frame(19, map(&args)));
    }
    for (declared, items) in [
        (1, vec![valid.clone(), reference(3, &SECOND)]),
        (2, vec![valid.clone()]),
        (1, vec![valid[..valid.len() - 1].to_vec()]),
    ] {
        let mut encoded = head(4, declared);
        for item in items {
            encoded.extend_from_slice(&item);
        }
        let mut args = argument_entries(19);
        args[1].1 = encoded;
        invalid(&frame(19, map(&args)));
    }
    let mut args = argument_entries(19);
    args[1].1 = array(&[valid]);
    let bytes = frame(19, map(&args));
    same(
        &output(&decode(&bytes, CommandDecodeLimitsV1::default()).unwrap()),
        &bytes,
    );
}

#[test]
fn bounded_single_bit_mutations_are_rejected_or_remain_exactly_canonical() {
    for opcode in 1..=37 {
        let original = frame(opcode, map(&argument_entries(opcode)));
        for index in 0..original.len() {
            for bit in 0..8 {
                let mut changed = original.clone();
                changed[index] ^= 1 << bit;
                if let Ok(request) = decode(&changed, CommandDecodeLimitsV1::default()) {
                    // A mutation of literal text/reference bytes can be valid;
                    // acceptance must never normalize a different encoding.
                    same(&output(&request), &changed);
                }
            }
        }
    }
}

fn payload_command<'a>(opcode: u8, text: &'a str, bytes: &'a [u8]) -> Command<'a> {
    match opcode {
        9 => Command::VerifyContact {
            invite: bytes,
            history: borrowed_reference(Kind::HistoryCandidate),
        },
        13 => Command::Search {
            conversation: borrowed_reference(Kind::Conversation),
            query: text,
            count: 1,
            cursor: None,
        },
        14 => Command::PrepareDraft {
            conversation: borrowed_reference(Kind::Conversation),
            body: text,
        },
        26 => Command::OpenExternalAction { candidate: text },
        34 => Command::RegisterRecoveryCandidate { offer: bytes },
        _ => panic!("invalid payload selector"),
    }
}

#[test]
fn payload_minimum_and_maximum_bounds_apply_to_constructor_and_decoder() {
    for (opcode, maximum, key, major) in [
        (9, 512, 0, 2),
        (13, 256, 1, 3),
        (14, 8192, 1, 3),
        (26, 2048, 0, 3),
        (34, MAX_RECOVERY_OFFER_BYTES_V1, 0, 2),
    ] {
        for size in [0, 1, maximum, maximum + 1] {
            let text = "x".repeat(size);
            let request = Request::new(
                &ATTACHMENT,
                1,
                payload_command(opcode, &text, text.as_bytes()),
            );
            assert_eq!(request.is_ok(), size > 0 && size <= maximum);
            let mut args = argument_entries(opcode);
            args.iter_mut().find(|(k, _)| *k == key).unwrap().1 = string(major, text.as_bytes());
            let bytes = frame(opcode, map(&args));
            let decoded = decode(&bytes, CommandDecodeLimitsV1::default());
            assert_eq!(decoded.is_ok(), size > 0 && size <= maximum);
            if let Ok(decoded) = decoded {
                same(&output(&decoded), &bytes);
            }
        }
    }
}

#[test]
fn unicode_is_validated_as_utf8_but_never_normalized_or_interpreted() {
    for text in ["\u{e9}", "e\u{301}", "\0\n\t\u{7f}\u{1f30a}"] {
        for opcode in [13, 14, 26] {
            let request = Request::new(&ATTACHMENT, 7, payload_command(opcode, text, &[])).unwrap();
            let bytes = output(&request);
            let decoded = decode(&bytes, CommandDecodeLimitsV1::default()).unwrap();
            let value = match decoded.command() {
                Command::Search { query, .. } => *query,
                Command::PrepareDraft { body, .. } => *body,
                Command::OpenExternalAction { candidate } => *candidate,
                _ => panic!("wrong payload fixture"),
            };
            same(value.as_bytes(), text.as_bytes());
            assert_borrowed(&bytes, value.as_bytes());
        }
    }
    let composed =
        output(&Request::new(&ATTACHMENT, 7, payload_command(14, "\u{e9}", &[])).unwrap());
    let decomposed =
        output(&Request::new(&ATTACHMENT, 7, payload_command(14, "e\u{301}", &[])).unwrap());
    assert!(
        !composed.eq(&decomposed),
        "normalization changed fixture bytes"
    );
    for bad_utf8 in [
        &[0xff][..],
        &[0xc0, 0xaf],
        &[0xed, 0xa0, 0x80],
        &[0xf4, 0x90, 0x80, 0x80],
    ] {
        invalid(&frame(26, map(&[(0, string(3, bad_utf8))])));
    }
    let maximum = "\u{e9}".repeat(4096);
    let valid = Request::new(&ATTACHMENT, 1, payload_command(14, &maximum, &[])).unwrap();
    decode(&output(&valid), CommandDecodeLimitsV1::default()).unwrap();
    let too_long = format!("{maximum}x");
    assert!(Request::new(&ATTACHMENT, 1, payload_command(14, &too_long, &[])).is_err());
}

#[test]
fn caller_limits_are_exact_nonzero_lower_bounds_and_not_authority() {
    let hard = CommandDecodeLimitsV1::default();
    assert_eq!(hard.record_bytes(), 65_536);
    assert_eq!(hard.text_bytes(), 8192);
    for (record, text) in [
        (0, 1),
        (1, 0),
        (65_537, 1),
        (1, 8193),
        (usize::MAX, 1),
        (1, usize::MAX),
    ] {
        assert_eq!(
            CommandDecodeLimitsV1::new(record, text).unwrap_err().code(),
            Code::InvalidLimits
        );
    }
    let bytes = frame(14, map(&argument_entries(14)));
    let exact = CommandDecodeLimitsV1::new(bytes.len(), BODY.len()).unwrap();
    decode(&bytes, exact).unwrap();
    assert_eq!(
        decode(
            &bytes,
            CommandDecodeLimitsV1::new(bytes.len() - 1, BODY.len()).unwrap()
        )
        .unwrap_err()
        .code(),
        Code::RecordLimit
    );
    assert_eq!(
        decode(
            &bytes,
            CommandDecodeLimitsV1::new(bytes.len(), BODY.len() - 1).unwrap()
        )
        .unwrap_err()
        .code(),
        Code::InvalidField
    );
    let mut ceiling = frame(1, map(&[]));
    ceiling.resize(65_536, 0);
    assert_eq!(invalid(&ceiling).code(), Code::TrailingBytes);
    ceiling.push(0);
    assert_eq!(invalid(&ceiling).code(), Code::RecordLimit);
    // The lower draft bound does not silently become a query/action ceiling.
    for opcode in [13, 26] {
        decode(
            &frame(opcode, map(&argument_entries(opcode))),
            CommandDecodeLimitsV1::new(65_536, 1).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn encoder_preflight_preserves_every_insufficient_buffer_and_unused_tail() {
    let refs = [
        borrowed_reference(Kind::Conversation),
        Reference::new(Kind::Conversation, &SECOND).unwrap(),
    ];
    for opcode in 1..=37 {
        let request = Request::new(&ATTACHMENT, 7, command(opcode, &refs, false)).unwrap();
        let expected = frame(opcode, map(&argument_entries(opcode)));
        assert_eq!(encoded_len(&request).unwrap(), expected.len());
        for size in 0..expected.len() {
            let mut short = vec![0xa5; size];
            assert_eq!(
                encode(&request, &mut short).unwrap_err().code(),
                Code::BufferTooSmall
            );
            assert!(
                short.iter().all(|byte| *byte == 0xa5),
                "short output was mutated"
            );
        }
        let mut roomy = vec![0xa5; expected.len() + 17];
        assert_eq!(encode(&request, &mut roomy).unwrap(), expected.len());
        same(&roomy[..expected.len()], &expected);
        assert!(roomy[expected.len()..].iter().all(|byte| *byte == 0xa5));
    }
}

#[test]
fn identifiers_payloads_and_recovery_elements_borrow_original_storage() {
    let local_attachment = [0x31; 16];
    let local_reference = [0x32; 16];
    let local_body = String::from(BODY);
    let request = Request::new(
        &local_attachment,
        7,
        Command::PrepareDraft {
            conversation: Reference::new(Kind::Conversation, &local_reference).unwrap(),
            body: &local_body,
        },
    )
    .unwrap();
    assert_borrowed(&local_attachment, request.attachment());
    let Command::PrepareDraft { conversation, body } = request.command() else {
        panic!("wrong fixture")
    };
    assert_borrowed(&local_reference, conversation.opaque());
    assert_borrowed(local_body.as_bytes(), body.as_bytes());
    for opcode in [2, 9, 12, 19] {
        let bytes = frame(opcode, map(&argument_entries(opcode)));
        let request = decode(&bytes, CommandDecodeLimitsV1::default()).unwrap();
        assert_borrowed(&bytes, request.attachment());
        match request.command() {
            Command::SelectProfile { profile } => assert_borrowed(&bytes, profile.opaque()),
            Command::VerifyContact { invite, history } => {
                same(invite, INVITE);
                assert_borrowed(&bytes, invite);
                assert_borrowed(&bytes, history.opaque());
            }
            Command::ReadPage {
                conversation,
                cursor,
                ..
            } => {
                assert_borrowed(&bytes, conversation.opaque());
                assert_borrowed(&bytes, cursor.as_ref().unwrap().opaque());
            }
            Command::PrepareRecovery {
                candidate,
                conversations,
                range,
            } => {
                assert_borrowed(&bytes, candidate.opaque());
                assert_borrowed(&bytes, range.opaque());
                for index in 0..conversations.len() {
                    assert_borrowed(&bytes, conversations.get(index).unwrap().opaque());
                }
            }
            _ => panic!("wrong fixture"),
        }
    }
}

#[test]
fn maximum_request_number_and_repeated_requests_remain_only_syntax() {
    for number in [
        1,
        23,
        24,
        255,
        256,
        65_535,
        65_536,
        4_294_967_295,
        4_294_967_296,
        u64::MAX,
    ] {
        let request = Request::new(&ATTACHMENT, number, Command::Unlock).unwrap();
        let mut entries = root_entries(5, map(&[]));
        entries[3].1 = head(0, number);
        let bytes = map(&entries);
        same(&output(&request), &bytes);
        for _ in 0..2 {
            assert_eq!(
                decode(&bytes, CommandDecodeLimitsV1::default())
                    .unwrap()
                    .request_id(),
                number
            );
        }
    }
}

#[test]
fn all_payload_debug_is_fully_redacted_and_errors_have_only_closed_codes() {
    let refs = [borrowed_reference(Kind::Conversation)];
    assert_eq!(format!("{:?}", refs[0]), "UntrustedReferenceV1([redacted])");
    assert_eq!(
        format!("{:?}", RecoveryReferencesV1::new(&refs).unwrap()),
        "RecoveryReferencesV1([redacted])"
    );
    for opcode in 1..=37 {
        let request = Request::new(&ATTACHMENT, 7, command(opcode, &refs, false)).unwrap();
        assert_eq!(format!("{request:?}"), "UntrustedRequestV1([redacted])");
        assert_eq!(
            format!("{:?}", request.command()),
            "UntrustedCommandV1([redacted])"
        );
    }
    let mut entries = root_entries(1, map(&[]));
    entries[0].1 = string(2, b"private-fixture-do-not-include-in-errors");
    let error = invalid(&map(&entries));
    assert_eq!(
        error.to_string(),
        "secure client command rejected: UnsupportedDomain"
    );
    assert_eq!(
        format!("{error:?}"),
        "CommandWireErrorV1 { code: UnsupportedDomain }"
    );
    assert!(std::error::Error::source(&error).is_none());
}

#[test]
fn payload_wrappers_have_no_implicit_clone_or_copy() {
    macro_rules! not_implemented {
        ($bound:path) => {{
            struct Present;
            trait Ambiguous<A> {
                fn check() {}
            }
            impl<T: ?Sized> Ambiguous<()> for T {}
            impl<T: ?Sized + $bound> Ambiguous<Present> for T {}
            let _ = <Reference<'static> as Ambiguous<_>>::check;
            let _ = <RecoveryReferencesV1<'static> as Ambiguous<_>>::check;
            let _ = <Command<'static> as Ambiguous<_>>::check;
            let _ = <Request<'static> as Ambiguous<_>>::check;
        }};
    }
    not_implemented!(Clone);
    not_implemented!(Copy);
}

#[test]
fn conversation_list_request_has_independent_count_and_cursor_bounds() {
    for count in [0, 1, 32, 33, 64, 255] {
        for has_cursor in [false, true] {
            let mut fields = vec![(0, head(0, u64::from(count)))];
            if has_cursor {
                fields.push((1, reference(4, &OPAQUE)));
            }
            let bytes = frame(27, map(&fields));
            let candidate = Request::new(
                &ATTACHMENT,
                7,
                Command::ListConversations {
                    count,
                    cursor: has_cursor.then(|| borrowed_reference(Kind::Cursor)),
                },
            );
            let valid = (1..=32).contains(&count);
            assert_eq!(candidate.is_ok(), valid);
            assert_eq!(
                decode(&bytes, CommandDecodeLimitsV1::default()).is_ok(),
                valid
            );
            if let Ok(candidate) = candidate {
                same(&output(&candidate), &bytes);
            }
        }
    }
    for kind in 1..=15 {
        if kind == 4 {
            continue;
        }
        invalid(&frame(
            27,
            map(&[(0, head(0, 1)), (1, reference(kind, &OPAQUE))]),
        ));
        assert!(
            Request::new(
                &ATTACHMENT,
                7,
                Command::ListConversations {
                    count: 1,
                    cursor: Some(borrowed_reference(Kind::try_from(u64::from(kind)).unwrap())),
                }
            )
            .is_err()
        );
    }
    for cursor in [vec![0xf6], string(2, &[]), reference(4, &[0; 16])] {
        invalid(&frame(27, map(&[(0, head(0, 1)), (1, cursor)])));
    }
}
