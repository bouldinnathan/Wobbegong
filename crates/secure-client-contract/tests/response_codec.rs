//! Public synthetic syntax only: no issuance, authentication, IPC or native work.
#![cfg(feature = "response-contract-evidence")]
#![forbid(unsafe_code)]

use wobbegong_secure_client_contract::{
    command::{CommandKindV1, RecoveryReferencesV1, ReferenceKindV1, UntrustedReferenceV1},
    response::*,
    *,
};

const ATTACHMENT: [u8; 16] = [0xa1; 16];
const TOKEN: [u8; 16] = [0xb2; 16];
const OTHER: [u8; 16] = [0xc3; 16];
const DISPLAYED: [u8; 32] = [0xd4; 32];
const TEXT: &str = "literal <b>& \0 雪 e\u{301}";
const LANES: [ProtocolLaneV1; 2] = [ProtocolLaneV1::Control, ProtocolLaneV1::Data];

#[test]
fn history_progress_refuses_false_completion_and_out_of_bounds_lengths() {
    for (received, total, complete) in [
        (0, 0, false),
        (0, 147_457, false),
        (2, 1, false),
        (0, 1, true),
        (u32::MAX, 147_456, false),
    ] {
        reject_payload(UntrustedViewV1::HistoryImport {
            candidate: reference(ReferenceKindV1::HistoryCandidate),
            received_bytes: received,
            total_bytes: total,
            complete,
        });
        refused_wire(&delivery_projection(
            27,
            map(&[
                (0, typed(9)),
                (1, uint(u64::from(received))),
                (2, uint(u64::from(total))),
                (3, boolean(complete)),
            ]),
        ));
    }
}

#[test]
fn invitation_chunks_require_bounded_nonempty_exact_completion() {
    for (offset, total_bytes, bytes, complete) in [
        (0, 0, b"x".as_slice(), true),
        (0, 1, b"".as_slice(), false),
        (0, 1, b"x".as_slice(), false),
        (1, 1, b"x".as_slice(), true),
        (0, 147_989, b"x".as_slice(), false),
    ] {
        reject_payload(UntrustedViewV1::ContactInvitation {
            invitation: reference(ReferenceKindV1::ContactInvitation),
            offset,
            total_bytes,
            bytes,
            complete,
        });
    }
    let oversized = vec![0x78; 32_769];
    reject_payload(UntrustedViewV1::ContactInvitation {
        invitation: reference(ReferenceKindV1::ContactInvitation),
        offset: 0,
        total_bytes: 32_769,
        bytes: &oversized,
        complete: true,
    });
}
const COMMAND_VIEWS: [u8; 37] = [
    1, 2, 3, 3, 2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 13, 16, 17, 18, 19, 20, 21, 22, 23,
    26, 27, 27, 27, 28, 29, 30, 31, 32, 32, 32,
];

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "synthetic encoded bytes changed");
}

fn reference(kind: ReferenceKindV1) -> UntrustedReferenceV1<'static> {
    UntrustedReferenceV1::new(kind, &TOKEN).unwrap()
}

// Independent, deliberately small definite-CBOR projection; no production
// encoder/selector mapping is used to manufacture expected bytes.
fn head(major: u8, value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        0..=23 => out.push((major << 5) | u8::try_from(value).unwrap()),
        24..=255 => out.extend_from_slice(&[(major << 5) | 0x18, u8::try_from(value).unwrap()]),
        256..=65_535 => {
            out.push((major << 5) | 0x19);
            out.extend_from_slice(&u16::try_from(value).unwrap().to_be_bytes());
        }
        65_536..=4_294_967_295 => {
            out.push((major << 5) | 0x1a);
            out.extend_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
        }
        _ => {
            out.push((major << 5) | 0x1b);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
    out
}

fn uint(value: u64) -> Vec<u8> {
    head(0, value)
}
fn blob(value: &[u8]) -> Vec<u8> {
    let mut out = head(2, u64::try_from(value.len()).unwrap());
    out.extend_from_slice(value);
    out
}
fn text(value: &str) -> Vec<u8> {
    let mut out = head(3, u64::try_from(value.len()).unwrap());
    out.extend_from_slice(value.as_bytes());
    out
}
fn boolean(value: bool) -> Vec<u8> {
    vec![if value { 0xf5 } else { 0xf4 }]
}
fn map(entries: &[(u64, Vec<u8>)]) -> Vec<u8> {
    let mut out = head(5, u64::try_from(entries.len()).unwrap());
    for (key, value) in entries {
        out.extend_from_slice(&uint(*key));
        out.extend_from_slice(value);
    }
    out
}
fn array(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut out = head(4, u64::try_from(entries.len()).unwrap());
    for entry in entries {
        out.extend_from_slice(entry);
    }
    out
}
fn typed_with(kind: u8, token: &[u8; 16]) -> Vec<u8> {
    let mut raw = vec![kind];
    raw.extend_from_slice(token);
    blob(&raw)
}
fn typed(kind: u8) -> Vec<u8> {
    typed_with(kind, &TOKEN)
}

fn response_projection(kind: u64, args: Vec<u8>) -> Vec<u8> {
    map(&[
        (0, blob(b"org.wobbegong.secure-client.response")),
        (1, uint(1)),
        (2, blob(&ATTACHMENT)),
        (3, uint(kind)),
        (4, args),
    ])
}
fn delivery_projection(kind: u64, payload: Vec<u8>) -> Vec<u8> {
    response_projection(
        5,
        map(&[
            (0, uint(7)),
            (1, blob(&TOKEN)),
            (2, uint(9)),
            (3, uint(5000)),
            (4, uint(kind)),
            (5, payload),
        ]),
    )
}
fn delivery(payload: UntrustedViewV1<'_>) -> UntrustedResponseEnvelopeV1<'_> {
    UntrustedResponseEnvelopeV1::new(
        &ATTACHMENT,
        UntrustedResponseV1::ViewDelivery {
            control_number: 7,
            view_token: &TOKEN,
            projection_generation: 9,
            remaining_age_ms: 5000,
            payload,
        },
    )
    .unwrap()
}
fn encode_response(value: &UntrustedResponseEnvelopeV1<'_>) -> Vec<u8> {
    let length = encoded_response_len_v1(value).unwrap();
    let mut output = vec![0x5a; length + 3];
    assert_eq!(encode_response_into_v1(value, &mut output), Ok(length));
    same(&output[length..], &[0x5a; 3]);
    output.truncate(length);
    output
}
fn roundtrip(value: &UntrustedResponseEnvelopeV1<'_>, expected: &[u8]) {
    let encoded = encode_response(value);
    same(&encoded, expected);
    let decoded =
        decode_canonical_response_v1(&encoded, ResponseDecodeLimitsV1::default()).unwrap();
    same(&encode_response(&decoded), expected);
    assert_eq!(decoded.record().kind(), value.record().kind());
    assert_eq!(decoded.record().lane(), value.record().lane());
    assert_eq!(
        decoded.record().requires_reserved_control(),
        value.record().requires_reserved_control()
    );
}

struct Fixture {
    profiles: [ProfileEntryV1<'static>; 2],
    catalogue: [ConversationEntryV1<'static>; 2],
    contact_operations: [ContactOperationEntryV1<'static>; 2],
    messages: [MessageItemV1<'static>; 2],
    conversations: [UntrustedReferenceV1<'static>; 2],
}
impl Fixture {
    fn new() -> Self {
        Self {
            contact_operations: [
                ContactOperationEntryV1 {
                    operation: reference(ReferenceKindV1::ContactOperation),
                    ordinal: 1,
                    peer_identity: &DISPLAYED,
                    phase: ContactOperationPhaseV1::Prepared,
                },
                ContactOperationEntryV1 {
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::ContactOperation, &OTHER)
                        .unwrap(),
                    ordinal: 32,
                    peer_identity: &DISPLAYED,
                    phase: ContactOperationPhaseV1::Abandoned,
                },
            ],
            profiles: [
                ProfileEntryV1 {
                    profile: reference(ReferenceKindV1::Profile),
                    ordinal: 1,
                },
                ProfileEntryV1 {
                    profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, &OTHER).unwrap(),
                    ordinal: 4,
                },
            ],
            catalogue: [
                ConversationEntryV1 {
                    conversation: reference(ReferenceKindV1::Conversation),
                    ordinal: 1,
                    peer_identity: &DISPLAYED,
                },
                ConversationEntryV1 {
                    conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &OTHER)
                        .unwrap(),
                    ordinal: 32,
                    peer_identity: &[0xe5; 32],
                },
            ],
            messages: [
                MessageItemV1 {
                    ordinal: 1,
                    author: AuthorV1::SelfAuthored,
                    body: TEXT,
                    owned_event: Some(reference(ReferenceKindV1::OwnedEvent)),
                },
                MessageItemV1 {
                    ordinal: 64,
                    author: AuthorV1::Peer,
                    body: "peer",
                    owned_event: None,
                },
            ],
            conversations: [
                reference(ReferenceKindV1::Conversation),
                UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &OTHER).unwrap(),
            ],
        }
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep all 32 fixed fixture payload families adjacent for comparison with their independent projections."
    )]
    fn view(&self, kind: u8) -> UntrustedViewV1<'_> {
        use UntrustedViewV1 as V;
        match kind {
            1 => V::ProfileList {
                entries: ProfileEntriesV1::new(&self.profiles).unwrap(),
            },
            2 => V::Lifecycle {
                state: LifecycleStateV1::Unlocked,
            },
            3 => V::Initialization {
                state: LifecycleStateV1::Locked,
                progress: InitializationProgressV1::Reconciled,
            },
            4 => V::LockStatus {
                state: LifecycleStateV1::Locked,
                cleanup: CleanupStateV1::Unacknowledged,
            },
            5 => V::LifecycleSubscription {
                subscription_token: &TOKEN,
                state: LifecycleStateV1::Locked,
            },
            6 => V::Detached {
                cleanup: CleanupStateV1::Unacknowledged,
            },
            7 => V::ContactComparison {
                intent: reference(ReferenceKindV1::Intent),
                safety_code: &DISPLAYED,
            },
            8 => V::Contact {
                contact: reference(ReferenceKindV1::Contact),
                application: ApplicationDispositionV1::AlreadyApplied,
            },
            9 => V::Conversation {
                conversation: reference(ReferenceKindV1::Conversation),
                contact: reference(ReferenceKindV1::Contact),
            },
            10 => V::MessagePage {
                conversation: reference(ReferenceKindV1::Conversation),
                items: MessageItemsV1::new(&self.messages).unwrap(),
                cursor: None,
            },
            11 => V::SearchPage {
                conversation: reference(ReferenceKindV1::Conversation),
                query: "雪",
                items: MessageItemsV1::new(&self.messages).unwrap(),
                cursor: Some(reference(ReferenceKindV1::Cursor)),
            },
            12 => V::DraftPreview {
                draft: reference(ReferenceKindV1::Draft),
                conversation: reference(ReferenceKindV1::Conversation),
                body: TEXT,
            },
            13 => V::Operation {
                operation: reference(ReferenceKindV1::Operation),
                application: ApplicationDispositionV1::Applied,
                delivery: DeliveryStateV1::LocalQueued,
            },
            14 => V::DeliverySubscription {
                subscription_token: &TOKEN,
                operation: reference(ReferenceKindV1::Operation),
                delivery: DeliveryStateV1::CarrierAccepted,
            },
            15 => V::Cancellation {
                target_request: reference(ReferenceKindV1::Request),
                disposition: CancellationDispositionV1::UnknownTarget,
                target_effect: EffectDispositionV1::Indeterminate,
            },
            16 => V::RecoveryPreview {
                intent: reference(ReferenceKindV1::Intent),
                target_device: &DISPLAYED,
                source_device: &DISPLAYED,
                recovery_authority: &DISPLAYED,
                expiry_bucket: u64::MAX,
                conversations: RecoveryReferencesV1::new(&self.conversations).unwrap(),
                range_start: 0,
                range_end: u64::MAX,
                live_count: u32::MAX,
                tombstone_count: 0,
            },
            17 => V::RecoveryOutcome {
                operation: reference(ReferenceKindV1::Operation),
                application: ApplicationDispositionV1::AlreadyApplied,
                propagation: PropagationStateV1::Partial,
            },
            18 => V::RevocationPreview {
                intent: reference(ReferenceKindV1::Intent),
                device: reference(ReferenceKindV1::Device),
                target_device: &DISPLAYED,
                target_is_current_device: true,
            },
            19 => V::RevocationOutcome {
                operation: reference(ReferenceKindV1::Operation),
                application: ApplicationDispositionV1::Applied,
                propagation: PropagationStateV1::Pending,
            },
            20 => V::DeletionPreview {
                intent: reference(ReferenceKindV1::Intent),
                event: reference(ReferenceKindV1::OwnedEvent),
                conversation: reference(ReferenceKindV1::Conversation),
                preview: "",
            },
            21 => V::DeletionOutcome {
                operation: reference(ReferenceKindV1::Operation),
                application: ApplicationDispositionV1::Applied,
                propagation: PropagationStateV1::NotStarted,
            },
            22 => V::RedactedDiagnostics {
                profiles: 4,
                pending: 8,
                retained_requests: 64,
                views: 8,
                subscriptions: 2,
                resource_references: 256,
                lifecycle: LifecycleStateV1::Unavailable,
            },
            23 => V::InertNavigation {
                action: NavigationActionV1::Settings,
                profile: None,
                conversation: None,
            },
            24 => V::LifecycleObservation {
                state: LifecycleStateV1::Fenced,
                terminal: true,
            },
            25 => V::DeliveryObservation {
                operation: reference(ReferenceKindV1::Operation),
                delivery: DeliveryStateV1::RecipientAcknowledged,
            },
            26 => V::ConversationList {
                entries: ConversationEntriesV1::new(&self.catalogue).unwrap(),
                cursor: None,
            },
            27 => V::HistoryImport {
                candidate: reference(ReferenceKindV1::HistoryCandidate),
                received_bytes: 1,
                total_bytes: 1,
                complete: true,
            },
            28 => V::ContactOperationList {
                entries: ContactOperationEntriesV1::new(&self.contact_operations).unwrap(),
                cursor: None,
            },
            29 => V::ContactAbandonmentPreview {
                intent: reference(ReferenceKindV1::Intent),
                operation: reference(ReferenceKindV1::ContactOperation),
                peer_identity: &DISPLAYED,
            },
            30 => V::ContactAbandonmentOutcome {
                operation: reference(ReferenceKindV1::ContactOperation),
            },
            31 => V::RecoveryCandidate {
                candidate: reference(ReferenceKindV1::RecoveryCandidate),
                target_device: &DISPLAYED,
                expiry_bucket: u64::MAX,
            },
            32 => V::ContactInvitation {
                invitation: reference(ReferenceKindV1::ContactInvitation),
                offset: 0,
                total_bytes: 1,
                bytes: b"x",
                complete: true,
            },
            _ => panic!("unallocated fixture view"),
        }
    }
}

fn message_projection() -> Vec<u8> {
    array(&[
        map(&[(0, uint(1)), (1, uint(1)), (2, text(TEXT)), (3, typed(13))]),
        map(&[(0, uint(64)), (1, uint(2)), (2, text("peer"))]),
    ])
}
fn view_projection(kind: u8) -> Vec<u8> {
    match kind {
        1 => map(&[(
            0,
            array(&[
                map(&[(0, typed(1)), (1, uint(1))]),
                map(&[(0, typed_with(1, &OTHER)), (1, uint(4))]),
            ]),
        )]),
        2 | 23 => map(&[(0, uint(3))]),
        3 => map(&[(0, uint(1)), (1, uint(2))]),
        4 => map(&[(0, uint(1)), (1, uint(1))]),
        5 => map(&[(0, blob(&TOKEN)), (1, uint(1)), (2, uint(1))]),
        6 => map(&[(0, uint(1))]),
        7 => map(&[(0, typed(8)), (1, blob(&DISPLAYED)), (2, uint(0))]),
        8 => map(&[(0, typed(2)), (1, uint(2))]),
        9 => map(&[(0, typed(3)), (1, typed(2))]),
        10 => map(&[(0, typed(3)), (1, message_projection())]),
        11 => map(&[
            (0, typed(3)),
            (1, text("雪")),
            (2, message_projection()),
            (3, typed(4)),
        ]),
        12 => map(&[(0, typed(5)), (1, typed(3)), (2, text(TEXT))]),
        13 => map(&[(0, typed(6)), (1, uint(1)), (2, uint(1))]),
        14 => map(&[(0, blob(&TOKEN)), (1, uint(1)), (2, typed(6)), (3, uint(3))]),
        15 => map(&[(0, typed(7)), (1, uint(4)), (2, uint(4))]),
        16 => map(&[
            (0, typed(8)),
            (1, blob(&DISPLAYED)),
            (2, blob(&DISPLAYED)),
            (3, blob(&DISPLAYED)),
            (4, uint(u64::MAX)),
            (5, array(&[typed(3), typed_with(3, &OTHER)])),
            (6, uint(0)),
            (7, uint(u64::MAX)),
            (8, uint(u64::from(u32::MAX))),
            (9, uint(0)),
        ]),
        17 => map(&[(0, typed(6)), (1, uint(2)), (2, uint(3))]),
        18 => map(&[
            (0, typed(8)),
            (1, typed(12)),
            (2, blob(&DISPLAYED)),
            (3, boolean(true)),
        ]),
        19 => map(&[(0, typed(6)), (1, uint(1)), (2, uint(2))]),
        20 => map(&[
            (0, typed(8)),
            (1, typed(13)),
            (2, typed(3)),
            (3, text("")),
            (4, uint(0)),
        ]),
        21 => map(&[(0, typed(6)), (1, uint(1)), (2, uint(1)), (3, uint(0))]),
        22 => map(&[
            (0, uint(4)),
            (1, uint(8)),
            (2, uint(64)),
            (3, uint(8)),
            (4, uint(2)),
            (5, uint(256)),
            (6, uint(4)),
        ]),
        24 => map(&[(0, uint(5)), (1, boolean(true))]),
        25 => map(&[(0, typed(6)), (1, uint(6))]),
        26 => map(&[(
            0,
            array(&[
                map(&[(0, typed(3)), (1, uint(1)), (2, blob(&DISPLAYED))]),
                map(&[
                    (0, typed_with(3, &OTHER)),
                    (1, uint(32)),
                    (2, blob(&[0xe5; 32])),
                ]),
            ]),
        )]),
        27 => map(&[
            (0, typed(9)),
            (1, uint(1)),
            (2, uint(1)),
            (3, boolean(true)),
        ]),
        28 => contact_operations_projection(),
        29 => map(&[(0, typed(8)), (1, typed(14)), (2, blob(&DISPLAYED))]),
        30 => map(&[(0, typed(14))]),
        31 => map(&[(0, typed(10)), (1, blob(&DISPLAYED)), (2, uint(u64::MAX))]),
        32 => map(&[
            (0, typed(15)),
            (1, uint(0)),
            (2, uint(1)),
            (3, blob(b"x")),
            (4, boolean(true)),
        ]),
        _ => panic!("unallocated fixture projection"),
    }
}

fn contact_operations_projection() -> Vec<u8> {
    map(&[(
        0,
        array(&[
            map(&[
                (0, typed(14)),
                (1, uint(1)),
                (2, blob(&DISPLAYED)),
                (3, uint(1)),
            ]),
            map(&[
                (0, typed_with(14, &OTHER)),
                (1, uint(32)),
                (2, blob(&DISPLAYED)),
                (3, uint(4)),
            ]),
        ]),
    )])
}

#[test]
fn all_thirty_seven_command_view_mappings_are_exact_and_mismatches_refuse() {
    for (index, expected) in COMMAND_VIEWS.into_iter().enumerate() {
        let command = CommandKindV1::try_from(u64::try_from(index + 1).unwrap()).unwrap();
        assert_eq!(ViewKindV1::for_command(command).number(), expected);
        for number in 1..=32 {
            let view_kind = ViewKindV1::try_from(number).unwrap();
            let result = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ViewReady {
                    request_number: u64::MAX,
                    command,
                    view_token: &TOKEN,
                    view_kind,
                    projection_generation: u64::MAX,
                },
            );
            assert_eq!(result.is_ok(), number == u64::from(expected));
        }
    }
}

#[test]
fn all_thirty_two_payloads_match_independent_canonical_projections() {
    let fixture = Fixture::new();
    for kind in 1..=32 {
        let view = fixture.view(kind);
        assert_eq!(view.kind().number(), kind);
        roundtrip(
            &delivery(view),
            &delivery_projection(u64::from(kind), view_projection(kind)),
        );
    }
    roundtrip(
        &delivery(UntrustedViewV1::ProfileList {
            entries: ProfileEntriesV1::new(&[]).unwrap(),
        }),
        &delivery_projection(1, map(&[(0, array(&[]))])),
    );
    roundtrip(
        &delivery(UntrustedViewV1::MessagePage {
            conversation: reference(ReferenceKindV1::Conversation),
            items: MessageItemsV1::new(&[]).unwrap(),
            cursor: None,
        }),
        &delivery_projection(10, map(&[(0, typed(3)), (1, array(&[]))])),
    );
}

#[test]
fn every_payload_prefix_and_trailing_byte_refuses() {
    let fixture = Fixture::new();
    for kind in 1..=32 {
        let encoded = encode_response(&delivery(fixture.view(kind)));
        for end in 0..encoded.len() {
            assert!(
                decode_canonical_response_v1(&encoded[..end], ResponseDecodeLimitsV1::default())
                    .is_err()
            );
        }
        for suffix in [0, 0xf6, 0xff] {
            let mut longer = encoded.clone();
            longer.push(suffix);
            assert!(
                decode_canonical_response_v1(&longer, ResponseDecodeLimitsV1::default()).is_err()
            );
        }
    }
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "The ten fixed records are paired directly with their independent argument projections."
)]
fn all_ten_responses_have_exact_envelopes_and_lane_labels() {
    let records = [
        (
            UntrustedResponseV1::RequestRejected {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                refusal: RefusalV1::Busy,
            },
            map(&[(0, uint(1)), (1, uint(1)), (2, uint(4))]),
        ),
        (
            UntrustedResponseV1::RequestAccepted {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                request: reference(ReferenceKindV1::Request),
            },
            map(&[(0, uint(1)), (1, uint(1)), (2, typed(7))]),
        ),
        (
            UntrustedResponseV1::TerminalNotice {
                request_number: 1,
                command: CommandKindV1::SendDm,
                request: reference(ReferenceKindV1::Request),
                terminal_token: &TOKEN,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::Committed,
                refusal: None,
                view_token: Some(&OTHER),
            },
            map(&[
                (0, uint(1)),
                (1, uint(15)),
                (2, typed(7)),
                (3, blob(&TOKEN)),
                (4, uint(1)),
                (5, uint(3)),
                (7, blob(&OTHER)),
            ]),
        ),
        (
            UntrustedResponseV1::ViewReady {
                request_number: 1,
                command: CommandKindV1::ReadPage,
                view_token: &TOKEN,
                view_kind: ViewKindV1::MessagePage,
                projection_generation: 9,
            },
            map(&[
                (0, uint(1)),
                (1, uint(12)),
                (2, blob(&TOKEN)),
                (3, uint(10)),
                (4, uint(9)),
            ]),
        ),
        (
            UntrustedResponseV1::ViewDelivery {
                control_number: 7,
                view_token: &TOKEN,
                projection_generation: 9,
                remaining_age_ms: 5000,
                payload: UntrustedViewV1::Lifecycle {
                    state: LifecycleStateV1::Unlocked,
                },
            },
            map(&[
                (0, uint(7)),
                (1, blob(&TOKEN)),
                (2, uint(9)),
                (3, uint(5000)),
                (4, uint(2)),
                (5, map(&[(0, uint(3))])),
            ]),
        ),
        (
            UntrustedResponseV1::ViewUnavailable {
                control_number: 7,
                refusal: RefusalV1::Expired,
            },
            map(&[(0, uint(7)), (1, uint(11))]),
        ),
        (
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &TOKEN,
                sequence: 2,
                view_token: &OTHER,
                view_kind: ViewKindV1::LifecycleObservation,
                projection_generation: 9,
            },
            map(&[
                (0, blob(&TOKEN)),
                (1, uint(2)),
                (2, blob(&OTHER)),
                (3, uint(24)),
                (4, uint(9)),
            ]),
        ),
        (
            UntrustedResponseV1::ObservationEnded {
                subscription_token: &TOKEN,
                sequence: 2,
                reason: ObservationEndReasonV1::Stopped,
            },
            map(&[(0, blob(&TOKEN)), (1, uint(2)), (2, uint(1))]),
        ),
        (
            UntrustedResponseV1::Invalidation {
                projection_generation: 9,
                state: LifecycleStateV1::Fenced,
                terminal: true,
            },
            map(&[(0, uint(9)), (1, uint(5)), (2, boolean(true))]),
        ),
        (
            UntrustedResponseV1::ControlReceipt {
                control_number: 7,
                control: ControlKindV1::ReleaseView,
                disposition: ControlDispositionV1::Applied,
            },
            map(&[(0, uint(7)), (1, uint(2)), (2, uint(1))]),
        ),
    ];
    for (index, (record, args)) in records.into_iter().enumerate() {
        let number = u64::try_from(index + 1).unwrap();
        let value = UntrustedResponseEnvelopeV1::new(&ATTACHMENT, record).unwrap();
        assert_eq!(u64::from(value.record().kind().number()), number);
        assert_eq!(value.record().requires_reserved_control(), number == 9);
        let lane = if matches!(number, 6 | 8 | 9 | 10) {
            ProtocolLaneV1::Control
        } else {
            ProtocolLaneV1::Data
        };
        assert_eq!(value.record().lane(), lane);
        roundtrip(&value, &response_projection(number, args));
    }
}

fn control(kind: u8) -> UntrustedControlV1<'static> {
    match kind {
        1 => UntrustedControlV1::ConsumeView { view_token: &TOKEN },
        2 => UntrustedControlV1::ReleaseView { view_token: &TOKEN },
        3 => UntrustedControlV1::AcknowledgeTerminal {
            request: reference(ReferenceKindV1::Request),
            terminal_token: &TOKEN,
        },
        4 => UntrustedControlV1::StopObservation {
            subscription_token: &TOKEN,
        },
        5 => UntrustedControlV1::ReleaseResource {
            resource: reference(ReferenceKindV1::Operation),
        },
        _ => panic!("unallocated fixture control"),
    }
}
fn control_projection(kind: u64, number: u64, args: Vec<u8>) -> Vec<u8> {
    map(&[
        (0, blob(b"org.wobbegong.secure-client.control")),
        (1, uint(1)),
        (2, blob(&ATTACHMENT)),
        (3, uint(number)),
        (4, uint(kind)),
        (5, args),
    ])
}
fn encode_control(value: &UntrustedControlRequestV1<'_>) -> Vec<u8> {
    let length = encoded_control_len_v1(value).unwrap();
    let mut output = vec![0; length];
    assert_eq!(encode_control_into_v1(value, &mut output), Ok(length));
    output
}
fn encode_hello(value: &UntrustedProtocolHelloV1<'_>) -> Vec<u8> {
    let length = encoded_protocol_hello_len_v1(value).unwrap();
    let mut output = vec![0; length];
    assert_eq!(
        encode_protocol_hello_into_v1(value, &mut output),
        Ok(length)
    );
    output
}

#[test]
fn all_five_controls_match_exact_projection_and_refuse_every_truncation() {
    for kind in 1..=5 {
        let value = UntrustedControlRequestV1::new(&ATTACHMENT, u64::MAX, control(kind)).unwrap();
        let args = match kind {
            3 => map(&[(0, typed(7)), (1, blob(&TOKEN))]),
            5 => map(&[(0, typed(6))]),
            _ => map(&[(0, blob(&TOKEN))]),
        };
        let expected = control_projection(u64::from(kind), u64::MAX, args);
        same(&encode_control(&value), &expected);
        let decoded = decode_canonical_control_v1(&expected, 1024).unwrap();
        assert_eq!(decoded.control().kind().number(), kind);
        assert_eq!(decoded.control_number(), u64::MAX);
        same(&encode_control(&decoded), &expected);
        for end in 0..expected.len() {
            assert!(decode_canonical_control_v1(&expected[..end], 1024).is_err());
        }
        let mut trailing = expected.clone();
        trailing.push(0xf6);
        assert!(decode_canonical_control_v1(&trailing, 1024).is_err());
        for short in [0, expected.len() - 1] {
            let mut output = vec![0x7e; short];
            assert_eq!(
                encode_control_into_v1(&value, &mut output)
                    .unwrap_err()
                    .code(),
                ResponseWireErrorCodeV1::BufferTooSmall
            );
            assert!(output.iter().all(|byte| *byte == 0x7e));
        }
    }
}

#[test]
fn hello_all_role_lane_combinations_are_syntax_only_and_exact() {
    for role in [ProtocolRoleV1::Core, ProtocolRoleV1::Gui] {
        for lane in LANES {
            let value = UntrustedProtocolHelloV1::new(&ATTACHMENT, role, lane).unwrap();
            let expected = map(&[
                (0, blob(b"org.wobbegong.secure-client.protocol")),
                (1, uint(1)),
                (2, blob(&ATTACHMENT)),
                (3, uint(if role == ProtocolRoleV1::Core { 1 } else { 2 })),
                (
                    4,
                    uint(if lane == ProtocolLaneV1::Control {
                        1
                    } else {
                        2
                    }),
                ),
                (5, uint(1)),
            ]);
            same(&encode_hello(&value), &expected);
            let decoded = decode_canonical_protocol_hello_v1(&expected, 1024).unwrap();
            assert_eq!(decoded.role(), role);
            assert_eq!(decoded.lane(), lane);
            same(&encode_hello(&decoded), &expected);
            for end in 0..expected.len() {
                assert!(decode_canonical_protocol_hello_v1(&expected[..end], 1024).is_err());
            }
            let mut trailing = expected.clone();
            trailing.push(0);
            assert!(decode_canonical_protocol_hello_v1(&trailing, 1024).is_err());
            for short in [0, expected.len() - 1] {
                let mut output = vec![0x7e; short];
                assert_eq!(
                    encode_protocol_hello_into_v1(&value, &mut output)
                        .unwrap_err()
                        .code(),
                    ResponseWireErrorCodeV1::BufferTooSmall
                );
                assert!(output.iter().all(|byte| *byte == 0x7e));
            }
        }
    }
}

#[test]
fn response_short_output_never_writes_a_partial_encoding() {
    let fixture = Fixture::new();
    for kind in 1..=32 {
        let value = delivery(fixture.view(kind));
        let length = encoded_response_len_v1(&value).unwrap();
        for short in [0, 1, length - 1] {
            let mut output = vec![0x7e; short];
            assert_eq!(
                encode_response_into_v1(&value, &mut output)
                    .unwrap_err()
                    .code(),
                ResponseWireErrorCodeV1::BufferTooSmall
            );
            assert!(output.iter().all(|byte| *byte == 0x7e));
        }
    }
}

#[test]
fn terminal_effect_refusal_and_optional_view_relations_cover_all_commands() {
    for number in 1..=37 {
        let command = CommandKindV1::try_from(number).unwrap();
        let persistent = matches!(number, 3 | 4 | 10 | 15 | 18 | 20 | 22 | 24 | 33);
        for effect_number in 1..=4 {
            let effect = EffectDispositionV1::try_from(effect_number).unwrap();
            for succeeded in [false, true] {
                for refusal in [None, Some(RefusalV1::Indeterminate)] {
                    for view_token in [None, Some(&OTHER)] {
                        let completion = if succeeded {
                            CompletionV1::Succeeded
                        } else {
                            CompletionV1::Refused
                        };
                        let expected = (if persistent {
                            effect_number != 1
                        } else {
                            effect_number == 1
                        }) && (if succeeded {
                            refusal.is_none() && (!persistent || effect_number == 3)
                        } else {
                            refusal.is_some()
                        });
                        let result = UntrustedResponseEnvelopeV1::new(
                            &ATTACHMENT,
                            UntrustedResponseV1::TerminalNotice {
                                request_number: u64::MAX,
                                command,
                                request: reference(ReferenceKindV1::Request),
                                terminal_token: &TOKEN,
                                completion,
                                effect,
                                refusal,
                                view_token,
                            },
                        );
                        assert_eq!(result.is_ok(), expected, "terminal relation changed");
                        if let Ok(value) = result {
                            let mut fields = vec![
                                (0, uint(u64::MAX)),
                                (1, uint(number)),
                                (2, typed(7)),
                                (3, blob(&TOKEN)),
                                (4, uint(if succeeded { 1 } else { 2 })),
                                (5, uint(effect_number)),
                            ];
                            if refusal.is_some() {
                                fields.push((6, uint(13)));
                            }
                            if view_token.is_some() {
                                fields.push((7, blob(&OTHER)));
                            }
                            roundtrip(&value, &response_projection(3, map(&fields)));
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn invitation_terminal_success_without_a_view_is_canonical() {
    for number in 35..=37 {
        let command = CommandKindV1::try_from(number).unwrap();
        let value = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::TerminalNotice {
                request_number: 7,
                command,
                request: reference(ReferenceKindV1::Request),
                terminal_token: &TOKEN,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
                view_token: None,
            },
        )
        .unwrap();
        let expected = response_projection(
            3,
            map(&[
                (0, uint(7)),
                (1, uint(number)),
                (2, typed(7)),
                (3, blob(&TOKEN)),
                (4, uint(1)),
                (5, uint(1)),
            ]),
        );
        assert_eq!(expected.len(), 110);
        roundtrip(&value, &expected);
    }
}

#[test]
fn observation_control_receipt_and_terminal_state_relations_are_closed() {
    for kind in 1..=32 {
        for sequence in [0, 1, 2, u64::MAX] {
            let result = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ObservationUpdate {
                    subscription_token: &TOKEN,
                    sequence,
                    view_token: &OTHER,
                    view_kind: ViewKindV1::try_from(kind).unwrap(),
                    projection_generation: u64::MAX,
                },
            );
            assert_eq!(result.is_ok(), sequence >= 2 && matches!(kind, 24 | 25));
        }
    }
    for sequence in [0, 1, 2, u64::MAX] {
        let result = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ObservationEnded {
                subscription_token: &TOKEN,
                sequence,
                reason: ObservationEndReasonV1::SequenceExhausted,
            },
        );
        assert_eq!(result.is_ok(), sequence >= 2);
    }
    for state_number in 1..=5 {
        for terminal in [false, true] {
            let state = LifecycleStateV1::try_from(state_number).unwrap();
            let expected = !terminal || state_number >= 4;
            assert_eq!(
                UntrustedResponseEnvelopeV1::new(
                    &ATTACHMENT,
                    UntrustedResponseV1::Invalidation {
                        projection_generation: 1,
                        state,
                        terminal,
                    }
                )
                .is_ok(),
                expected
            );
            assert_eq!(
                UntrustedResponseEnvelopeV1::new(
                    &ATTACHMENT,
                    UntrustedResponseV1::ViewDelivery {
                        control_number: 1,
                        view_token: &TOKEN,
                        projection_generation: 1,
                        remaining_age_ms: 1,
                        payload: UntrustedViewV1::LifecycleObservation { state, terminal },
                    }
                )
                .is_ok(),
                expected
            );
        }
    }
    for control_number in 1..=5 {
        for disposition_number in 1..=3 {
            let result = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ControlReceipt {
                    control_number: 1,
                    control: ControlKindV1::try_from(control_number).unwrap(),
                    disposition: ControlDispositionV1::try_from(disposition_number).unwrap(),
                },
            );
            assert_eq!(
                result.is_ok(),
                control_number != 1 && !(control_number == 4 && disposition_number == 1)
            );
        }
    }
}

#[test]
fn cancellation_navigation_and_release_resource_cross_fields_refuse_inconsistent_shapes() {
    for disposition in 1..=4 {
        for effect in 1..=4 {
            let payload = UntrustedViewV1::Cancellation {
                target_request: reference(ReferenceKindV1::Request),
                disposition: CancellationDispositionV1::try_from(disposition).unwrap(),
                target_effect: EffectDispositionV1::try_from(effect).unwrap(),
            };
            let expected = match disposition {
                1 => effect <= 2,
                2 => effect != 2,
                3 => true,
                _ => effect == 4,
            };
            assert_eq!(
                UntrustedResponseEnvelopeV1::new(
                    &ATTACHMENT,
                    UntrustedResponseV1::ViewDelivery {
                        control_number: 1,
                        view_token: &TOKEN,
                        projection_generation: 1,
                        remaining_age_ms: 1,
                        payload,
                    }
                )
                .is_ok(),
                expected
            );
        }
    }
    for action in 1..=4 {
        for profile_present in [false, true] {
            for conversation_present in [false, true] {
                let payload = UntrustedViewV1::InertNavigation {
                    action: NavigationActionV1::try_from(action).unwrap(),
                    profile: profile_present.then(|| reference(ReferenceKindV1::Profile)),
                    conversation: conversation_present
                        .then(|| reference(ReferenceKindV1::Conversation)),
                };
                let expected =
                    profile_present == (action == 1) && conversation_present == (action == 2);
                assert_eq!(
                    UntrustedResponseEnvelopeV1::new(
                        &ATTACHMENT,
                        UntrustedResponseV1::ViewDelivery {
                            control_number: 1,
                            view_token: &TOKEN,
                            projection_generation: 1,
                            remaining_age_ms: 1,
                            payload,
                        }
                    )
                    .is_ok(),
                    expected
                );
            }
        }
    }
    for kind in 1..=14 {
        let candidate = reference(ReferenceKindV1::try_from(kind).unwrap());
        assert_eq!(
            UntrustedControlRequestV1::new(
                &ATTACHMENT,
                1,
                UntrustedControlV1::ReleaseResource {
                    resource: candidate
                }
            )
            .is_ok(),
            kind != 7
        );
    }
    // Whether a profile is selected is intentionally not known by this codec.
}

fn reject_payload(payload: UntrustedViewV1<'_>) {
    // Match delivery()/delivery_projection() exactly, including integer widths.
    assert!(
        UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewDelivery {
                control_number: 7,
                view_token: &TOKEN,
                projection_generation: 9,
                remaining_age_ms: 5000,
                payload,
            }
        )
        .is_err()
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "Keep the bounded zero-token/counter admission matrix together; each other field remains valid."
)]
fn zero_scope_tokens_counters_and_age_bounds_are_preflighted() {
    let zero = [0; 16];
    assert!(
        UntrustedProtocolHelloV1::new(&zero, ProtocolRoleV1::Core, ProtocolLaneV1::Control)
            .is_err()
    );
    assert!(UntrustedControlRequestV1::new(&zero, 1, control(1)).is_err());
    assert!(UntrustedControlRequestV1::new(&ATTACHMENT, 0, control(1)).is_err());
    for bad in [
        UntrustedControlV1::ConsumeView { view_token: &zero },
        UntrustedControlV1::ReleaseView { view_token: &zero },
        UntrustedControlV1::StopObservation {
            subscription_token: &zero,
        },
        UntrustedControlV1::AcknowledgeTerminal {
            request: reference(ReferenceKindV1::Request),
            terminal_token: &zero,
        },
        UntrustedControlV1::AcknowledgeTerminal {
            request: reference(ReferenceKindV1::Contact),
            terminal_token: &TOKEN,
        },
    ] {
        assert!(UntrustedControlRequestV1::new(&ATTACHMENT, 1, bad).is_err());
    }
    assert!(
        UntrustedResponseEnvelopeV1::new(
            &zero,
            UntrustedResponseV1::ViewUnavailable {
                control_number: 1,
                refusal: RefusalV1::Stale,
            }
        )
        .is_err()
    );
    for (number, token, generation, age) in [
        (0, &TOKEN, 1, 1),
        (1, &zero, 1, 1),
        (1, &TOKEN, 0, 1),
        (1, &TOKEN, 1, 0),
        (1, &TOKEN, 1, 5001),
        (1, &TOKEN, 1, u16::MAX),
    ] {
        assert!(
            UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ViewDelivery {
                    control_number: number,
                    view_token: token,
                    projection_generation: generation,
                    remaining_age_ms: age,
                    payload: UntrustedViewV1::Lifecycle {
                        state: LifecycleStateV1::Locked
                    },
                }
            )
            .is_err()
        );
    }
    for bad in [
        UntrustedResponseV1::RequestRejected {
            request_number: 0,
            command: CommandKindV1::Lock,
            refusal: RefusalV1::Busy,
        },
        UntrustedResponseV1::RequestAccepted {
            request_number: 1,
            command: CommandKindV1::Lock,
            request: reference(ReferenceKindV1::Contact),
        },
        UntrustedResponseV1::TerminalNotice {
            request_number: 1,
            command: CommandKindV1::Lock,
            request: reference(ReferenceKindV1::Request),
            terminal_token: &zero,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: None,
        },
        UntrustedResponseV1::TerminalNotice {
            request_number: 1,
            command: CommandKindV1::Lock,
            request: reference(ReferenceKindV1::Request),
            terminal_token: &TOKEN,
            completion: CompletionV1::Succeeded,
            effect: EffectDispositionV1::NotApplicable,
            refusal: None,
            view_token: Some(&zero),
        },
        UntrustedResponseV1::ViewUnavailable {
            control_number: 0,
            refusal: RefusalV1::Busy,
        },
        UntrustedResponseV1::ObservationEnded {
            subscription_token: &zero,
            sequence: 2,
            reason: ObservationEndReasonV1::Stopped,
        },
        UntrustedResponseV1::Invalidation {
            projection_generation: 0,
            state: LifecycleStateV1::Locked,
            terminal: false,
        },
        UntrustedResponseV1::ControlReceipt {
            control_number: 0,
            control: ControlKindV1::ReleaseView,
            disposition: ControlDispositionV1::Applied,
        },
    ] {
        assert!(UntrustedResponseEnvelopeV1::new(&ATTACHMENT, bad).is_err());
    }
    reject_payload(UntrustedViewV1::LifecycleSubscription {
        subscription_token: &zero,
        state: LifecycleStateV1::Locked,
    });
    reject_payload(UntrustedViewV1::DeliverySubscription {
        subscription_token: &zero,
        operation: reference(ReferenceKindV1::Operation),
        delivery: DeliveryStateV1::LocalQueued,
    });
}

#[test]
fn profile_and_message_array_order_counts_and_reference_relations_are_checked() {
    for ordinals in [
        vec![0],
        vec![5],
        vec![1, 1],
        vec![2, 1],
        vec![1, 2, 3, 4, 5],
    ] {
        let tokens: Vec<_> = (1..=ordinals.len())
            .map(|index| [u8::try_from(index).unwrap(); 16])
            .collect();
        let entries: Vec<_> = ordinals
            .into_iter()
            .zip(&tokens)
            .map(|(ordinal, token)| ProfileEntryV1 {
                profile: UntrustedReferenceV1::new(ReferenceKindV1::Profile, token).unwrap(),
                ordinal,
            })
            .collect();
        assert!(ProfileEntriesV1::new(&entries).is_err());
    }
    let duplicate = [
        ProfileEntryV1 {
            profile: reference(ReferenceKindV1::Profile),
            ordinal: 1,
        },
        ProfileEntryV1 {
            profile: reference(ReferenceKindV1::Profile),
            ordinal: 2,
        },
    ];
    assert!(ProfileEntriesV1::new(&duplicate).is_err());
    assert!(
        ProfileEntriesV1::new(&[ProfileEntryV1 {
            profile: reference(ReferenceKindV1::Contact),
            ordinal: 1
        }])
        .is_err()
    );
    assert!(ProfileEntriesV1::new(&[]).unwrap().is_empty());
    for ordinals in [
        vec![0],
        vec![65],
        vec![1, 1],
        vec![2, 1],
        (1..=65).collect(),
    ] {
        let items: Vec<_> = ordinals
            .into_iter()
            .map(|ordinal| MessageItemV1 {
                ordinal,
                author: AuthorV1::Peer,
                body: "x",
                owned_event: None,
            })
            .collect();
        assert!(MessageItemsV1::new(&items).is_err());
    }
    for (author, kind) in [
        (AuthorV1::Peer, ReferenceKindV1::OwnedEvent),
        (AuthorV1::SelfAuthored, ReferenceKindV1::Conversation),
    ] {
        assert!(
            MessageItemsV1::new(&[MessageItemV1 {
                ordinal: 1,
                author,
                body: "x",
                owned_event: Some(reference(kind))
            }])
            .is_err()
        );
    }
    let too_long = "x".repeat(8193);
    for body in ["", too_long.as_str()] {
        assert!(
            MessageItemsV1::new(&[MessageItemV1 {
                ordinal: 1,
                author: AuthorV1::Peer,
                body,
                owned_event: None
            }])
            .is_err()
        );
    }
    assert!(MessageItemsV1::new(&[]).unwrap().is_empty());
    let full: Vec<_> = (1..=64)
        .map(|ordinal| MessageItemV1 {
            ordinal,
            author: AuthorV1::Peer,
            body: "x",
            owned_event: None,
        })
        .collect();
    let full = MessageItemsV1::new(&full).unwrap();
    assert_eq!(full.len(), 64);
    assert!(full.get(64).is_none());
    assert!(full.get(usize::MAX).is_none());
}

fn boundary_items<'a>(large: &'a str, last: &'a str) -> Vec<MessageItemV1<'a>> {
    (1..=8)
        .map(|ordinal| MessageItemV1 {
            ordinal,
            author: AuthorV1::Peer,
            body: if ordinal == 8 { last } else { large },
            owned_event: None,
        })
        .collect()
}

#[test]
fn exact_full_response_ceiling_is_independent_of_page_and_text_caps() {
    let large = "x".repeat(8192);
    let baseline_items = boundary_items(&large, "x");
    let baseline = delivery(UntrustedViewV1::MessagePage {
        conversation: reference(ReferenceKindV1::Conversation),
        items: MessageItemsV1::new(&baseline_items).unwrap(),
        cursor: None,
    });
    let baseline_len = encoded_response_len_v1(&baseline).unwrap();
    // Replace exactly the last tstr(1), whose independent encoding takes 2 bytes.
    let last_len = (1..=8192)
        .find(|length| {
            baseline_len - 2 + head(3, u64::try_from(*length).unwrap()).len() + length == 65_536
        })
        .unwrap();
    let last = "y".repeat(last_len);
    let items = boundary_items(&large, &last);
    let value = delivery(UntrustedViewV1::MessagePage {
        conversation: reference(ReferenceKindV1::Conversation),
        items: MessageItemsV1::new(&items).unwrap(),
        cursor: None,
    });
    let projected: Vec<_> = items
        .iter()
        .map(|item| {
            map(&[
                (0, uint(u64::from(item.ordinal))),
                (1, uint(2)),
                (2, text(item.body)),
            ])
        })
        .collect();
    let expected = delivery_projection(10, map(&[(0, typed(3)), (1, array(&projected))]));
    assert_eq!(expected.len(), 65_536);
    assert_eq!(encoded_response_len_v1(&value), Ok(65_536));
    roundtrip(&value, &expected);
    let over = "y".repeat(last_len + 1);
    let over_items = boundary_items(&large, &over);
    assert!(MessageItemsV1::new(&over_items).is_ok());
    reject_payload(UntrustedViewV1::MessagePage {
        conversation: reference(ReferenceKindV1::Conversation),
        items: MessageItemsV1::new(&over_items).unwrap(),
        cursor: None,
    });
    let huge: Vec<_> = (1..=64)
        .map(|ordinal| MessageItemV1 {
            ordinal,
            author: AuthorV1::Peer,
            body: &large,
            owned_event: None,
        })
        .collect();
    assert!(MessageItemsV1::new(&huge).is_ok());
    reject_payload(UntrustedViewV1::MessagePage {
        conversation: reference(ReferenceKindV1::Conversation),
        items: MessageItemsV1::new(&huge).unwrap(),
        cursor: None,
    });
}

#[test]
fn caller_lower_limits_and_small_lane_caps_never_expand() {
    let defaults = ResponseDecodeLimitsV1::default();
    assert_eq!(defaults.record_bytes(), 65_536);
    assert_eq!(defaults.text_bytes(), 8192);
    assert_eq!(defaults.page_items(), 64);
    for (record, text, page) in [
        (0, 1, 1),
        (65_537, 1, 1),
        (1, 0, 1),
        (1, 8193, 1),
        (1, 1, 0),
        (1, 1, 65),
    ] {
        assert_eq!(
            ResponseDecodeLimitsV1::new(record, text, page)
                .unwrap_err()
                .code(),
            ResponseWireErrorCodeV1::InvalidLimits
        );
    }
    let fixture = Fixture::new();
    let encoded = encode_response(&delivery(fixture.view(10)));
    let exact = ResponseDecodeLimitsV1::new(encoded.len(), TEXT.len(), 2).unwrap();
    assert!(decode_canonical_response_v1(&encoded, exact).is_ok());
    for limits in [
        ResponseDecodeLimitsV1::new(encoded.len() - 1, 8192, 64).unwrap(),
        ResponseDecodeLimitsV1::new(65_536, TEXT.len() - 1, 64).unwrap(),
        ResponseDecodeLimitsV1::new(65_536, 8192, 1).unwrap(),
    ] {
        assert!(decode_canonical_response_v1(&encoded, limits).is_err());
    }
    assert_eq!(
        decode_canonical_response_v1(&vec![0; 65_537], defaults)
            .unwrap_err()
            .code(),
        ResponseWireErrorCodeV1::RecordLimit
    );
    let control =
        encode_control(&UntrustedControlRequestV1::new(&ATTACHMENT, 1, control(1)).unwrap());
    let hello = encode_hello(
        &UntrustedProtocolHelloV1::new(&ATTACHMENT, ProtocolRoleV1::Core, ProtocolLaneV1::Control)
            .unwrap(),
    );
    for invalid in [0, 1025, usize::MAX] {
        assert_eq!(
            decode_canonical_control_v1(&control, invalid)
                .unwrap_err()
                .code(),
            ResponseWireErrorCodeV1::InvalidLimits
        );
        assert_eq!(
            decode_canonical_protocol_hello_v1(&hello, invalid)
                .unwrap_err()
                .code(),
            ResponseWireErrorCodeV1::InvalidLimits
        );
    }
    assert!(decode_canonical_control_v1(&control, control.len()).is_ok());
    assert!(decode_canonical_control_v1(&control, control.len() - 1).is_err());
    assert!(decode_canonical_protocol_hello_v1(&hello, hello.len()).is_ok());
    assert!(decode_canonical_protocol_hello_v1(&hello, hello.len() - 1).is_err());
    assert!(decode_canonical_control_v1(&vec![0; 1025], 1024).is_err());
    assert!(decode_canonical_protocol_hello_v1(&vec![0; 1025], 1024).is_err());
}

fn refused_wire(bytes: &[u8]) {
    assert!(
        decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default()).is_err(),
        "malformed synthetic response accepted"
    );
}

#[test]
fn malformed_response_envelopes_nonminimal_heads_and_unknown_selectors_refuse() {
    let good_args = map(&[(0, uint(1)), (1, uint(1)), (2, uint(4))]);
    let fields = vec![
        (0, blob(b"org.wobbegong.secure-client.response")),
        (1, uint(1)),
        (2, blob(&ATTACHMENT)),
        (3, uint(1)),
        (4, good_args.clone()),
    ];
    let good = map(&fields);
    assert!(decode_canonical_response_v1(&good, ResponseDecodeLimitsV1::default()).is_ok());
    for (field, replacements) in [
        (
            0,
            vec![
                blob(b"org.wobbegong.secure-client.command"),
                text("org.wobbegong.secure-client.response"),
                blob(b""),
            ],
        ),
        (1, vec![uint(0), uint(2), vec![0x18, 1], boolean(true)]),
        (
            2,
            vec![blob(&[0; 16]), blob(&[1; 15]), blob(&[1; 17]), {
                let mut v = vec![0x58, 16];
                v.extend_from_slice(&ATTACHMENT);
                v
            }],
        ),
        (3, vec![uint(0), uint(11), uint(u64::MAX), vec![0x18, 1]]),
        (
            4,
            vec![
                array(&[]),
                map(&[(0, uint(1)), (1, uint(1))]),
                map(&[(0, uint(1)), (1, uint(1)), (2, uint(4)), (3, uint(1))]),
                map(&[(0, vec![0x18, 1]), (1, uint(1)), (2, uint(4))]),
            ],
        ),
    ] {
        for replacement in replacements {
            let mut changed = fields.clone();
            changed[field].1 = replacement;
            refused_wire(&map(&changed));
        }
    }
    let mut duplicate = fields.clone();
    duplicate[1].0 = 0;
    refused_wire(&map(&duplicate));
    let mut reordered = fields.clone();
    reordered.swap(1, 2);
    refused_wire(&map(&reordered));
    let mut extra = fields.clone();
    extra.push((5, uint(1)));
    refused_wire(&map(&extra));
    for prefix in [vec![0xb8, 5], vec![0xb9, 0, 5], vec![0xbf], vec![0x85]] {
        let mut changed = prefix;
        changed.extend_from_slice(&good[1..]);
        refused_wire(&changed);
    }
    for command in [0, 38, u64::MAX] {
        refused_wire(&response_projection(
            1,
            map(&[(0, uint(1)), (1, uint(command)), (2, uint(4))]),
        ));
    }
    for refusal in [0, 14, u64::MAX] {
        refused_wire(&response_projection(
            1,
            map(&[(0, uint(1)), (1, uint(1)), (2, uint(refusal))]),
        ));
    }
    for view in [0, 33, u64::MAX] {
        refused_wire(&delivery_projection(view, map(&[(0, uint(1))])));
    }
    // Huge count/length declarations are refused from the short prefix itself.
    for bad_array in [head(4, u64::MAX), vec![0x9f], head(4, 65)] {
        refused_wire(&delivery_projection(
            10,
            map(&[(0, typed(3)), (1, bad_array)]),
        ));
    }
}

#[test]
fn optional_null_boolean_constant_and_utf8_mutations_are_not_normalized() {
    let message = map(&[(0, uint(1)), (1, uint(2)), (2, text("x"))]);
    refused_wire(&delivery_projection(
        10,
        map(&[
            (0, typed(3)),
            (1, array(std::slice::from_ref(&message))),
            (2, vec![0xf6]),
        ]),
    ));
    refused_wire(&delivery_projection(
        10,
        map(&[
            (0, typed(3)),
            (
                1,
                array(&[map(&[
                    (0, uint(1)),
                    (1, uint(2)),
                    (2, text("x")),
                    (3, typed(13)),
                ])]),
            ),
        ]),
    ));
    for wrong_text in [vec![0x61, 0xff], blob(b"x"), text(""), vec![0x78, 1, b'x']] {
        refused_wire(&delivery_projection(
            12,
            map(&[(0, typed(5)), (1, typed(3)), (2, wrong_text)]),
        ));
    }
    for not_bool in [uint(0), uint(1), vec![0xf6], vec![0xf7], vec![0xf8, 20]] {
        refused_wire(&delivery_projection(
            24,
            map(&[(0, uint(5)), (1, not_bool)]),
        ));
    }
    for constant in [uint(0), uint(2), boolean(true), vec![0xf6]] {
        refused_wire(&delivery_projection(
            5,
            map(&[(0, blob(&TOKEN)), (1, constant), (2, uint(1))]),
        ));
    }
    for constant in [uint(1), boolean(false), vec![0xf6]] {
        refused_wire(&delivery_projection(
            7,
            map(&[(0, typed(8)), (1, blob(&DISPLAYED)), (2, constant.clone())]),
        ));
        refused_wire(&delivery_projection(
            20,
            map(&[
                (0, typed(8)),
                (1, typed(13)),
                (2, typed(3)),
                (3, text("")),
                (4, constant),
            ]),
        ));
    }
    let terminal = [
        (0, uint(1)),
        (1, uint(6)),
        (2, typed(7)),
        (3, blob(&TOKEN)),
        (4, uint(1)),
        (5, uint(1)),
    ];
    for key in [6, 7] {
        let mut fields = terminal.to_vec();
        fields.push((key, vec![0xf6]));
        refused_wire(&response_projection(3, map(&fields)));
    }
    refused_wire(&delivery_projection(
        23,
        map(&[(0, uint(3)), (1, typed(1))]),
    ));
}

#[test]
fn zero_displayed_fixed_width_values_remain_syntax_only() {
    // Zero displayed 32-byte values remain shape-valid, not verified identities.
    let zero = [0; 32];
    let value = delivery(UntrustedViewV1::ContactComparison {
        intent: reference(ReferenceKindV1::Intent),
        safety_code: &zero,
    });
    assert!(
        decode_canonical_response_v1(&encode_response(&value), ResponseDecodeLimitsV1::default())
            .is_ok()
    );
    let refs = [reference(ReferenceKindV1::Conversation)];
    let value = delivery(UntrustedViewV1::RecoveryPreview {
        intent: reference(ReferenceKindV1::Intent),
        target_device: &zero,
        source_device: &zero,
        recovery_authority: &zero,
        expiry_bucket: 0,
        conversations: RecoveryReferencesV1::new(&refs).unwrap(),
        range_start: 0,
        range_end: 0,
        live_count: 0,
        tombstone_count: 0,
    });
    assert!(
        decode_canonical_response_v1(&encode_response(&value), ResponseDecodeLimitsV1::default())
            .is_ok()
    );
}

#[test]
fn small_envelopes_refuse_wrong_domain_version_selectors_sequence_and_reference_kind() {
    let fields = vec![
        (0, blob(b"org.wobbegong.secure-client.control")),
        (1, uint(1)),
        (2, blob(&ATTACHMENT)),
        (3, uint(1)),
        (4, uint(1)),
        (5, map(&[(0, blob(&TOKEN))])),
    ];
    for (index, values) in [
        (
            0,
            vec![
                blob(b"org.wobbegong.secure-client.command"),
                blob(b"org.wobbegong.secure-client.protocol"),
            ],
        ),
        (1, vec![uint(0), uint(2), vec![0x18, 1]]),
        (2, vec![blob(&[0; 16]), blob(&[1; 15]), blob(&[1; 17])]),
        (3, vec![uint(0), vec![0x18, 1]]),
        (4, vec![uint(0), uint(6), uint(u64::MAX)]),
        (
            5,
            vec![
                map(&[]),
                map(&[(0, blob(&[0; 16]))]),
                map(&[(0, blob(&TOKEN)), (1, uint(1))]),
                map(&[(0, vec![0xf6])]),
            ],
        ),
    ] {
        for value in values {
            let mut bad = fields.clone();
            bad[index].1 = value;
            assert!(decode_canonical_control_v1(&map(&bad), 1024).is_err());
        }
    }
    for (kind, args) in [
        (3, map(&[(0, typed(6)), (1, blob(&TOKEN))])),
        (5, map(&[(0, typed(7))])),
    ] {
        assert!(decode_canonical_control_v1(&control_projection(kind, 1, args), 1024).is_err());
    }
    let hello = vec![
        (0, blob(b"org.wobbegong.secure-client.protocol")),
        (1, uint(1)),
        (2, blob(&ATTACHMENT)),
        (3, uint(1)),
        (4, uint(1)),
        (5, uint(1)),
    ];
    for (index, values) in [
        (
            0,
            vec![blob(b"org.wobbegong.secure-client.response"), blob(b"")],
        ),
        (1, vec![uint(0), uint(2)]),
        (2, vec![blob(&[0; 16]), blob(&[1; 17])]),
        (3, vec![uint(0), uint(3), boolean(true)]),
        (4, vec![uint(0), uint(3)]),
        (5, vec![uint(0), uint(2), vec![0x18, 1]]),
    ] {
        for value in values {
            let mut bad = hello.clone();
            bad[index].1 = value;
            assert!(decode_canonical_protocol_hello_v1(&map(&bad), 1024).is_err());
        }
    }
    for original in [&fields, &hello] {
        let mut duplicated = original.clone();
        duplicated[1].0 = 0;
        let mut reordered = original.clone();
        reordered.swap(1, 2);
        let good = map(original);
        let mut nonminimal = vec![0xb8, 6];
        nonminimal.extend_from_slice(&good[1..]);
        for bad in [map(&duplicated), map(&reordered), nonminimal] {
            assert!(decode_canonical_control_v1(&bad, 1024).is_err());
            assert!(decode_canonical_protocol_hello_v1(&bad, 1024).is_err());
        }
    }
    // Repeated parse is intentionally stateless: it does not enforce admission
    // high-water marks, grant a declared role, or consume a lookup reference.
    let input = map(&fields);
    assert!(decode_canonical_control_v1(&input, 1024).is_ok());
    assert!(decode_canonical_control_v1(&input, 1024).is_ok());
}

fn borrowed_from(input: &[u8], value: &[u8]) {
    let start = input.as_ptr() as usize;
    let end = start.checked_add(input.len()).unwrap();
    let pointer = value.as_ptr() as usize;
    assert!(
        pointer >= start
            && pointer
                .checked_add(value.len())
                .is_some_and(|last| last <= end),
        "decoded fixture did not borrow input"
    );
}

#[test]
fn decoded_lists_text_tokens_and_display_values_borrow_the_actual_wire() {
    let fixture = Fixture::new();
    for kind in [1, 7, 10, 16] {
        let encoded = encode_response(&delivery(fixture.view(kind)));
        let decoded =
            decode_canonical_response_v1(&encoded, ResponseDecodeLimitsV1::default()).unwrap();
        borrowed_from(&encoded, decoded.attachment());
        let UntrustedResponseV1::ViewDelivery {
            view_token,
            payload,
            ..
        } = decoded.record()
        else {
            panic!("wrong fixture response")
        };
        borrowed_from(&encoded, *view_token);
        match payload {
            UntrustedViewV1::ProfileList { entries } => {
                assert_eq!(entries.len(), 2);
                assert!(entries.get(2).is_none());
                assert!(entries.get(usize::MAX).is_none());
                for index in 0..2 {
                    borrowed_from(&encoded, entries.get(index).unwrap().profile.opaque());
                }
            }
            UntrustedViewV1::ContactComparison {
                intent,
                safety_code,
            } => {
                borrowed_from(&encoded, intent.opaque());
                borrowed_from(&encoded, *safety_code);
            }
            UntrustedViewV1::MessagePage {
                conversation,
                items,
                ..
            } => {
                borrowed_from(&encoded, conversation.opaque());
                assert_eq!(items.len(), 2);
                assert!(items.get(usize::MAX).is_none());
                let first = items.get(0).unwrap();
                same(first.body.as_bytes(), TEXT.as_bytes());
                borrowed_from(&encoded, first.body.as_bytes());
                borrowed_from(&encoded, first.owned_event.unwrap().opaque());
            }
            UntrustedViewV1::RecoveryPreview {
                intent,
                target_device,
                source_device,
                recovery_authority,
                conversations,
                ..
            } => {
                borrowed_from(&encoded, intent.opaque());
                borrowed_from(&encoded, *target_device);
                borrowed_from(&encoded, *source_device);
                borrowed_from(&encoded, *recovery_authority);
                assert_eq!(conversations.len(), 2);
                assert!(conversations.get(usize::MAX).is_none());
                for index in 0..2 {
                    borrowed_from(&encoded, conversations.get(index).unwrap().opaque());
                }
            }
            _ => panic!("wrong fixture payload"),
        }
    }
    let encoded =
        encode_control(&UntrustedControlRequestV1::new(&ATTACHMENT, 1, control(3)).unwrap());
    let decoded = decode_canonical_control_v1(&encoded, 1024).unwrap();
    borrowed_from(&encoded, decoded.attachment());
    let UntrustedControlV1::AcknowledgeTerminal {
        request,
        terminal_token,
    } = decoded.control()
    else {
        panic!("wrong fixture control")
    };
    borrowed_from(&encoded, request.opaque());
    borrowed_from(&encoded, *terminal_token);
}

#[test]
fn ownership_wrappers_are_nonclone_noncopy_and_all_diagnostics_are_fixed() {
    macro_rules! assert_absent {
        ($ty:ty,$bound:path) => {{
            trait AmbiguousIfImplemented<A> {
                fn probe() {}
            }
            impl<T> AmbiguousIfImplemented<()> for T {}
            impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
            let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
        }};
    }
    macro_rules! owned {($($ty:ty),+)=>{$(assert_absent!($ty,Clone);assert_absent!($ty,Copy);)+};}
    owned!(
        UntrustedResponseV1<'static>,
        UntrustedResponseEnvelopeV1<'static>,
        UntrustedControlV1<'static>,
        UntrustedControlRequestV1<'static>,
        UntrustedProtocolHelloV1<'static>,
        UntrustedViewV1<'static>,
        ConversationEntryV1<'static>,
        ConversationEntriesV1<'static>,
        ProfileEntryV1<'static>,
        ProfileEntriesV1<'static>,
        MessageItemV1<'static>,
        MessageItemsV1<'static>
    );
    let fixture = Fixture::new();
    for kind in 1..=32 {
        let value = delivery(fixture.view(kind));
        assert_eq!(
            format!("{value:#?}"),
            "UntrustedResponseEnvelopeV1([redacted])"
        );
        assert_eq!(
            format!("{:?}", value.record()),
            "UntrustedResponseV1([redacted])"
        );
        assert_eq!(
            format!("{:?}", fixture.view(kind)),
            "UntrustedViewV1([redacted])"
        );
    }
    for kind in 1..=5 {
        let value = UntrustedControlRequestV1::new(&ATTACHMENT, 1, control(kind)).unwrap();
        assert_eq!(
            format!("{value:?}"),
            "UntrustedControlRequestV1([redacted])"
        );
        assert_eq!(
            format!("{:?}", value.control()),
            "UntrustedControlV1([redacted])"
        );
    }
    let hello =
        UntrustedProtocolHelloV1::new(&ATTACHMENT, ProtocolRoleV1::Core, ProtocolLaneV1::Control)
            .unwrap();
    assert_eq!(format!("{hello:?}"), "UntrustedProtocolHelloV1([redacted])");
    assert_eq!(
        format!("{:?}", fixture.profiles[0]),
        "ProfileEntryV1([redacted])"
    );
    assert_eq!(
        format!("{:?}", fixture.messages[0]),
        "MessageItemV1([redacted])"
    );
    assert_eq!(
        format!("{:?}", ProfileEntriesV1::new(&fixture.profiles).unwrap()),
        "ProfileEntriesV1([redacted])"
    );
    assert_eq!(
        format!("{:?}", MessageItemsV1::new(&fixture.messages).unwrap()),
        "MessageItemsV1([redacted])"
    );
    let error = ResponseDecodeLimitsV1::new(0, 1, 1).unwrap_err();
    assert_eq!(format!("{error:?}"), "ResponseWireErrorV1(InvalidLimits)");
    assert_eq!(
        format!("{error}"),
        "secure client response syntax rejected: InvalidLimits"
    );
    assert!(std::error::Error::source(&error).is_none());
    assert!(!std::hint::black_box(SECURE_CLIENT_RUNTIME_ENABLED));
    // Borrowing/static negative assertions do not measure allocator behavior.
    // The production crate's no-allocator implementation remains source evidence.
}

#[test]
fn every_projected_reference_position_refuses_a_different_declared_kind() {
    let mut checked = 0;
    for view in 1..=32 {
        let payload = view_projection(view);
        for kind in 1..=14 {
            for token in [&TOKEN, &OTHER] {
                let pattern = typed_with(kind, token);
                for (start, window) in payload.windows(pattern.len()).enumerate() {
                    if window != pattern {
                        continue;
                    }
                    let mut changed = payload.clone();
                    changed[start + 1] = if kind == 1 { 2 } else { 1 };
                    refused_wire(&delivery_projection(u64::from(view), changed));
                    checked += 1;
                }
            }
        }
    }
    // Sum of typed positions in the 32 fixed payloads (including list elements).
    assert_eq!(checked, 37, "reference-position fixture changed");
}

#[test]
fn additional_payload_bounds_and_recovery_order_do_not_bypass_preflight() {
    let refs = [reference(ReferenceKindV1::Conversation)];
    reject_payload(UntrustedViewV1::RecoveryPreview {
        intent: reference(ReferenceKindV1::Intent),
        target_device: &DISPLAYED,
        source_device: &DISPLAYED,
        recovery_authority: &DISPLAYED,
        expiry_bucket: 10,
        conversations: RecoveryReferencesV1::new(&refs).unwrap(),
        range_start: 2,
        range_end: 1,
        live_count: 0,
        tombstone_count: 0,
    });
    reject_payload(UntrustedViewV1::RedactedDiagnostics {
        profiles: 1,
        pending: 2,
        retained_requests: 1,
        views: 0,
        subscriptions: 0,
        resource_references: 0,
        lifecycle: LifecycleStateV1::Locked,
    });
    for length in [0, 257] {
        let query = "x".repeat(length);
        reject_payload(UntrustedViewV1::SearchPage {
            conversation: reference(ReferenceKindV1::Conversation),
            query: &query,
            items: MessageItemsV1::new(&[]).unwrap(),
            cursor: None,
        });
    }
    let excessive = "x".repeat(8193);
    for body in ["", excessive.as_str()] {
        reject_payload(UntrustedViewV1::DraftPreview {
            draft: reference(ReferenceKindV1::Draft),
            conversation: reference(ReferenceKindV1::Conversation),
            body,
        });
    }
    let preview = "x".repeat(257);
    reject_payload(UntrustedViewV1::DeletionPreview {
        intent: reference(ReferenceKindV1::Intent),
        event: reference(ReferenceKindV1::OwnedEvent),
        conversation: reference(ReferenceKindV1::Conversation),
        preview: &preview,
    });
    for (index, maximum) in [4, 8, 64, 8, 2, 256].into_iter().enumerate() {
        let mut fields: Vec<_> = [4, 8, 64, 8, 2, 256, 4]
            .into_iter()
            .enumerate()
            .map(|(key, value)| (u64::try_from(key).unwrap(), uint(value)))
            .collect();
        fields[index].1 = uint(maximum + 1);
        refused_wire(&delivery_projection(22, map(&fields)));
    }
    let excessive_refs: Vec<_> = (1..=33).map(|index| typed_with(3, &[index; 16])).collect();
    for candidates in [
        array(&[]),
        array(&excessive_refs),
        array(&[typed_with(3, &OTHER), typed(3)]),
        array(&[typed(3), typed(3)]),
        array(&[typed(2)]),
    ] {
        refused_wire(&delivery_projection(
            16,
            map(&[
                (0, typed(8)),
                (1, blob(&DISPLAYED)),
                (2, candidates),
                (3, uint(0)),
                (4, uint(u64::MAX)),
                (5, uint(0)),
                (6, uint(0)),
            ]),
        ));
    }
    for invalid_count_key in [8, 9] {
        let mut fields = vec![
            (0, typed(8)),
            (1, blob(&DISPLAYED)),
            (2, blob(&DISPLAYED)),
            (3, blob(&DISPLAYED)),
            (4, uint(0)),
            (5, array(&[typed(3)])),
            (6, uint(0)),
            (7, uint(u64::MAX)),
            (8, uint(0)),
            (9, uint(0)),
        ];
        fields[invalid_count_key].1 = uint(u64::from(u32::MAX) + 1);
        refused_wire(&delivery_projection(16, map(&fields)));
    }
    for length in [31, 33] {
        refused_wire(&delivery_projection(
            7,
            map(&[(0, typed(8)), (1, blob(&vec![0; length])), (2, uint(0))]),
        ));
    }
}

#[test]
fn recovery_references_accept_fixed_core_storage_without_allocating_or_weakening_order() {
    let values = [[1; 16], [2; 16], [9; 16]];
    let references = RecoveryReferencesV1::from_opaque_conversations(&values).unwrap();
    assert_eq!(references.len(), 3);
    assert_eq!(
        references.get(1).unwrap().kind(),
        ReferenceKindV1::Conversation
    );
    assert_eq!(references.get(1).unwrap().opaque(), &values[1]);
    assert!(RecoveryReferencesV1::from_opaque_conversations(&[]).is_err());
    assert!(RecoveryReferencesV1::from_opaque_conversations(&[[0; 16]]).is_err());
    assert!(RecoveryReferencesV1::from_opaque_conversations(&[[2; 16], [1; 16]]).is_err());
    assert!(RecoveryReferencesV1::from_opaque_conversations(&[[1; 16], [1; 16]]).is_err());
}

fn published_hex(value: &str) -> Vec<u8> {
    fn nibble(value: u8) -> u8 {
        match value {
            b'0'..=b'9' => value - b'0',
            b'a'..=b'f' => value - b'a' + 10,
            b'A'..=b'F' => value - b'A' + 10,
            _ => panic!("invalid published hex fixture"),
        }
    }
    assert!(value.len().is_multiple_of(2) && value.len() <= 2 * 65_537);
    let (pairs, remainder) = value.as_bytes().as_chunks::<2>();
    assert_eq!(remainder, []);
    pairs
        .iter()
        .map(|pair| (nibble(pair[0]) << 4) | nibble(pair[1]))
        .collect()
}

#[test]
fn complete_published_response_control_and_hello_corpus_is_consumed() {
    let corpus = include_str!("../../../docs/schemas/secure-client-response-v1/vectors.v1.txt");
    assert_eq!(corpus.len(), 337_330);
    let mut positive = 0;
    let mut negative = 0;
    let mut boundary_positive = 0;
    let mut boundary_negative = 0;
    let mut response_kinds = [false; 10];
    let mut view_kinds = [false; 32];
    let mut control_kinds = [false; 5];
    let mut hello_pairs = [[false; 2]; 2];
    for line in corpus
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let mut parts = line.split('|');
        let disposition = parts.next().unwrap();
        let label = parts.next().unwrap();
        assert!(!label.is_empty(), "missing fixed fixture label");
        let bytes = published_hex(parts.next().unwrap());
        assert!(parts.next().is_none(), "unexpected fixture field");
        // Trying separate decoders is only a fixed corpus classifier, not a
        // runtime downgrade/fallback or application admission mechanism.
        let response = decode_canonical_response_v1(&bytes, ResponseDecodeLimitsV1::default());
        let control = decode_canonical_control_v1(&bytes, MAX_CONTROL_BYTES_V1);
        let hello = decode_canonical_protocol_hello_v1(&bytes, MAX_CONTROL_BYTES_V1);
        match disposition {
            "ok" => {
                positive += 1;
                boundary_positive += usize::from(bytes.len() == 65_536);
                match (response, control, hello) {
                    (Ok(value), Err(_), Err(_)) => {
                        same(&encode_response(&value), &bytes);
                        response_kinds[usize::from(value.record().kind().number()) - 1] = true;
                        if let UntrustedResponseV1::ViewDelivery { payload, .. } = value.record() {
                            view_kinds[usize::from(payload.kind().number()) - 1] = true;
                        }
                    }
                    (Err(_), Ok(value), Err(_)) => {
                        same(&encode_control(&value), &bytes);
                        control_kinds[usize::from(value.control().kind().number()) - 1] = true;
                    }
                    (Err(_), Err(_), Ok(value)) => {
                        same(&encode_hello(&value), &bytes);
                        hello_pairs[usize::from(value.role().number()) - 1]
                            [usize::from(value.lane().number()) - 1] = true;
                    }
                    _ => panic!("positive published fixture lacked exactly one decoder"),
                }
            }
            "bad" => {
                negative += 1;
                boundary_negative += usize::from(bytes.len() == 65_537);
                assert!(
                    response.is_err() && control.is_err() && hello.is_err(),
                    "negative published fixture accepted: {label}"
                );
            }
            _ => panic!("unknown fixed fixture disposition"),
        }
    }
    assert_eq!((positive, negative), (107, 102));
    assert_eq!((boundary_positive, boundary_negative), (1, 1));
    assert!(response_kinds.into_iter().all(|seen| seen));
    assert!(view_kinds.into_iter().all(|seen| seen));
    assert!(control_kinds.into_iter().all(|seen| seen));
    assert!(hello_pairs.into_iter().flatten().all(|seen| seen));
}

#[test]
fn bounded_single_bit_changes_never_normalize_or_cross_accept_domains() {
    let corpus = include_str!("../../../docs/schemas/secure-client-response-v1/vectors.v1.txt");
    let mut fixtures = 0;
    for line in corpus.lines().filter(|line| line.starts_with("ok|")) {
        let bytes = published_hex(line.split('|').nth(2).unwrap());
        if bytes.len() > 512 {
            continue;
        }
        fixtures += 1;
        for position in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[position] ^= 1 << bit;
                let mut accepted = 0;
                if let Ok(value) =
                    decode_canonical_response_v1(&changed, ResponseDecodeLimitsV1::default())
                {
                    same(&encode_response(&value), &changed);
                    accepted += 1;
                }
                if let Ok(value) = decode_canonical_control_v1(&changed, 1024) {
                    same(&encode_control(&value), &changed);
                    accepted += 1;
                }
                if let Ok(value) = decode_canonical_protocol_hello_v1(&changed, 1024) {
                    same(&encode_hello(&value), &changed);
                    accepted += 1;
                }
                assert!(accepted <= 1, "syntax domains must remain disjoint");
            }
        }
    }
    assert_eq!(fixtures, 104);
}

#[test]
fn conversation_pages_borrow_literal_identities_and_honor_lower_item_limits() {
    let refs: Vec<[u8; 16]> = (1..=33).map(|n| [n; 16]).collect();
    let peers: Vec<[u8; 32]> = (0..33).map(|n| [n; 32]).collect();
    let all: Vec<_> = (0..33)
        .map(|index| ConversationEntryV1 {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &refs[index])
                .unwrap(),
            ordinal: u8::try_from(index + 1).unwrap(),
            peer_identity: &peers[index],
        })
        .collect();
    assert!(ConversationEntriesV1::new(&all).is_err());
    for count in [0, 1, 32] {
        for continued in [false, true] {
            let entries = ConversationEntriesV1::new(&all[..count]).unwrap();
            assert_eq!(entries.len(), count);
            assert_eq!(entries.is_empty(), count == 0);
            assert!(entries.get(count).is_none());
            assert!(entries.get(usize::MAX).is_none());
            let encoded = encode_response(&delivery(UntrustedViewV1::ConversationList {
                entries,
                cursor: continued.then(|| reference(ReferenceKindV1::Cursor)),
            }));
            let decoded = decode_canonical_response_v1(
                &encoded,
                ResponseDecodeLimitsV1::new(encoded.len(), 1, count.max(1)).unwrap(),
            )
            .unwrap();
            let UntrustedResponseV1::ViewDelivery {
                payload: UntrustedViewV1::ConversationList { entries, cursor },
                ..
            } = decoded.record()
            else {
                panic!("wrong view family");
            };
            assert_eq!(cursor.is_some(), continued);
            assert_eq!(entries.len(), count);
            assert!(entries.get(count).is_none());
            assert!(entries.get(usize::MAX).is_none());
            for (index, expected_peer) in peers.iter().enumerate().take(count) {
                let entry = entries.get(index).unwrap();
                same(entry.peer_identity, expected_peer);
                same(entry.conversation.opaque(), &refs[index]);
                let start = encoded.as_ptr() as usize;
                let address = entry.peer_identity.as_ptr() as usize;
                assert!(address >= start && address + 32 <= start + encoded.len());
            }
            same(&encode_response(&decoded), &encoded);
            assert!(
                decode_canonical_response_v1(
                    &encoded,
                    ResponseDecodeLimitsV1::new(encoded.len() - 1, 1, 64).unwrap(),
                )
                .is_err()
            );
            if count > 1 {
                assert!(
                    decode_canonical_response_v1(
                        &encoded,
                        ResponseDecodeLimitsV1::new(encoded.len(), 1, count - 1).unwrap(),
                    )
                    .is_err()
                );
            }
        }
    }
}

#[test]
fn conversation_page_constructors_refuse_duplicates_order_and_cursor_aliases() {
    for (first, second, duplicate_ref, duplicate_peer) in [
        (0, 2, false, false),
        (1, 33, false, false),
        (1, 1, false, false),
        (2, 1, false, false),
        (1, 2, true, false),
        (1, 2, false, true),
    ] {
        let entries = [
            ConversationEntryV1 {
                conversation: reference(ReferenceKindV1::Conversation),
                ordinal: first,
                peer_identity: &DISPLAYED,
            },
            ConversationEntryV1 {
                conversation: UntrustedReferenceV1::new(
                    ReferenceKindV1::Conversation,
                    if duplicate_ref { &TOKEN } else { &OTHER },
                )
                .unwrap(),
                ordinal: second,
                peer_identity: if duplicate_peer {
                    &DISPLAYED
                } else {
                    &[0xe5; 32]
                },
            },
        ];
        assert!(ConversationEntriesV1::new(&entries).is_err());
    }
    for number in 1..=14 {
        if number == 3 {
            continue;
        }
        let entries = [ConversationEntryV1 {
            conversation: reference(ReferenceKindV1::try_from(number).unwrap()),
            ordinal: 1,
            peer_identity: &DISPLAYED,
        }];
        assert!(ConversationEntriesV1::new(&entries).is_err());
    }
    let fixture = Fixture::new();
    for token in [&TOKEN, &OTHER] {
        reject_payload(UntrustedViewV1::ConversationList {
            entries: ConversationEntriesV1::new(&fixture.catalogue).unwrap(),
            cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, token).unwrap()),
        });
    }
    for number in 1..=14 {
        if number == 4 {
            continue;
        }
        reject_payload(UntrustedViewV1::ConversationList {
            entries: ConversationEntriesV1::new(&[]).unwrap(),
            cursor: Some(reference(ReferenceKindV1::try_from(number).unwrap())),
        });
    }
    assert_eq!(
        format!("{:?}", fixture.catalogue[0]),
        "ConversationEntryV1([redacted])"
    );
    assert_eq!(
        format!(
            "{:?}",
            ConversationEntriesV1::new(&fixture.catalogue).unwrap()
        ),
        "ConversationEntriesV1([redacted])"
    );
}

#[test]
fn conversation_list_wire_keeps_exact_shapes_and_omitted_cursor_semantics() {
    let good_entry = vec![(0, typed(3)), (1, uint(1)), (2, blob(&DISPLAYED))];
    for fields in [
        good_entry[..2].to_vec(),
        vec![(0, typed(3)), (0, uint(1)), (2, blob(&DISPLAYED))],
        vec![(1, uint(1)), (0, typed(3)), (2, blob(&DISPLAYED))],
        vec![
            (0, typed(3)),
            (1, uint(1)),
            (2, text("not a byte identity")),
        ],
        vec![
            (0, typed(3)),
            (1, uint(1)),
            (2, blob(&DISPLAYED)),
            (3, uint(1)),
        ],
    ] {
        refused_wire(&delivery_projection(
            26,
            map(&[(0, array(&[map(&fields)]))]),
        ));
    }
    for cursor in [
        vec![0xf6],
        blob(&[]),
        typed_with(4, &[0; 16]),
        typed(3),
        typed(4),
    ] {
        refused_wire(&delivery_projection(
            26,
            map(&[(0, array(&[map(&good_entry)])), (1, cursor)]),
        ));
    }
    for length in [0, 31, 33] {
        refused_wire(&delivery_projection(
            26,
            map(&[(
                0,
                array(&[map(&[
                    (0, typed(3)),
                    (1, uint(1)),
                    (2, blob(&vec![0; length])),
                ])]),
            )]),
        ));
    }
    let good = delivery_projection(
        26,
        map(&[(0, array(&[map(&good_entry)])), (1, typed_with(4, &OTHER))]),
    );
    for end in 0..good.len() {
        refused_wire(&good[..end]);
    }
    assert!(decode_canonical_response_v1(&good, ResponseDecodeLimitsV1::default()).is_ok());
}
