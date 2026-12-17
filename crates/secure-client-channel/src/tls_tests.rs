//! In-memory TLS evidence with public test keys, not broker/process admission.

use super::{fixtures::*, *};
use std::format;

const ATTACHMENT: [u8; 16] = [0x71; 16];
const LANES: [TlsLaneV1; 2] = [TlsLaneV1::Control, TlsLaneV1::Data];
const MAX_ROUNDS: usize = 128;

// RUSTSEC-2026-0285: an EncryptedExtensions handshake must not be accepted in
// the same plaintext TLS record as ServerHello. Construct the hostile record
// independently from the genuine fixture server's first flight. No traffic key,
// signature bypass or arbitrary server state is needed to test this boundary.
#[test]
fn plaintext_server_hello_cannot_smuggle_encrypted_extensions_in_either_lane() {
    for lane in LANES {
        for fragment in [1, MAX_TLS_CHUNK] {
            let (mut gui, mut core) = new_pair();
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            let mut flight = [0; MAX_TLS_CHUNK];
            let written = core.drain_tls(lane, &mut flight).unwrap();
            assert!(written > 9);
            assert_eq!(flight[0], 22); // TLS Handshake record.
            assert_eq!(flight[5], 2); // ServerHello.
            let length = usize::from(u16::from_be_bytes([flight[3], flight[4]]));
            assert!(length + 5 <= written);
            let mut record = flight[..length + 5].to_vec();

            // Syntactically valid TLS 1.3 EncryptedExtensions with this exact
            // lane's negotiated ALPN. Refusal must be the encryption-level edge,
            // not a malformed extension, missing ALPN or oversized input.
            let alpn = lane.alpn();
            let body_length = u8::try_from(alpn.len() + 9).unwrap();
            record.extend_from_slice(&[
                8,
                0,
                0,
                body_length, // EncryptedExtensions and u24 body length.
                0,
                body_length - 2, // Extensions vector length.
                0,
                16,
                0,
                body_length - 6, // ALPN type and extension length.
                0,
                body_length - 8,
                body_length - 9, // Protocol list/name lengths.
            ]);
            record.extend_from_slice(alpn);
            let length = u16::try_from(record.len() - 5).unwrap();
            record[3..5].copy_from_slice(&length.to_be_bytes());
            assert!(record.len() < MAX_TLS_CHUNK);
            let mut rejected = false;
            for chunk in record.chunks(fragment) {
                if let Ok(used) = gui.ingest_tls(lane, chunk) {
                    assert_eq!(used, chunk.len());
                } else {
                    rejected = true;
                    break;
                }
            }
            assert!(
                rejected,
                "plaintext handshake crossed the key-change boundary"
            );
            assert!(gui.is_closed());
            assert!(!gui.is_paired());
            for lane in LANES {
                assert!(gui.take_application(lane).is_err());
            }
        }
    }
}

#[cfg(feature = "tls-display-pair-v2-evidence")]
mod display_v2 {
    use super::*;

    const GRANT: [u8; 32] = [0x82; 32];
    const TRANSCRIPT: [u8; 32] = [0x93; 32];
    const DOMAIN: &[u8] = b"org.wobbegong.secure-client.display-tls-pair.v2";

    fn pair() -> (DisplayTlsPairV2, DisplayTlsPairV2) {
        (
            DisplayTlsPairV2::gui(
                material(GUI_DER, 51, CA_DER, CORE_DER),
                ATTACHMENT,
                GRANT,
                TRANSCRIPT,
            )
            .unwrap(),
            DisplayTlsPairV2::core(
                material(CORE_DER, 34, CA_DER, GUI_DER),
                ATTACHMENT,
                GRANT,
                TRANSCRIPT,
            )
            .unwrap(),
        )
    }

    fn transfer_display(
        sender: &mut DisplayTlsPairV2,
        receiver: &mut DisplayTlsPairV2,
        lane: TlsLaneV1,
        fragment: usize,
    ) -> Result<usize, TlsChannelErrorV1> {
        assert!((1..=4096).contains(&fragment));
        let mut scratch = [0; 4096];
        let mut total = 0;
        for _ in 0..MAX_ROUNDS {
            let count = sender.drain_tls(lane, &mut scratch)?;
            if count == 0 {
                return Ok(total);
            }
            total += count;
            assert!(total <= 2 * lane.tls_output_limit());
            for chunk in scratch[..count].chunks(fragment) {
                let mut position = 0;
                for _ in 0..=chunk.len() {
                    if position == chunk.len() {
                        break;
                    }
                    let used = receiver.ingest_tls(lane, &chunk[position..])?;
                    assert!(used > 0 && used <= chunk.len() - position);
                    position += used;
                }
                assert_eq!(position, chunk.len());
            }
        }
        panic!("bounded v2 transport did not drain");
    }

    fn pump_display(
        gui: &mut DisplayTlsPairV2,
        core: &mut DisplayTlsPairV2,
        fragment: usize,
    ) -> Result<(), TlsChannelErrorV1> {
        for _ in 0..MAX_ROUNDS {
            let mut progress = 0;
            for lane in LANES {
                progress += transfer_display(gui, core, lane, fragment)?;
                progress += transfer_display(core, gui, lane, fragment)?;
            }
            if progress == 0 {
                assert!(gui.is_paired() && core.is_paired());
                return Ok(());
            }
        }
        panic!("bounded v2 transport did not pair");
    }

    fn authenticated() -> (DisplayTlsPairV2, DisplayTlsPairV2) {
        let (mut gui, mut core) = pair();
        // Genuine pinned handshakes, bypassing only application pairing to let
        // a hostile peer send arbitrary first frames. No success flags are set.
        for _ in 0..MAX_ROUNDS {
            for lane in LANES {
                let client = gui.inner.state.as_mut().unwrap().lane(lane);
                let server = core.inner.state.as_mut().unwrap().lane(lane);
                transfer_tls_only(client, server).unwrap();
                transfer_tls_only(server, client).unwrap();
                client.check_tls().unwrap();
                server.check_tls().unwrap();
            }
            if [&gui, &core].iter().all(|peer| {
                let state = peer.inner.state.as_ref().unwrap();
                state.control.tls_authenticated && state.data.tls_authenticated
            }) {
                for peer in [&gui, &core] {
                    assert!(!peer.is_paired());
                    assert!(
                        peer.inner
                            .state
                            .as_ref()
                            .unwrap()
                            .expected_binding
                            .is_none()
                    );
                }
                return (gui, core);
            }
        }
        panic!("bounded v2 handshake did not authenticate");
    }

    fn independent_binding(peer: &DisplayTlsPairV2, role: u8) -> Vec<u8> {
        // Independent literal record and context construction, direct Rustls
        // exporter calls, not the implementation's record/context helpers.
        let mut context = ATTACHMENT.to_vec();
        context.extend_from_slice(&GRANT);
        context.extend_from_slice(&TRANSCRIPT);
        let state = peer.inner.state.as_ref().unwrap();
        let data = state
            .data
            .connection
            .export_keying_material(
                [0u8; 32],
                b"EXPORTER-Wobbegong-client-display-data-v2",
                Some(&context),
            )
            .unwrap();
        let mut paired_context = data.to_vec();
        paired_context.extend_from_slice(&context);
        paired_context.push(role);
        let bound = state
            .control
            .connection
            .export_keying_material(
                [0u8; 32],
                b"EXPORTER-Wobbegong-client-display-pair-v2",
                Some(&paired_context),
            )
            .unwrap();
        let mut record = DOMAIN.to_vec();
        record.push(1);
        record.extend_from_slice(&context);
        record.push(role);
        record.extend_from_slice(&bound);
        record
    }

    fn hostile_binding(
        gui: &mut DisplayTlsPairV2,
        core: &mut DisplayTlsPairV2,
        lane: TlsLaneV1,
        binding: &[u8],
    ) {
        let mut frame = u32::try_from(binding.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(binding);
        raw_plaintext(&mut gui.inner, lane, &frame);
        assert!(transfer_display(gui, core, lane, 4096).is_err());
        assert!(core.is_closed());
        assert!(!core.is_paired());
        assert!(core.take_application(TlsLaneV1::Control).is_err());
        assert!(core.take_application(TlsLaneV1::Data).is_err());
    }

    #[test]
    fn actual_v2_pair_encrypts_opaque_ready_and_data_with_fragmented_public_io() {
        for fragment in [1, 4096] {
            let (mut gui, mut core) = pair();
            assert!(gui.take_application(TlsLaneV1::Control).unwrap().is_none());
            pump_display(&mut gui, &mut core, fragment).unwrap();
            let mut ready = b"org.wobbegong.client.display-ready.v2".to_vec();
            ready.push(1);
            ready.extend_from_slice(&ATTACHMENT);
            ready.extend_from_slice(&GRANT);
            ready.extend_from_slice(&TRANSCRIPT);
            assert_eq!(ready.len(), 118);
            assert_eq!(
                gui.queue_application(TlsLaneV1::Control, &ready).unwrap(),
                TlsQueueResultV1::Queued
            );
            let mut wire = [0; 4096];
            let count = gui.drain_tls(TlsLaneV1::Control, &mut wire).unwrap();
            assert!(count > 0);
            assert!(
                !wire[..count]
                    .windows(ready.len())
                    .any(|window| window == ready)
            );
            for bytes in wire[..count].chunks(fragment) {
                assert_eq!(
                    core.ingest_tls(TlsLaneV1::Control, bytes).unwrap(),
                    bytes.len()
                );
            }
            same(
                core.take_application(TlsLaneV1::Control)
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                &ready,
            );
            assert!(core.take_application(TlsLaneV1::Control).unwrap().is_none());
            let payload = vec![0x44; 65536];
            assert_eq!(
                core.queue_application(TlsLaneV1::Data, &payload).unwrap(),
                TlsQueueResultV1::Queued
            );
            pump_display(&mut gui, &mut core, fragment).unwrap();
            same(
                gui.take_application(TlsLaneV1::Data)
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                &payload,
            );
        }
    }

    #[test]
    fn exact_alpns_tls_policy_and_independent_exporter_layout_match() {
        let (gui, core) = authenticated();
        assert_eq!(DOMAIN.len() + 114, 161);
        for peer in [&gui, &core] {
            let state = peer.inner.state.as_ref().unwrap();
            for (lane, alpn) in [
                (
                    &state.control,
                    b"wobbegong-client-display-control-evidence/2".as_slice(),
                ),
                (
                    &state.data,
                    b"wobbegong-client-display-data-evidence/2".as_slice(),
                ),
            ] {
                assert_eq!(lane.connection.alpn_protocol(), Some(alpn));
                assert_eq!(
                    lane.connection.protocol_version(),
                    Some(ProtocolVersion::TLSv1_3)
                );
                assert_eq!(lane.connection.handshake_kind(), Some(HandshakeKind::Full));
                assert_eq!(
                    lane.connection.negotiated_cipher_suite(),
                    Some(ring::cipher_suite::TLS13_AES_256_GCM_SHA384)
                );
            }
            for (role, byte) in [(Role::Core, 1), (Role::Gui, 2)] {
                let expected = independent_binding(peer, byte);
                let actual = state.binding(role).unwrap();
                same(&actual, &expected);
                assert_eq!(actual.len(), actual.capacity());
                assert!(actual.len() < MAX_PAIR_BINDING_BYTES);
                same(&expected, &independent_binding(&core, byte));
            }
        }
        assert!(
            independent_binding(&gui, 1) != independent_binding(&gui, 2),
            "role binding collision"
        );
    }

    #[test]
    fn every_attachment_grant_and_transcript_byte_is_bound_by_real_tls_pairing() {
        for index in 0..80 {
            let (mut gui, _) = pair();
            let mut attachment = ATTACHMENT;
            let mut grant = GRANT;
            let mut transcript = TRANSCRIPT;
            match index {
                0..16 => attachment[index] ^= 1,
                16..48 => grant[index - 16] ^= 1,
                _ => transcript[index - 48] ^= 1,
            }
            let mut core = DisplayTlsPairV2::core(
                material(CORE_DER, 34, CA_DER, GUI_DER),
                attachment,
                grant,
                transcript,
            )
            .unwrap();
            assert!(pump_display(&mut gui, &mut core, 4096).is_err());
            assert!(gui.is_closed() || core.is_closed());
            assert!(!gui.is_paired() && !core.is_paired());
        }
    }

    #[test]
    fn mixed_v1_v2_is_rejected_in_both_roles_and_on_each_lane() {
        for gui_is_v2 in [false, true] {
            for lane in LANES {
                let (v2_gui, v2_core) = pair();
                let (v1_gui, v1_core) = new_pair();
                let (mut gui, mut core) = if gui_is_v2 {
                    (v2_gui.inner, v1_core)
                } else {
                    (v1_gui, v2_core.inner)
                };
                // Both directions reuse identical pinned test identities and
                // attachment; only the explicitly selected profiles differ.
                assert!(transfer(&mut gui, &mut core, lane, lane, 4096).is_err());
                assert!(core.is_closed());
                assert!(!gui.is_paired() && !core.is_paired());
            }
        }
    }

    #[test]
    fn swapped_lanes_and_pinned_leaf_substitution_refuse() {
        for (send, receive) in [
            (TlsLaneV1::Control, TlsLaneV1::Data),
            (TlsLaneV1::Data, TlsLaneV1::Control),
        ] {
            let (mut gui, mut core) = pair();
            assert!(transfer(&mut gui.inner, &mut core.inner, send, receive, 4096).is_err());
            assert!(core.is_closed());
        }
        let (_, mut core) = pair();
        let mut gui = DisplayTlsPairV2::gui(
            material(GUI_DER, 51, CA_DER, CA_DER),
            ATTACHMENT,
            GRANT,
            TRANSCRIPT,
        )
        .unwrap();
        assert!(pump_display(&mut gui, &mut core, 4096).is_err());
        assert!(gui.is_closed());
    }

    #[test]
    fn every_binding_byte_change_prefix_truncation_and_trailing_byte_refuse() {
        let length = DOMAIN.len() + 114;
        for index in 0..length {
            let (mut gui, mut core) = authenticated();
            let mut expected = independent_binding(&gui, 2);
            expected[index] ^= 1;
            hostile_binding(&mut gui, &mut core, TlsLaneV1::Control, &expected);
        }
        for length in 0..=length {
            let (mut gui, mut core) = authenticated();
            let mut expected = independent_binding(&gui, 2);
            if length == expected.len() {
                expected.push(0);
            } else {
                expected.truncate(length);
            }
            hostile_binding(&mut gui, &mut core, TlsLaneV1::Data, &expected);
        }
    }

    #[test]
    fn reflected_legacy_and_old_session_bindings_fail_inside_fresh_tls() {
        let (old_gui, _) = authenticated();
        let old = independent_binding(&old_gui, 2);
        for lane in LANES {
            for kind in 0..3 {
                let (mut gui, mut core) = authenticated();
                let wrong = match kind {
                    0 => independent_binding(&gui, 1),
                    1 => encode_pair_binding(ATTACHMENT, Role::Gui, &[0x33; 32])
                        .unwrap()
                        .to_vec(),
                    _ => old.clone(),
                };
                assert!(
                    wrong != independent_binding(&gui, 2),
                    "hostile binding fixture collision"
                );
                hostile_binding(&mut gui, &mut core, lane, &wrong);
            }
        }
    }

    #[test]
    fn second_lane_binding_is_required_and_failure_fences_the_first() {
        let (mut gui, mut core) = authenticated();
        let valid = independent_binding(&gui, 2);
        let mut frame = u32::try_from(valid.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&valid);
        frame.extend_from_slice(&[0, 0, 0, 1, 0x55]);
        raw_plaintext(&mut gui.inner, TlsLaneV1::Control, &frame);
        // Transport the hostile control bytes without running the GUI's pairing
        // driver: it would also queue a valid data binding ahead of our later
        // malformed data binding and make that packet an application record.
        transfer_tls_only(
            gui.inner.state.as_mut().unwrap().lane(TlsLaneV1::Control),
            core.inner.state.as_mut().unwrap().lane(TlsLaneV1::Control),
        )
        .unwrap();
        assert!(core.take_application(TlsLaneV1::Control).unwrap().is_none());
        assert!(!core.is_paired());
        assert!(core.inner.state.as_ref().unwrap().control.paired);
        assert!(!core.inner.state.as_ref().unwrap().data.paired);
        assert!(gui.inner.state.as_ref().unwrap().expected_binding.is_none());
        let mut wrong = independent_binding(&gui, 2);
        wrong[0] ^= 1;
        hostile_binding(&mut gui, &mut core, TlsLaneV1::Data, &wrong);
    }

    #[test]
    fn data_backpressure_does_not_block_control_or_change_opaque_record_semantics() {
        let (mut gui, mut core) = pair();
        pump_display(&mut gui, &mut core, 4096).unwrap();
        let payload = vec![0x66; 65536];
        assert_eq!(
            gui.queue_application(TlsLaneV1::Data, &payload).unwrap(),
            TlsQueueResultV1::Queued
        );
        assert_eq!(
            gui.queue_application(TlsLaneV1::Data, &[0x77]).unwrap(),
            TlsQueueResultV1::Backpressure
        );
        pump_display(&mut gui, &mut core, 4096).unwrap();
        // Leave the complete data record held on the core while control moves.
        for _ in 0..2 {
            assert_eq!(
                gui.queue_application(TlsLaneV1::Control, &[0x11; 118])
                    .unwrap(),
                TlsQueueResultV1::Queued
            );
            transfer_display(&mut gui, &mut core, TlsLaneV1::Control, 4096).unwrap();
            same(
                core.take_application(TlsLaneV1::Control)
                    .unwrap()
                    .unwrap()
                    .as_bytes(),
                &[0x11; 118],
            );
        }
        same(
            core.take_application(TlsLaneV1::Data)
                .unwrap()
                .unwrap()
                .as_bytes(),
            &payload,
        );
        // Identical application records intentionally arrived twice; the TLS
        // engine is not the once-only Ready/application acceptor.
    }

    #[test]
    fn fresh_session_lane_splice_and_repeated_ciphertext_refuse() {
        let (mut gui, mut core) = authenticated();
        let (mut other_gui, _other_core) = authenticated();
        // Each data handshake really authenticated; transplant only one peer's
        // completed data session while retaining the original control session.
        core::mem::swap(
            &mut gui.inner.state.as_mut().unwrap().data,
            &mut other_gui.inner.state.as_mut().unwrap().data,
        );
        assert!(pump_display(&mut gui, &mut core, 4096).is_err());
        assert!(gui.is_closed() || core.is_closed());
        for lane in LANES {
            let (mut gui, mut core) = pair();
            pump_display(&mut gui, &mut core, 4096).unwrap();
            assert_eq!(
                gui.queue_application(lane, &[0xa4; 118]).unwrap(),
                TlsQueueResultV1::Queued
            );
            let mut bytes = [0; 4096];
            let count = gui.drain_tls(lane, &mut bytes).unwrap();
            assert!(count > 0);
            assert_eq!(core.ingest_tls(lane, &bytes[..count]).unwrap(), count);
            same(
                core.take_application(lane).unwrap().unwrap().as_bytes(),
                &[0xa4; 118],
            );
            assert!(core.ingest_tls(lane, &bytes[..count]).is_err());
            assert!(core.is_closed());
            assert!(core.take_application(TlsLaneV1::Control).is_err());
            assert!(core.take_application(TlsLaneV1::Data).is_err());
        }
    }

    #[test]
    fn matching_unverified_digest_can_pair_but_wrong_certificate_roles_cannot() {
        // The channel receives a digest, not Offer/Reply bytes. A matching zero
        // context therefore pairs; it is not proof that a transcript was hashed.
        let mut gui = DisplayTlsPairV2::gui(
            material(GUI_DER, 51, CA_DER, CORE_DER),
            ATTACHMENT,
            GRANT,
            [0; 32],
        )
        .unwrap();
        let mut core = DisplayTlsPairV2::core(
            material(CORE_DER, 34, CA_DER, GUI_DER),
            ATTACHMENT,
            GRANT,
            [0; 32],
        )
        .unwrap();
        pump_display(&mut gui, &mut core, 4096).unwrap();
        let mut gui = DisplayTlsPairV2::gui(
            material(CORE_DER, 34, CA_DER, GUI_DER),
            ATTACHMENT,
            GRANT,
            TRANSCRIPT,
        )
        .unwrap();
        let mut core = DisplayTlsPairV2::core(
            material(GUI_DER, 51, CA_DER, CORE_DER),
            ATTACHMENT,
            GRANT,
            TRANSCRIPT,
        )
        .unwrap();
        assert!(pump_display(&mut gui, &mut core, 4096).is_err());
        assert!(gui.is_closed() || core.is_closed());
    }

    #[test]
    fn invalid_admission_close_and_redaction_keep_both_lanes_fenced() {
        for (attachment, grant) in [([0; 16], GRANT), (ATTACHMENT, [0; 32])] {
            assert!(
                DisplayTlsPairV2::gui(
                    material(GUI_DER, 51, CA_DER, CORE_DER),
                    attachment,
                    grant,
                    TRANSCRIPT
                )
                .is_err()
            );
            assert!(
                DisplayTlsPairV2::core(
                    material(CORE_DER, 34, CA_DER, GUI_DER),
                    attachment,
                    grant,
                    TRANSCRIPT
                )
                .is_err()
            );
        }
        let (mut gui, _) = pair();
        assert_eq!(format!("{gui:?}"), "DisplayTlsPairV2([redacted])");
        assert!(gui.queue_application(TlsLaneV1::Control, &[1]).is_err());
        assert!(gui.is_closed());
        for lane in LANES {
            for length in [0, lane.maximum() + 1] {
                let (mut gui, mut core) = pair();
                pump_display(&mut gui, &mut core, 4096).unwrap();
                assert!(gui.queue_application(lane, &vec![1; length]).is_err());
                assert!(gui.is_closed());
            }
        }
        let (mut gui, _) = pair();
        gui.close();
        gui.close();
        assert!(!gui.is_paired() && gui.is_closed());
        for lane in LANES {
            assert!(gui.ingest_tls(lane, &[]).is_err());
            assert!(gui.drain_tls(lane, &mut [0; 4096]).is_err());
            assert!(gui.queue_application(lane, &[1]).is_err());
            assert!(gui.take_application(lane).is_err());
        }
        const { assert!(!crate::SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED) };
        const { assert!(!crate::SECURE_CLIENT_ISSUER_RUNTIME_ENABLED) };
    }
}

fn same(actual: &[u8], expected: &[u8]) {
    assert!(actual.eq(expected), "opaque fixture bytes changed");
}

fn material(certificate: &[u8], seed: u8, root: &[u8], peer: &[u8]) -> TlsPeerMaterialV1 {
    TlsPeerMaterialV1::new(certificate, &public_test_pkcs8(seed), root, peer).unwrap()
}

fn new_pair() -> (SecureClientTlsPairV1, SecureClientTlsPairV1) {
    (
        SecureClientTlsPairV1::gui(material(GUI_DER, 51, CA_DER, CORE_DER), ATTACHMENT).unwrap(),
        SecureClientTlsPairV1::core(material(CORE_DER, 34, CA_DER, GUI_DER), ATTACHMENT).unwrap(),
    )
}

fn transfer(
    sender: &mut SecureClientTlsPairV1,
    receiver: &mut SecureClientTlsPairV1,
    send_lane: TlsLaneV1,
    receive_lane: TlsLaneV1,
    fragment: usize,
) -> Result<usize, TlsChannelErrorV1> {
    assert!((1..=MAX_TLS_CHUNK).contains(&fragment));
    let mut output = [0; MAX_TLS_CHUNK];
    let mut total = 0;
    for _ in 0..MAX_ROUNDS {
        let count = sender.drain_tls(send_lane, &mut output)?;
        if count == 0 {
            return Ok(total);
        }
        total += count;
        assert!(total <= 2 * TlsLaneV1::Data.tls_output_limit());
        for part in output[..count].chunks(fragment) {
            let mut position = 0;
            while position < part.len() {
                let used = receiver.ingest_tls(receive_lane, &part[position..])?;
                // This helper only transports one application record at a time.
                assert!(
                    used > 0 && used <= part.len() - position,
                    "unexpected fixture backpressure"
                );
                position += used;
            }
        }
    }
    panic!("bounded TLS transfer did not drain");
}

fn pump(
    gui: &mut SecureClientTlsPairV1,
    core: &mut SecureClientTlsPairV1,
    fragment: usize,
) -> Result<(), TlsChannelErrorV1> {
    for _ in 0..MAX_ROUNDS {
        let mut progress = 0;
        for lane in LANES {
            progress += transfer(gui, core, lane, lane, fragment)?;
            progress += transfer(core, gui, lane, lane, fragment)?;
        }
        if progress == 0 {
            assert!(
                gui.is_paired() && core.is_paired(),
                "TLS fixture stalled before pairing"
            );
            return Ok(());
        }
    }
    panic!("bounded TLS fixture did not pair");
}

fn paired() -> (SecureClientTlsPairV1, SecureClientTlsPairV1) {
    let (mut gui, mut core) = new_pair();
    pump(&mut gui, &mut core, MAX_TLS_CHUNK).unwrap();
    (gui, core)
}

fn take_exact(pair: &mut SecureClientTlsPairV1, lane: TlsLaneV1, expected: &[u8]) {
    let record = pair
        .take_application(lane)
        .unwrap()
        .expect("missing fixture application");
    same(record.as_bytes(), expected);
    assert!(pair.take_application(lane).unwrap().is_none());
}

fn drain_all(pair: &mut SecureClientTlsPairV1, lane: TlsLaneV1) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut output = [0; MAX_TLS_CHUNK];
    for _ in 0..MAX_ROUNDS {
        let count = pair.drain_tls(lane, &mut output).unwrap();
        if count == 0 {
            return bytes;
        }
        bytes.extend_from_slice(&output[..count]);
        assert!(bytes.len() <= lane.tls_output_limit());
    }
    panic!("bounded ciphertext drain did not finish");
}

fn feed_all(
    pair: &mut SecureClientTlsPairV1,
    lane: TlsLaneV1,
    bytes: &[u8],
) -> Result<(), TlsChannelErrorV1> {
    for part in bytes.chunks(MAX_TLS_CHUNK) {
        let mut position = 0;
        while position < part.len() {
            let used = pair.ingest_tls(lane, &part[position..])?;
            assert!(
                used > 0 && used <= part.len() - position,
                "unexpected fixture backpressure"
            );
            position += used;
        }
    }
    Ok(())
}

fn raw_plaintext(pair: &mut SecureClientTlsPairV1, lane: TlsLaneV1, bytes: &[u8]) {
    // Test-only hostile peer plaintext, still protected by the genuine TLS
    // session. This bypasses local framing admission, never receiver admission.
    pair.state
        .as_mut()
        .unwrap()
        .lane(lane)
        .connection
        .writer()
        .write_all(bytes)
        .unwrap();
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
impl SecureClientTlsPairV1 {
    // Unit-test-only hostile peer framing; real TLS protects the fixture bytes.
    pub(crate) fn test_fixture_raw_plaintext(&mut self, lane: TlsLaneV1, bytes: &[u8]) {
        raw_plaintext(self, lane, bytes);
    }
}

fn transfer_tls_only(sender: &mut Lane, receiver: &mut Lane) -> Result<usize, TlsChannelErrorV1> {
    let mut output = [0; MAX_TLS_CHUNK];
    let mut total = 0;
    for _ in 0..MAX_ROUNDS {
        let count = sender
            .connection
            .write_tls(&mut Cursor::new(&mut output[..]))
            .map_err(|_| TlsChannelErrorV1)?;
        if count == 0 {
            return Ok(total);
        }
        total += count;
        assert!(total <= MAX_HANDSHAKE_DIRECTION_BYTES);
        let mut position = 0;
        while position < count {
            let used = receiver
                .connection
                .read_tls(&mut Cursor::new(&output[position..count]))
                .map_err(|_| TlsChannelErrorV1)?;
            assert!(used > 0 && used <= count - position);
            let status = receiver
                .connection
                .process_new_packets()
                .map_err(|_| TlsChannelErrorV1)?;
            assert!(!status.peer_has_closed());
            position += used;
        }
    }
    panic!("bounded unpaired TLS fixture did not drain");
}

fn tls_authenticated_without_bindings() -> (SecureClientTlsPairV1, SecureClientTlsPairV1) {
    // Complete genuine TLS without invoking PairState::drive, allowing a test
    // peer to emit a deliberately malformed *first* inner record. This helper
    // creates no paired flags or synthetic successful authentication result.
    let (mut gui, mut core) = new_pair();
    for _ in 0..MAX_ROUNDS {
        for lane in LANES {
            let gui_lane = gui.state.as_mut().unwrap().lane(lane);
            let core_lane = core.state.as_mut().unwrap().lane(lane);
            transfer_tls_only(gui_lane, core_lane).unwrap();
            transfer_tls_only(core_lane, gui_lane).unwrap();
            gui_lane.check_tls().unwrap();
            core_lane.check_tls().unwrap();
        }
        let authenticated = [&gui, &core].iter().all(|pair| {
            let state = pair.state.as_ref().unwrap();
            state.control.tls_authenticated && state.data.tls_authenticated
        });
        if authenticated {
            assert!(!gui.is_paired() && !core.is_paired());
            assert!(gui.state.as_ref().unwrap().expected_binding.is_none());
            assert!(core.state.as_ref().unwrap().expected_binding.is_none());
            return (gui, core);
        }
    }
    panic!("bounded raw TLS fixture did not authenticate");
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
#[test]
fn readiness_observation_does_not_generate_pending_bindings() {
    let (_gui, mut core) = tls_authenticated_without_bindings();
    for _ in 0..4 {
        for lane in LANES {
            let before = core.state.as_ref().unwrap();
            assert!(before.control.tls_authenticated && before.data.tls_authenticated);
            assert!(before.expected_binding.is_none());
            let readiness = core.owner_readiness(lane).unwrap();
            assert!(!readiness.wants_write && !readiness.held_application);
            assert!(core.state.as_ref().unwrap().expected_binding.is_none());
        }
    }
    // The fixture really is capable of generating bindings; only explicit
    // active progress is allowed to do so.
    assert!(
        core.owner_progress(TlsLaneV1::Control)
            .unwrap()
            .output_bytes
            > 0
    );
    assert!(core.state.as_ref().unwrap().expected_binding.is_some());
    assert!(core.owner_readiness(TlsLaneV1::Data).unwrap().wants_write);
    core.close();
    assert!(core.owner_readiness(TlsLaneV1::Control).is_err());
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
#[test]
fn readiness_observation_does_not_parse_buffered_plaintext() {
    for lane in LANES {
        for partial in [true, false] {
            let (mut gui, mut core) = paired();
            let bytes: &[u8] = if partial {
                &[0, 0]
            } else {
                &[0, 0, 0, 2, 0x61, 0x62]
            };
            raw_plaintext(&mut gui, lane, bytes);
            // Genuine TLS decryption, deliberately no application framing.
            transfer_tls_only(
                gui.state.as_mut().unwrap().lane(lane),
                core.state.as_mut().unwrap().lane(lane),
            )
            .unwrap();
            for _ in 0..4 {
                let readiness = core.owner_readiness(lane).unwrap();
                assert!(!readiness.held_application && !readiness.wants_write);
                let selected = core.state.as_mut().unwrap().lane(lane);
                assert_eq!(selected.frame.prefix_used, 0);
                assert!(selected.frame.body.is_empty());
                assert!(selected.frame.expected.is_none());
                assert!(selected.application.is_none());
            }
            let progress = core.owner_progress(lane).unwrap();
            assert!(progress.retained_input);
            if partial {
                assert!(!progress.held_application);
                assert_eq!(core.state.as_mut().unwrap().lane(lane).frame.prefix_used, 2);
            } else {
                assert!(progress.held_application);
                take_exact(&mut core, lane, &[0x61, 0x62]);
            }
        }
    }
}

fn assert_binding_refuses(lane: TlsLaneV1, mutate: impl FnOnce(&mut Vec<u8>)) {
    let (mut gui, mut core) = tls_authenticated_without_bindings();
    let original = gui.state.as_ref().unwrap().binding(Role::Gui).unwrap();
    let expected = core.state.as_ref().unwrap().binding(Role::Gui).unwrap();
    same(&original, &expected);
    let mut malformed = original.to_vec();
    mutate(&mut malformed);
    assert!(
        !malformed.eq(&*original),
        "mutation did not change the fixture"
    );
    raw_plaintext(
        &mut gui,
        lane,
        &u32::try_from(malformed.len()).unwrap().to_be_bytes(),
    );
    raw_plaintext(&mut gui, lane, &malformed);
    assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
    assert!(core.is_closed());
    for selected in LANES {
        assert!(core.take_application(selected).is_err());
    }
}

#[test]
fn binding_encoding_matches_an_independent_97_byte_canonical_vector() {
    const GOLDEN: &str = "a50058246f72672e776f626265676f6e672e7365637572652d636c69656e742e746c732d70616972010102501111111111111111111111111111111103010458202222222222222222222222222222222222222222222222222222222222222222";
    let (pairs, trailing) = GOLDEN.as_bytes().as_chunks::<2>();
    assert_eq!(trailing, []);
    let expected: Vec<u8> = pairs
        .iter()
        .map(|pair| u8::from_str_radix(core::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(expected.len(), 97);
    let core = encode_pair_binding([0x11; 16], Role::Core, &[0x22; 32]).unwrap();
    assert_eq!(core.len(), 97);
    same(&core, &expected);
    let gui = encode_pair_binding([0x11; 16], Role::Gui, &[0x22; 32]).unwrap();
    let mut gui_expected = expected;
    assert_eq!(gui_expected[61], 1);
    gui_expected[61] = 2;
    same(&gui, &gui_expected);
}

#[test]
fn every_binding_byte_is_checked_against_actual_session_exporters() {
    for index in 0..97 {
        assert_binding_refuses(TlsLaneV1::Control, |body| body[index] ^= 1);
    }
    assert_binding_refuses(TlsLaneV1::Data, |body| body[96] ^= 1);
}

#[test]
fn noncanonical_trailing_truncated_reordered_duplicate_and_reflected_bindings_refuse() {
    for shape in 0..9 {
        assert_binding_refuses(TlsLaneV1::Control, |body| {
            assert_eq!(body.len(), 97);
            match shape {
                0 => body.push(0),
                1 => {
                    body.pop();
                }
                2 => {
                    body[0] = 0xbf;
                    body.push(0xff);
                }
                3 => body.insert(1, 0x18), // Nonminimal integer map key zero.
                4 => body.insert(41, 0x18), // Nonminimal version integer one.
                5 => {
                    // Duplicate final map key, with an otherwise valid value.
                    let duplicate = body[62..].to_vec();
                    body[0] = 0xa6;
                    body.extend_from_slice(&duplicate);
                }
                6 => {
                    // Reorder intact role and exporter fields.
                    let role = [body[60], body[61]];
                    body.drain(60..62);
                    body.extend_from_slice(&role);
                }
                7 => body[2] = 0x78, // UTF-8 string instead of a byte string.
                8 => body[61] = Role::Core as u8, // Reflection, not peer role.
                _ => unreachable!(),
            }
        });
    }
}

#[test]
fn missing_client_certificate_fails_actual_mutual_tls() {
    let (mut gui, mut core) = new_pair();
    for lane in LANES {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(CA_DER)).unwrap();
        let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![lane.alpn().to_vec()];
        gui.state.as_mut().unwrap().lane(lane).connection = Connection::Client(
            ClientConnection::new(
                Arc::new(config),
                ServerName::try_from(TLS_SERVER_NAME).unwrap(),
            )
            .unwrap(),
        );
    }
    assert!(pump(&mut gui, &mut core, MAX_TLS_CHUNK).is_err());
    assert!(core.is_closed());
    assert!(!gui.is_paired() && !core.is_paired());
}

#[test]
fn inner_length_and_body_fragment_across_separately_encrypted_writes() {
    for lane in LANES {
        let (mut gui, mut core) = paired();
        FRAME_SCRATCH_STARTS.with(|count| count.set(0));
        let body = [0x91, 0x92, 0x93];
        let prefix = 3_u32.to_be_bytes();
        for (index, byte) in prefix.iter().enumerate() {
            raw_plaintext(&mut gui, lane, &[*byte]);
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            if index < 3 {
                assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
            } else {
                // The complete valid prefix permits a body-read attempt,
                // even when the body itself has not arrived yet.
                assert!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get) > 0);
            }
            assert!(core.take_application(lane).unwrap().is_none());
            let reader = &core.state.as_mut().unwrap().lane(lane).frame;
            assert_eq!(reader.prefix_used, index + 1);
            assert!(reader.body.is_empty());
            assert_eq!(reader.expected, if index == 3 { Some(3) } else { None });
        }
        for (index, byte) in body.iter().enumerate() {
            let before = FRAME_SCRATCH_STARTS.with(core::cell::Cell::get);
            raw_plaintext(&mut gui, lane, &[*byte]);
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            assert!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get) > before);
            if index < body.len() - 1 {
                assert!(core.take_application(lane).unwrap().is_none());
                assert_eq!(
                    core.state.as_mut().unwrap().lane(lane).frame.body.len(),
                    index + 1
                );
            }
        }
        let completed = FRAME_SCRATCH_STARTS.with(core::cell::Cell::get);
        take_exact(&mut core, lane, &body);
        assert!(core.take_application(lane).unwrap().is_none());
        assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), completed);
        let reader = &core.state.as_mut().unwrap().lane(lane).frame;
        assert_eq!(reader.prefix_used, 0);
        assert!(reader.expected.is_none() && reader.body.is_empty());
        same(&*reader.prefix, &[0; 4]);
    }
}

#[test]
fn incomplete_length_prefixes_do_not_start_frame_scratch() {
    for lane in LANES {
        for length in 1..=3 {
            let (mut gui, mut core) = paired();
            FRAME_SCRATCH_STARTS.with(|count| count.set(0));
            raw_plaintext(&mut gui, lane, &3_u32.to_be_bytes()[..length]);
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            assert!(core.take_application(lane).unwrap().is_none());
            assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
        }
    }
}

#[test]
fn invalid_lengths_refuse_without_starting_frame_scratch() {
    for lane in LANES {
        for length in [0, u32::try_from(lane.maximum() + 1).unwrap(), u32::MAX] {
            let (mut gui, mut core) = paired();
            FRAME_SCRATCH_STARTS.with(|count| count.set(0));
            raw_plaintext(&mut gui, lane, &length.to_be_bytes());
            assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
            assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
            assert!(core.is_closed());
        }
    }
}

#[test]
fn held_application_does_not_start_additional_frame_scratch() {
    let (mut gui, mut core) = paired();
    FRAME_SCRATCH_STARTS.with(|count| count.set(0));
    let body = b"held application";
    raw_plaintext(
        &mut gui,
        TlsLaneV1::Data,
        &u32::try_from(body.len()).unwrap().to_be_bytes(),
    );
    raw_plaintext(&mut gui, TlsLaneV1::Data, body);
    transfer(
        &mut gui,
        &mut core,
        TlsLaneV1::Data,
        TlsLaneV1::Data,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    assert!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get) > 0);
    FRAME_SCRATCH_STARTS.with(|count| count.set(0));
    let mut output = [0; MAX_TLS_CHUNK];
    for _ in 0..4 {
        for lane in LANES {
            assert_eq!(core.drain_tls(lane, &mut output), Ok(0));
        }
        assert!(core.state.as_ref().unwrap().data.application.is_some());
    }
    assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
    take_exact(&mut core, TlsLaneV1::Data, body);
    assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
}

#[test]
fn idle_application_reads_do_not_start_frame_scratch() {
    let (mut gui, mut core) = paired();
    FRAME_SCRATCH_STARTS.with(|count| count.set(0));

    for lane in LANES {
        assert!(gui.take_application(lane).unwrap().is_none());
        assert!(core.take_application(lane).unwrap().is_none());
    }

    assert_eq!(FRAME_SCRATCH_STARTS.with(core::cell::Cell::get), 0);
}

#[test]
fn a_complete_application_on_one_bound_lane_is_not_released_before_the_other_binding() {
    let (mut gui, mut core) = tls_authenticated_without_bindings();
    gui.state.as_mut().unwrap().drive().unwrap(); // Queue the two honest bindings.
    let application = b"held until both bindings";
    raw_plaintext(
        &mut gui,
        TlsLaneV1::Data,
        &u32::try_from(application.len()).unwrap().to_be_bytes(),
    );
    raw_plaintext(&mut gui, TlsLaneV1::Data, application);
    transfer(
        &mut gui,
        &mut core,
        TlsLaneV1::Data,
        TlsLaneV1::Data,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    assert!(!core.is_paired());
    assert!(core.state.as_ref().unwrap().data.paired);
    assert!(!core.state.as_ref().unwrap().control.paired);
    for _ in 0..4 {
        assert!(core.take_application(TlsLaneV1::Control).unwrap().is_none());
        assert!(core.take_application(TlsLaneV1::Data).unwrap().is_none());
    }
    let held = core
        .state
        .as_ref()
        .unwrap()
        .data
        .application
        .as_ref()
        .expect("complete application not held");
    same(held.as_bytes(), application);
    transfer(
        &mut gui,
        &mut core,
        TlsLaneV1::Control,
        TlsLaneV1::Control,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    assert!(core.is_paired());
    take_exact(&mut core, TlsLaneV1::Data, application);
}

#[test]
fn incomplete_authenticated_frames_wait_without_release_and_close_notify_refuses() {
    for lane in LANES {
        for length in 1..7 {
            let (mut gui, mut core) = paired();
            let framed = [0, 0, 0, 3, 0x81, 0x82, 0x83];
            raw_plaintext(&mut gui, lane, &framed[..length]);
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            assert!(core.take_application(lane).unwrap().is_none());
            assert_eq!(core.ingest_tls(lane, &[]), Ok(0));
            assert!(!core.is_closed()); // Empty input is deliberately not EOF.
            gui.state
                .as_mut()
                .unwrap()
                .lane(lane)
                .connection
                .send_close_notify();
            assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
            assert!(core.is_closed());
        }
    }
}

#[test]
fn pre_pair_binding_prefix_bounds_are_checked_before_body_bytes() {
    for lane in LANES {
        for length in [
            0,
            u32::try_from(MAX_PAIR_BINDING_BYTES + 1).unwrap(),
            u32::MAX,
        ] {
            let (mut gui, mut core) = tls_authenticated_without_bindings();
            raw_plaintext(&mut gui, lane, &length.to_be_bytes());
            assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
            assert!(core.is_closed());
        }
    }
}

#[test]
fn handshake_counter_overflow_is_a_fixed_pair_wide_refusal() {
    for lane in LANES {
        let (mut gui, mut core) = new_pair();
        let hello = drain_all(&mut gui, lane);
        core.state.as_mut().unwrap().lane(lane).handshake_received = usize::MAX;
        assert!(core.ingest_tls(lane, &hello[..1]).is_err());
        assert!(core.is_closed());
        let (mut gui, _) = new_pair();
        gui.state.as_mut().unwrap().lane(lane).handshake_sent = usize::MAX;
        assert!(gui.drain_tls(lane, &mut [0; 1]).is_err());
        assert!(gui.is_closed());
    }
}

#[test]
fn genuine_mutual_tls_pairs_and_carries_each_full_application_limit_both_ways() {
    let (mut gui, mut core) = paired();
    for lane in LANES {
        for length in [1, lane.maximum()] {
            let body = vec![0x91; length];
            assert_eq!(
                gui.queue_application(lane, &body),
                Ok(TlsQueueResultV1::Queued)
            );
            transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).unwrap();
            take_exact(&mut core, lane, &body);
            assert_eq!(
                core.queue_application(lane, &body),
                Ok(TlsQueueResultV1::Queued)
            );
            transfer(&mut core, &mut gui, lane, lane, MAX_TLS_CHUNK).unwrap();
            take_exact(&mut gui, lane, &body);
        }
    }
    for state in [gui.state.as_ref().unwrap(), core.state.as_ref().unwrap()] {
        for lane in [&state.control, &state.data] {
            assert!(lane.tls_authenticated && lane.paired);
            assert_eq!(
                lane.connection.protocol_version(),
                Some(ProtocolVersion::TLSv1_3)
            );
            assert_eq!(lane.connection.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(lane.connection.alpn_protocol(), Some(lane.kind.alpn()));
            assert_eq!(
                lane.connection.negotiated_cipher_suite(),
                Some(ring::cipher_suite::TLS13_AES_256_GCM_SHA384)
            );
        }
    }
}

#[test]
fn one_byte_tls_fragmentation_preserves_pairing_and_records() {
    let (mut gui, mut core) = new_pair();
    pump(&mut gui, &mut core, 1).unwrap();
    for lane in LANES {
        let body = vec![0x82; lane.maximum().min(2_049)];
        assert_eq!(
            gui.queue_application(lane, &body),
            Ok(TlsQueueResultV1::Queued)
        );
        transfer(&mut gui, &mut core, lane, lane, 1).unwrap();
        take_exact(&mut core, lane, &body);
    }
}

#[test]
fn application_before_pairing_is_terminal_and_take_never_releases_it() {
    for lane in LANES {
        for use_core in [false, true] {
            let (gui, core) = new_pair();
            let mut pair = if use_core { core } else { gui };
            assert!(pair.take_application(lane).unwrap().is_none());
            assert!(!pair.is_closed());
            assert!(pair.queue_application(lane, &[1]).is_err());
            assert!(pair.is_closed());
            assert!(pair.take_application(lane).is_err());
        }
    }
}

#[test]
fn initial_plaintext_is_not_an_application_or_downgrade() {
    for lane in LANES {
        let (_, mut core) = new_pair();
        assert!(
            core.ingest_tls(lane, b"{\"protocol\":\"stdio\"}\n")
                .is_err()
        );
        assert!(core.is_closed());
        assert!(core.take_application(TlsLaneV1::Control).is_err());
        assert!(core.take_application(TlsLaneV1::Data).is_err());
    }
}

#[test]
fn material_bounds_precede_tls_and_do_not_pretend_der_is_trusted() {
    let key = public_test_pkcs8(51);
    for field in 0..4 {
        for size in [0, MAX_CERT_BYTES + 1] {
            let invalid = vec![0x21; size];
            let mut values: [&[u8]; 4] = [GUI_DER, &key, CA_DER, CORE_DER];
            values[field] = &invalid;
            assert!(TlsPeerMaterialV1::new(values[0], values[1], values[2], values[3]).is_err());
        }
    }
    assert!(TlsPeerMaterialV1::new(GUI_DER, &key, CA_DER, GUI_DER).is_err());
    let shape_only = TlsPeerMaterialV1::new(
        &vec![1; 4096],
        &vec![2; 4096],
        &vec![3; 4096],
        &vec![4; 4096],
    )
    .unwrap();
    assert!(SecureClientTlsPairV1::gui(shape_only, ATTACHMENT).is_err());
    for use_core in [false, true] {
        let invalid = material(GUI_DER, 51, CA_DER, CORE_DER);
        let result = if use_core {
            SecureClientTlsPairV1::core(invalid, [0; 16])
        } else {
            SecureClientTlsPairV1::gui(invalid, [0; 16])
        };
        assert!(result.is_err());
    }
    assert!(
        SecureClientTlsPairV1::gui(material(GUI_DER, 34, CA_DER, CORE_DER), ATTACHMENT).is_err()
    );
}

#[test]
fn wrong_pinned_leaf_refuses_even_when_the_ca_signature_and_role_are_valid() {
    for wrong_gui in [false, true] {
        let mut gui = SecureClientTlsPairV1::gui(
            material(
                GUI_DER,
                51,
                CA_DER,
                if wrong_gui { CORE_DER } else { OTHER_CORE_DER },
            ),
            ATTACHMENT,
        )
        .unwrap();
        let mut core = SecureClientTlsPairV1::core(
            material(
                CORE_DER,
                34,
                CA_DER,
                if wrong_gui { OTHER_GUI_DER } else { GUI_DER },
            ),
            ATTACHMENT,
        )
        .unwrap();
        assert!(pump(&mut gui, &mut core, MAX_TLS_CHUNK).is_err());
        assert!(gui.is_closed() || core.is_closed());
        assert!(!gui.is_paired() && !core.is_paired());
    }
}

#[test]
fn wrong_trust_anchor_and_server_only_client_certificate_refuse() {
    let mut gui =
        SecureClientTlsPairV1::gui(material(GUI_DER, 51, OTHER_CORE_DER, CORE_DER), ATTACHMENT)
            .unwrap();
    let mut core =
        SecureClientTlsPairV1::core(material(CORE_DER, 34, CA_DER, GUI_DER), ATTACHMENT).unwrap();
    assert!(pump(&mut gui, &mut core, MAX_TLS_CHUNK).is_err());
    assert!(gui.is_closed() || core.is_closed());

    // Both pins and keys match: rejection must not depend on a wrong leaf pin.
    // CORE_DER has serverAuth only and cannot authenticate as a TLS client.
    let mut gui =
        SecureClientTlsPairV1::gui(material(CORE_DER, 34, CA_DER, OTHER_CORE_DER), ATTACHMENT)
            .unwrap();
    let mut core =
        SecureClientTlsPairV1::core(material(OTHER_CORE_DER, 68, CA_DER, CORE_DER), ATTACHMENT)
            .unwrap();
    assert!(pump(&mut gui, &mut core, MAX_TLS_CHUNK).is_err());
    assert!(gui.is_closed() || core.is_closed());
}

#[test]
fn attachment_mismatch_refuses_after_ordinary_tls_authentication() {
    let mut gui =
        SecureClientTlsPairV1::gui(material(GUI_DER, 51, CA_DER, CORE_DER), ATTACHMENT).unwrap();
    let mut core =
        SecureClientTlsPairV1::core(material(CORE_DER, 34, CA_DER, GUI_DER), [0x72; 16]).unwrap();
    assert!(pump(&mut gui, &mut core, MAX_TLS_CHUNK).is_err());
    assert!(gui.is_closed() || core.is_closed());
    assert!(!gui.is_paired() && !core.is_paired());
}

#[test]
fn swapped_lane_handshake_is_refused_without_application_release() {
    let (mut gui, mut core) = new_pair();
    assert!(
        transfer(
            &mut gui,
            &mut core,
            TlsLaneV1::Control,
            TlsLaneV1::Data,
            MAX_TLS_CHUNK
        )
        .is_err()
    );
    assert!(core.is_closed());
    assert!(core.take_application(TlsLaneV1::Control).is_err());
}

#[test]
fn fresh_same_credential_sessions_cannot_cross_pair_their_lanes() {
    let (mut gui_a, mut core_a) = new_pair();
    let (mut gui_b, mut core_b) = new_pair();
    let result = (|| {
        for _ in 0..MAX_ROUNDS {
            transfer(
                &mut gui_a,
                &mut core_a,
                TlsLaneV1::Control,
                TlsLaneV1::Control,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut core_a,
                &mut gui_a,
                TlsLaneV1::Control,
                TlsLaneV1::Control,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut gui_b,
                &mut core_b,
                TlsLaneV1::Control,
                TlsLaneV1::Control,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut core_b,
                &mut gui_b,
                TlsLaneV1::Control,
                TlsLaneV1::Control,
                MAX_TLS_CHUNK,
            )?;
            // These are genuine independently negotiated TLS streams with the
            // same credentials/attachment, not corrupted/replayed ciphertext.
            transfer(
                &mut gui_a,
                &mut core_b,
                TlsLaneV1::Data,
                TlsLaneV1::Data,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut core_b,
                &mut gui_a,
                TlsLaneV1::Data,
                TlsLaneV1::Data,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut gui_b,
                &mut core_a,
                TlsLaneV1::Data,
                TlsLaneV1::Data,
                MAX_TLS_CHUNK,
            )?;
            transfer(
                &mut core_a,
                &mut gui_b,
                TlsLaneV1::Data,
                TlsLaneV1::Data,
                MAX_TLS_CHUNK,
            )?;
        }
        Ok::<(), TlsChannelErrorV1>(())
    })();
    assert!(result.is_err(), "cross-session pairing did not fail closed");
    assert!(
        [&gui_a, &core_a, &gui_b, &core_b]
            .iter()
            .any(|pair| pair.is_closed())
    );
    assert!(
        [&gui_a, &core_a, &gui_b, &core_b]
            .iter()
            .all(|pair| !pair.is_paired())
    );
}

#[test]
fn tampering_replay_and_post_handshake_lane_mixing_fence_both_lanes() {
    for lane in LANES {
        for attack in 0..3 {
            let (mut gui, mut core) = paired();
            assert_eq!(
                gui.queue_application(lane, b"opaque fixture"),
                Ok(TlsQueueResultV1::Queued)
            );
            let mut ciphertext = drain_all(&mut gui, lane);
            assert!(ciphertext.len() > 5);
            let target = if attack == 2 {
                if lane == TlsLaneV1::Control {
                    TlsLaneV1::Data
                } else {
                    TlsLaneV1::Control
                }
            } else {
                lane
            };
            if attack == 0 {
                *ciphertext.last_mut().unwrap() ^= 1;
            } else if attack == 1 {
                feed_all(&mut core, lane, &ciphertext).unwrap();
                take_exact(&mut core, lane, b"opaque fixture");
            }
            assert!(feed_all(&mut core, target, &ciphertext).is_err());
            assert!(core.is_closed());
            for other in LANES {
                assert!(core.take_application(other).is_err());
            }
        }
    }
}

#[test]
fn tls_close_notify_and_explicit_close_are_pair_wide_and_permanent() {
    for lane in LANES {
        let (mut gui, mut core) = paired();
        gui.state
            .as_mut()
            .unwrap()
            .lane(lane)
            .connection
            .send_close_notify();
        assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
        assert!(core.is_closed());
        for selected in LANES {
            assert!(core.take_application(selected).is_err());
            assert!(core.queue_application(selected, &[1]).is_err());
            assert!(core.ingest_tls(selected, &[]).is_err());
        }
        gui.close();
        gui.close();
        assert!(!gui.is_paired() && gui.is_closed());
    }
}

#[test]
fn empty_feed_is_not_eof_and_invalid_io_slice_sizes_are_terminal() {
    for lane in LANES {
        let (_, mut core) = new_pair();
        assert_eq!(core.ingest_tls(lane, &[]), Ok(0));
        assert!(!core.is_closed());
        assert!(core.ingest_tls(lane, &[0; MAX_TLS_CHUNK + 1]).is_err());
        assert!(core.is_closed());
        for length in [0, MAX_TLS_CHUNK + 1] {
            let (mut gui, _) = new_pair();
            let mut output = vec![0x91; length];
            assert!(gui.drain_tls(lane, &mut output).is_err());
            assert!(output.iter().all(|byte| *byte == 0x91));
            assert!(gui.is_closed());
        }
    }
}

#[test]
fn empty_and_oversized_application_admission_is_terminal() {
    for lane in LANES {
        for length in [0, lane.maximum() + 1] {
            let (mut gui, _) = paired();
            assert!(gui.queue_application(lane, &vec![0x83; length]).is_err());
            assert!(gui.is_closed());
        }
    }
}

#[test]
fn malformed_authenticated_frame_prefixes_refuse_before_allocating_body() {
    for lane in LANES {
        for length in [0, u32::try_from(lane.maximum() + 1).unwrap(), u32::MAX] {
            let (mut gui, mut core) = paired();
            raw_plaintext(&mut gui, lane, &length.to_be_bytes());
            assert!(transfer(&mut gui, &mut core, lane, lane, MAX_TLS_CHUNK).is_err());
            assert!(core.is_closed());
            assert!(core.take_application(lane).is_err());
        }
    }
}

#[test]
fn output_backpressure_accepts_no_second_record_and_other_lane_still_progresses() {
    let (mut gui, mut core) = paired();
    let first = vec![0x81; TlsLaneV1::Data.maximum()];
    assert_eq!(
        core.queue_application(TlsLaneV1::Data, &first),
        Ok(TlsQueueResultV1::Queued)
    );
    assert_eq!(
        core.queue_application(TlsLaneV1::Data, b"not accepted"),
        Ok(TlsQueueResultV1::Backpressure)
    );
    assert_eq!(
        core.queue_application(TlsLaneV1::Control, b"control"),
        Ok(TlsQueueResultV1::Queued)
    );
    transfer(
        &mut core,
        &mut gui,
        TlsLaneV1::Control,
        TlsLaneV1::Control,
        3,
    )
    .unwrap();
    take_exact(&mut gui, TlsLaneV1::Control, b"control");
    assert!(gui.take_application(TlsLaneV1::Data).unwrap().is_none());
    transfer(
        &mut core,
        &mut gui,
        TlsLaneV1::Data,
        TlsLaneV1::Data,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    take_exact(&mut gui, TlsLaneV1::Data, &first);
}

#[test]
fn held_full_data_record_backpressures_only_data_and_can_resume_exactly() {
    let (mut gui, mut core) = paired();
    let first = vec![0x81; TlsLaneV1::Data.maximum()];
    assert_eq!(
        core.queue_application(TlsLaneV1::Data, &first),
        Ok(TlsQueueResultV1::Queued)
    );
    transfer(
        &mut core,
        &mut gui,
        TlsLaneV1::Data,
        TlsLaneV1::Data,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    assert!(gui.state.as_ref().unwrap().data.application.is_some());
    assert_eq!(
        core.queue_application(TlsLaneV1::Data, b"second"),
        Ok(TlsQueueResultV1::Queued)
    );
    let retained = drain_all(&mut core, TlsLaneV1::Data);
    assert_ne!(retained, [0_u8; 0]);
    assert_eq!(gui.ingest_tls(TlsLaneV1::Data, &retained), Ok(0));
    assert_eq!(
        core.queue_application(TlsLaneV1::Control, b"invalidation fixture"),
        Ok(TlsQueueResultV1::Queued)
    );
    transfer(
        &mut core,
        &mut gui,
        TlsLaneV1::Control,
        TlsLaneV1::Control,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    take_exact(&mut gui, TlsLaneV1::Control, b"invalidation fixture");
    take_exact(&mut gui, TlsLaneV1::Data, &first);
    feed_all(&mut gui, TlsLaneV1::Data, &retained).unwrap();
    take_exact(&mut gui, TlsLaneV1::Data, b"second");
}

#[test]
fn handshake_direction_budgets_accept_boundary_then_refuse_next_byte() {
    for lane in LANES {
        let (mut gui, mut core) = new_pair();
        let hello = drain_all(&mut gui, lane);
        assert!(hello.len() >= 2);
        core.state.as_mut().unwrap().lane(lane).handshake_received =
            MAX_HANDSHAKE_DIRECTION_BYTES - 1;
        assert_eq!(core.ingest_tls(lane, &hello[..1]), Ok(1));
        assert_eq!(
            core.state
                .as_ref()
                .unwrap()
                .control
                .handshake_received
                .max(core.state.as_ref().unwrap().data.handshake_received),
            MAX_HANDSHAKE_DIRECTION_BYTES
        );
        assert!(core.ingest_tls(lane, &hello[1..2]).is_err());
        assert!(core.is_closed());

        let (mut gui, _) = new_pair();
        gui.state.as_mut().unwrap().lane(lane).handshake_sent = MAX_HANDSHAKE_DIRECTION_BYTES - 1;
        assert_eq!(gui.drain_tls(lane, &mut [0; 1]), Ok(1));
        assert!(gui.drain_tls(lane, &mut [0; 1]).is_err());
        assert!(gui.is_closed());
    }
}

#[test]
fn ownership_types_are_nonclone_noncopy_and_diagnostics_are_fixed() {
    macro_rules! assert_absent {
        ($ty:ty, $bound:path) => {{
            trait AmbiguousIfImplemented<A> {
                fn probe() {}
            }
            impl<T> AmbiguousIfImplemented<()> for T {}
            impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
            let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
        }};
    }
    assert_absent!(TlsPeerMaterialV1, Clone);
    assert_absent!(TlsPeerMaterialV1, Copy);
    assert_absent!(SecureClientTlsPairV1, Clone);
    assert_absent!(SecureClientTlsPairV1, Copy);
    assert_absent!(DecryptedApplicationV1, Clone);
    assert_absent!(DecryptedApplicationV1, Copy);
    let material = material(GUI_DER, 51, CA_DER, CORE_DER);
    assert_eq!(format!("{material:#?}"), "TlsPeerMaterialV1([redacted])");
    let (mut gui, mut core) = paired();
    assert_eq!(format!("{gui:?}"), "SecureClientTlsPairV1([redacted])");
    gui.queue_application(TlsLaneV1::Control, b"opaque fixture")
        .unwrap();
    transfer(
        &mut gui,
        &mut core,
        TlsLaneV1::Control,
        TlsLaneV1::Control,
        MAX_TLS_CHUNK,
    )
    .unwrap();
    let record = core.take_application(TlsLaneV1::Control).unwrap().unwrap();
    assert_eq!(format!("{record:#?}"), "DecryptedApplicationV1([redacted])");
    assert_eq!(
        format!("{TlsChannelErrorV1}"),
        "secure client channel unavailable"
    );
    assert_eq!(format!("{TlsChannelErrorV1:?}"), "TlsChannelErrorV1");
    assert!(std::error::Error::source(&TlsChannelErrorV1).is_none());
}
