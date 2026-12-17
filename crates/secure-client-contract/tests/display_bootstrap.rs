#![cfg(feature = "display-bootstrap-v2-evidence")]
#![forbid(unsafe_code)]

use std::format;
use wobbegong_secure_client_contract::display_bootstrap::*;

const ATTACHMENT: [u8; 16] = [1; 16];
const GRANT: [u8; 32] = [2; 32];
const HASH: [u8; 32] = [3; 32];

fn offer<'a>(root: &'a [u8], leaf: &'a [u8]) -> UntrustedDisplayBootstrapV2<'a> {
    UntrustedDisplayBootstrapV2::Offer {
        attachment: &ATTACHMENT,
        grant: &GRANT,
        root_certificate: root,
        leaf_certificate: leaf,
    }
}

fn reply<'a>(root: &'a [u8], leaf: &'a [u8]) -> UntrustedDisplayBootstrapV2<'a> {
    UntrustedDisplayBootstrapV2::Reply {
        attachment: &ATTACHMENT,
        grant: &GRANT,
        offer_sha256: &HASH,
        root_certificate: root,
        leaf_certificate: leaf,
    }
}

fn encode(value: &UntrustedDisplayBootstrapV2<'_>) -> Vec<u8> {
    let mut bytes = vec![0; MAX_DISPLAY_BOOTSTRAP_BYTES_V2];
    let size = encode_display_bootstrap_into_v2(value, &mut bytes).unwrap();
    bytes.truncate(size);
    bytes
}

#[test]
fn offer_and_reply_select_the_correct_variants() {
    let offer_bytes = encode(&offer(b"r", b"l"));
    assert_eq!(
        &offer_bytes[..DISPLAY_BOOTSTRAP_DOMAIN_V2.len()],
        DISPLAY_BOOTSTRAP_DOMAIN_V2
    );
    assert_eq!(offer_bytes[DISPLAY_BOOTSTRAP_DOMAIN_V2.len()], 1);
    let role_start = DISPLAY_BOOTSTRAP_DOMAIN_V2.len() + 1 + 16 + 32;
    assert_eq!(
        &offer_bytes[role_start..role_start + 5],
        &DISPLAY_RIGHT_ROLES_V2
    );
    assert!(matches!(
        decode_display_bootstrap_v2(&offer_bytes),
        Ok(UntrustedDisplayBootstrapV2::Offer { .. })
    ));

    let reply_bytes = encode(&reply(b"r", b"l"));
    assert_eq!(
        &reply_bytes[..DISPLAY_BOOTSTRAP_DOMAIN_V2.len()],
        DISPLAY_BOOTSTRAP_DOMAIN_V2
    );
    assert_eq!(reply_bytes[DISPLAY_BOOTSTRAP_DOMAIN_V2.len()], 2);
    assert!(matches!(
        decode_display_bootstrap_v2(&reply_bytes),
        Ok(UntrustedDisplayBootstrapV2::Reply { .. })
    ));
}

#[test]
fn certificates_accept_one_to_max_and_refuse_zero_or_oversized() {
    for length in [
        1,
        2,
        MAX_DISPLAY_CERTIFICATE_BYTES_V2 - 1,
        MAX_DISPLAY_CERTIFICATE_BYTES_V2,
    ] {
        let certificate = vec![7; length];
        let value = offer(&certificate, b"x");
        let size = encoded_display_bootstrap_len_v2(&value).unwrap();
        assert_eq!(
            size,
            DISPLAY_BOOTSTRAP_DOMAIN_V2.len() + 1 + 16 + 32 + 5 + 4 + length + 1
        );
        assert!(decode_display_bootstrap_v2(&encode(&value)).is_ok());
    }
    let oversized = vec![0; MAX_DISPLAY_CERTIFICATE_BYTES_V2 + 1];
    for value in [offer(b"", b"x"), offer(&oversized, b"x")] {
        assert!(encoded_display_bootstrap_len_v2(&value).is_err());
    }
}

#[test]
fn decode_refuses_truncation_trailing_wrong_domain_roles_tag_and_mixed_versions() {
    let bytes = encode(&offer(b"root", b"leaf"));
    for cut in 0..bytes.len() {
        assert!(decode_display_bootstrap_v2(&bytes[..cut]).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_display_bootstrap_v2(&trailing).is_err());
    for (offset, value) in [
        (0, b"v1".as_slice()),
        (DISPLAY_BOOTSTRAP_DOMAIN_V2.len(), &[9]),
        (DISPLAY_BOOTSTRAP_DOMAIN_V2.len() + 1 + 16 + 32, &[9]),
    ] {
        let mut changed = bytes.clone();
        changed[offset..offset + value.len()].copy_from_slice(value);
        assert!(decode_display_bootstrap_v2(&changed).is_err());
    }
}

#[test]
fn zero_binding_and_all_zero_hash_are_syntax_checked_as_documented() {
    let zero_attachment = UntrustedDisplayBootstrapV2::Offer {
        attachment: &[0; 16],
        grant: &GRANT,
        root_certificate: b"r",
        leaf_certificate: b"l",
    };
    assert!(encoded_display_bootstrap_len_v2(&zero_attachment).is_err());
    let zero_hash = [0; 32];
    let ready = UntrustedDisplayReadyV2 {
        attachment: &ATTACHMENT,
        grant: &GRANT,
        transcript_sha256: &zero_hash,
    };
    let mut bytes = vec![0; DISPLAY_READY_BYTES_V2];
    assert_eq!(
        encode_display_ready_into_v2(&ready, &mut bytes).unwrap(),
        DISPLAY_READY_BYTES_V2
    );
    let parsed = decode_display_ready_v2(&bytes).unwrap();
    assert_eq!(parsed.transcript_sha256, &[0; 32]);
}

#[test]
fn encoders_preflight_without_partial_write_and_preserve_tail() {
    let value = offer(b"root", b"leaf");
    let size = encoded_display_bootstrap_len_v2(&value).unwrap();
    let mut short = vec![0xA5; size - 1];
    let before = short.clone();
    assert!(encode_display_bootstrap_into_v2(&value, &mut short).is_err());
    assert_eq!(short, before);
    let mut output = vec![0xA5; size + 9];
    assert_eq!(
        encode_display_bootstrap_into_v2(&value, &mut output).unwrap(),
        size
    );
    assert_eq!(&output[size..], &[0xA5; 9]);
    let mut ready = vec![0xA5; DISPLAY_READY_BYTES_V2 + 4];
    let before = ready.clone();
    let invalid = UntrustedDisplayReadyV2 {
        attachment: &[0; 16],
        grant: &GRANT,
        transcript_sha256: &HASH,
    };
    assert!(encode_display_ready_into_v2(&invalid, &mut ready).is_err());
    assert_eq!(ready, before);
}

#[test]
fn ready_is_fixed_size_and_rejects_wrong_domain_kind_trailing_and_truncation() {
    let value = UntrustedDisplayReadyV2 {
        attachment: &ATTACHMENT,
        grant: &GRANT,
        transcript_sha256: &HASH,
    };
    let mut bytes = vec![0; DISPLAY_READY_BYTES_V2];
    encode_display_ready_into_v2(&value, &mut bytes).unwrap();
    assert_eq!(
        &bytes[..DISPLAY_READY_DOMAIN_V2.len()],
        DISPLAY_READY_DOMAIN_V2
    );
    assert!(decode_display_ready_v2(&bytes).is_ok());
    for length in (0..DISPLAY_READY_BYTES_V2).chain([DISPLAY_READY_BYTES_V2 + 1]) {
        let candidate = if length > bytes.len() {
            let mut extended = bytes.clone();
            extended.push(0);
            extended
        } else {
            bytes[..length].to_vec()
        };
        assert!(decode_display_ready_v2(&candidate).is_err());
    }
    for offset in [0, DISPLAY_READY_DOMAIN_V2.len()] {
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        assert!(decode_display_ready_v2(&changed).is_err());
    }
}

#[test]
fn borrowed_records_and_errors_are_redacted() {
    let value = offer(b"root", b"leaf");
    let bytes = encode(&value);
    let parsed = decode_display_bootstrap_v2(&bytes).unwrap();
    assert!(format!("{parsed:?}").contains("REDACTED"));
    assert!(!format!("{parsed:?}").contains("root"));
    let error = decode_display_bootstrap_v2(b"bad").unwrap_err();
    assert_eq!(format!("{error}"), "display handoff syntax refused");
}

// Independent projection uses literal domains and roles, never encoder constants.
const DOMAIN: &[u8] = b"org.wobbegong.client.display-bootstrap.v2";
const READY_DOMAIN: &[u8] = b"org.wobbegong.client.display-ready.v2";
fn expected(tag: u8, root: &[u8], leaf: &[u8]) -> Vec<u8> {
    let mut bytes = DOMAIN.to_vec();
    bytes.push(tag);
    bytes.extend_from_slice(&[1; 16]);
    bytes.extend_from_slice(&[2; 32]);
    match tag {
        1 => bytes.extend_from_slice(&[1, 2, 3, 4, 5]),
        2 => bytes.extend_from_slice(&[3; 32]),
        _ => panic!("invalid synthetic variant"),
    }
    for certificate in [root, leaf] {
        bytes.extend_from_slice(&u16::try_from(certificate.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(certificate);
    }
    bytes
}
fn ready_value() -> UntrustedDisplayReadyV2<'static> {
    UntrustedDisplayReadyV2 {
        attachment: &ATTACHMENT,
        grant: &GRANT,
        transcript_sha256: &HASH,
    }
}
fn encoded_ready() -> Vec<u8> {
    let mut bytes = vec![0; 118];
    assert_eq!(
        encode_display_ready_into_v2(&ready_value(), &mut bytes).unwrap(),
        118
    );
    bytes
}

#[test]
fn independent_complete_records_sizes_and_actual_borrowed_addresses_match() {
    assert_eq!(DISPLAY_BOOTSTRAP_DOMAIN_V2, DOMAIN);
    assert_eq!(DISPLAY_READY_DOMAIN_V2, READY_DOMAIN);
    assert_eq!(
        DISPLAY_TRANSCRIPT_DOMAIN_V2,
        b"org.wobbegong.client.display-transcript.v2"
    );
    assert_eq!(DISPLAY_RIGHT_ROLES_V2, [1, 2, 3, 4, 5]);
    assert_eq!(MAX_DISPLAY_CERTIFICATE_BYTES_V2, 4096);
    assert_eq!(MAX_DISPLAY_BOOTSTRAP_BYTES_V2, 8318);
    assert_eq!(DISPLAY_READY_BYTES_V2, 118);
    for (tag, value) in [(1, offer(b"root", b"leaf")), (2, reply(b"root", b"leaf"))] {
        let bytes = encode(&value);
        assert_eq!(bytes, expected(tag, b"root", b"leaf"));
        let parsed = decode_display_bootstrap_v2(&bytes).unwrap();
        assert_eq!(encode(&parsed), bytes);
        let (attachment, grant, root, leaf) = match parsed {
            UntrustedDisplayBootstrapV2::Offer {
                attachment,
                grant,
                root_certificate,
                leaf_certificate,
            } => {
                assert_eq!(tag, 1);
                (attachment, grant, root_certificate, leaf_certificate)
            }
            UntrustedDisplayBootstrapV2::Reply {
                attachment,
                grant,
                offer_sha256,
                root_certificate,
                leaf_certificate,
            } => {
                assert_eq!(tag, 2);
                assert_eq!(offer_sha256, &HASH);
                assert_eq!(offer_sha256.as_ptr(), bytes[DOMAIN.len() + 49..].as_ptr());
                (attachment, grant, root_certificate, leaf_certificate)
            }
        };
        assert_eq!(attachment, &ATTACHMENT);
        assert_eq!(grant, &GRANT);
        assert_eq!(attachment.as_ptr(), bytes[DOMAIN.len() + 1..].as_ptr());
        assert_eq!(grant.as_ptr(), bytes[DOMAIN.len() + 17..].as_ptr());
        let prefix = DOMAIN.len() + 49 + if tag == 1 { 5 } else { 32 };
        assert_eq!(root, b"root");
        assert_eq!(leaf, b"leaf");
        assert_eq!(root.as_ptr(), bytes[prefix + 2..].as_ptr());
        assert_eq!(leaf.as_ptr(), bytes[prefix + 8..].as_ptr());
    }
    let mut literal = READY_DOMAIN.to_vec();
    literal.push(1);
    literal.extend_from_slice(&[1; 16]);
    literal.extend_from_slice(&[2; 32]);
    literal.extend_from_slice(&[3; 32]);
    let bytes = encoded_ready();
    assert_eq!(bytes, literal);
    let parsed = decode_display_ready_v2(&bytes).unwrap();
    assert_eq!(
        parsed.attachment.as_ptr(),
        bytes[READY_DOMAIN.len() + 1..].as_ptr()
    );
    assert_eq!(
        parsed.grant.as_ptr(),
        bytes[READY_DOMAIN.len() + 17..].as_ptr()
    );
    assert_eq!(
        parsed.transcript_sha256.as_ptr(),
        bytes[READY_DOMAIN.len() + 49..].as_ptr()
    );
}

#[test]
fn both_certificate_positions_both_variants_maxima_and_all_reply_prefixes() {
    let maximum = vec![7; 4096];
    assert_eq!(encode(&offer(&maximum, &maximum)).len(), 8291);
    assert_eq!(encode(&reply(&maximum, &maximum)).len(), 8318);
    for value in [
        offer(&maximum, &maximum),
        reply(b"root", b"leaf"),
        reply(&maximum, &maximum),
    ] {
        let bytes = encode(&value);
        assert_eq!(encode(&decode_display_bootstrap_v2(&bytes).unwrap()), bytes);
        for cut in 0..bytes.len() {
            assert!(decode_display_bootstrap_v2(&bytes[..cut]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(decode_display_bootstrap_v2(&extra).is_err());
    }
    let oversized = vec![7; 4097];
    for invalid in [&[][..], oversized.as_slice()] {
        for value in [
            offer(invalid, b"l"),
            offer(b"r", invalid),
            reply(invalid, b"l"),
            reply(b"r", invalid),
        ] {
            let mut output = vec![0x55; 9000];
            assert!(encode_display_bootstrap_into_v2(&value, &mut output).is_err());
            assert!(output.iter().all(|byte| *byte == 0x55));
        }
    }
    assert!(decode_display_bootstrap_v2(&vec![0; 8319]).is_err());
    for tag in [1, 2] {
        let bytes = expected(tag, b"root", b"leaf");
        let prefix = DOMAIN.len() + 49 + if tag == 1 { 5 } else { 32 };
        for position in [prefix, prefix + 6] {
            for length in [0_u16, 4097, u16::MAX] {
                let mut changed = bytes.clone();
                changed[position..position + 2].copy_from_slice(&length.to_be_bytes());
                assert!(decode_display_bootstrap_v2(&changed).is_err());
            }
        }
    }
}

#[test]
fn exact_domains_unknown_tags_role_permutations_and_legacy_bootstrap_refuse() {
    for tag in [1, 2] {
        let bytes = expected(tag, b"r", b"l");
        for position in 0..DOMAIN.len() {
            let mut changed = bytes.clone();
            changed[position] ^= 1;
            assert!(decode_display_bootstrap_v2(&changed).is_err());
        }
        for unknown in [0, 3, 255] {
            let mut changed = bytes.clone();
            changed[DOMAIN.len()] = unknown;
            assert!(decode_display_bootstrap_v2(&changed).is_err());
        }
        assert!(decode_display_ready_v2(&bytes).is_err());
    }
    for a in 0..5 {
        for b in 0..5 {
            if a == b {
                continue;
            }
            let mut changed = expected(1, b"r", b"l");
            changed.swap(DOMAIN.len() + 49 + a, DOMAIN.len() + 49 + b);
            assert!(decode_display_bootstrap_v2(&changed).is_err());
        }
    }
    let mut legacy = b"org.wobbegong.client.public-bootstrap.v1".to_vec();
    legacy.push(1);
    legacy.extend_from_slice(&ATTACHMENT);
    legacy.extend_from_slice(&[0, 1, b'r', 0, 1, b'l']);
    assert!(decode_display_bootstrap_v2(&legacy).is_err());
    assert!(decode_display_ready_v2(&legacy).is_err());
    assert!(decode_display_bootstrap_v2(&encoded_ready()).is_err());
}

#[test]
fn both_zero_bindings_refuse_on_all_surfaces_and_reply_hash_is_not_verified() {
    for (attachment, grant) in [(&[0; 16], &GRANT), (&ATTACHMENT, &[0; 32])] {
        for value in [
            UntrustedDisplayBootstrapV2::Offer {
                attachment,
                grant,
                root_certificate: b"r",
                leaf_certificate: b"l",
            },
            UntrustedDisplayBootstrapV2::Reply {
                attachment,
                grant,
                offer_sha256: &HASH,
                root_certificate: b"r",
                leaf_certificate: b"l",
            },
        ] {
            let mut output = [0x55; 256];
            assert!(encode_display_bootstrap_into_v2(&value, &mut output).is_err());
            assert_eq!(output, [0x55; 256]);
        }
        let mut output = [0x55; 256];
        assert!(
            encode_display_ready_into_v2(
                &UntrustedDisplayReadyV2 {
                    attachment,
                    grant,
                    transcript_sha256: &HASH
                },
                &mut output
            )
            .is_err()
        );
        assert_eq!(output, [0x55; 256]);
    }
    for (bytes, prefix, is_ready) in [
        (expected(1, b"r", b"l"), DOMAIN.len(), false),
        (expected(2, b"r", b"l"), DOMAIN.len(), false),
        (encoded_ready(), READY_DOMAIN.len(), true),
    ] {
        for (offset, length) in [(1, 16), (17, 32)] {
            let mut changed = bytes.clone();
            changed[prefix + offset..prefix + offset + length].fill(0);
            if is_ready {
                assert!(decode_display_ready_v2(&changed).is_err());
            } else {
                assert!(decode_display_bootstrap_v2(&changed).is_err());
            }
        }
    }
    let value = UntrustedDisplayBootstrapV2::Reply {
        offer_sha256: &[0; 32],
        attachment: &ATTACHMENT,
        grant: &GRANT,
        root_certificate: b"not X509",
        leaf_certificate: b"also not X509",
    };
    let bytes = encode(&value);
    let UntrustedDisplayBootstrapV2::Reply { offer_sha256, .. } =
        decode_display_bootstrap_v2(&bytes).unwrap()
    else {
        panic!("wrong variant")
    };
    assert_eq!(offer_sha256, &[0; 32]);
    // Repeated parsing remains syntax, not replay acceptance by a runtime.
    assert!(decode_display_bootstrap_v2(&bytes).is_ok());
}

#[test]
fn every_short_output_preserves_all_bytes_and_ready_tail_is_unchanged() {
    for value in [offer(b"root", b"leaf"), reply(b"root", b"leaf")] {
        let size = encoded_display_bootstrap_len_v2(&value).unwrap();
        for length in 0..size {
            let mut output = vec![0x5a; length];
            assert!(encode_display_bootstrap_into_v2(&value, &mut output).is_err());
            assert!(output.iter().all(|byte| *byte == 0x5a));
        }
        let mut output = vec![0x5a; size + 11];
        assert_eq!(
            encode_display_bootstrap_into_v2(&value, &mut output).unwrap(),
            size
        );
        assert_eq!(&output[size..], &[0x5a; 11]);
    }
    for length in 0..118 {
        let mut output = vec![0x5a; length];
        assert!(encode_display_ready_into_v2(&ready_value(), &mut output).is_err());
        assert!(output.iter().all(|byte| *byte == 0x5a));
    }
    let mut output = [0x5a; 129];
    assert_eq!(
        encode_display_ready_into_v2(&ready_value(), &mut output).unwrap(),
        118
    );
    assert_eq!(&output[118..], &[0x5a; 11]);
    assert_eq!(
        format!("{:?}", reply(b"root", b"leaf")),
        "UntrustedDisplayBootstrapV2::Reply([REDACTED])"
    );
    assert_eq!(
        format!("{:?}", ready_value()),
        "UntrustedDisplayReadyV2([REDACTED])"
    );
    assert_eq!(format!("{DisplayWireErrorV2:?}"), "DisplayWireErrorV2");
}

#[test]
fn every_single_bit_mutation_is_refused_or_round_trips_without_normalization() {
    for bytes in [expected(1, b"root", b"leaf"), expected(2, b"root", b"leaf")] {
        for position in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[position] ^= 1 << bit;
                if let Ok(parsed) = decode_display_bootstrap_v2(&changed) {
                    assert_eq!(encode(&parsed), changed);
                }
            }
        }
    }
    let bytes = encoded_ready();
    for position in 0..bytes.len() {
        for bit in 0..8 {
            let mut changed = bytes.clone();
            changed[position] ^= 1 << bit;
            if let Ok(parsed) = decode_display_ready_v2(&changed) {
                let mut output = [0; 118];
                encode_display_ready_into_v2(&parsed, &mut output).unwrap();
                assert_eq!(output.as_slice(), changed);
            }
        }
    }
}

#[cfg(feature = "response-contract-evidence")]
#[test]
fn existing_v1_command_response_control_and_hello_decoders_reject_v2_records() {
    use wobbegong_secure_client_contract as contract;
    for bytes in [
        expected(1, b"r", b"l"),
        expected(2, b"r", b"l"),
        encoded_ready(),
    ] {
        assert!(
            contract::decode_canonical_command_v1(
                &bytes,
                contract::command::CommandDecodeLimitsV1::default()
            )
            .is_err()
        );
        assert!(
            contract::decode_canonical_response_v1(
                &bytes,
                contract::response::ResponseDecodeLimitsV1::default()
            )
            .is_err()
        );
        assert!(contract::decode_canonical_control_v1(&bytes, 1024).is_err());
        assert!(contract::decode_canonical_protocol_hello_v1(&bytes, 1024).is_err());
    }
}
