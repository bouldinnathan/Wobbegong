//! Public test keys and fixed OpenSSL fixtures only; no product constructor.
//! The live child-process exchange must run through the bounded Python runner.

use super::*;
use hpke::{OpModeR, single_shot_open};
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const VECTORS: &str = include_str!("../../../../testing/crypto_interop/path_hpke.v1.txt");
const SK: &str = "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8";
const PK: &str = "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d";
const SIZES: [usize; 3] = [1, 257, MAX_PATH_INNER_BYTES_V1];
const COUNTS: [usize; 3] = [254, 510, 257];

struct Fixture {
    info: Vec<u8>,
    aad: Vec<u8>,
    frame: Vec<u8>,
}

fn same(actual: impl AsRef<[u8]>, expected: impl AsRef<[u8]>) {
    // Even fixture failures must not dump potentially enormous byte vectors.
    let equal = actual.as_ref() == expected.as_ref();
    assert!(equal, "public fixture bytes differ");
}

fn hex(value: &str, limit: usize) -> Result<Vec<u8>, ()> {
    if value.is_empty() || value.len() > limit * 2 {
        return Err(());
    }
    let (pairs, rest) = value.as_bytes().as_chunks::<2>();
    if !rest.is_empty() {
        return Err(());
    }
    pairs
        .iter()
        .map(|pair| {
            let digit = |byte: u8| match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err(()),
            };
            Ok(digit(pair[0])? * 16 + digit(pair[1])?)
        })
        .collect()
}

fn parse(value: &str) -> Result<Vec<Fixture>, ()> {
    if value.len() > 140_000 || !value.ends_with('\n') || value.contains('\r') {
        return Err(());
    }
    let lines: Vec<_> = value.split_terminator('\n').collect();
    if lines.len() != 5
        || lines[0] != "wobbegong-path-hpke-interop-v1"
        || lines[1] != "public-test-data-only"
    {
        return Err(());
    }
    let mut cases = Vec::new();
    for (id, line) in lines[2..].iter().enumerate() {
        let fields: Vec<_> = line.split(' ').collect();
        if fields.len() != 4 || fields[0] != format!("case{id}") {
            return Err(());
        }
        let info = hex(fields[1], 90)?;
        let aad = hex(fields[2], 109)?;
        let frame = hex(fields[3], MAX_PATH_HPKE_FRAME_BYTES_V1)?;
        if info.len() != 90 || aad.len() != 109 {
            return Err(());
        }
        cases.push(Fixture { info, aad, frame });
    }
    Ok(cases)
}

fn descriptor(id: usize) -> (CarrierOperationId, RecipientRoute) {
    let epochs = [0x0102_0304_0506_0708, 0x8877_6655_4433_2211, u64::MAX];
    let expiries = [0x1122_3344_5566_7788, 0xfedc_ba98_7654_3210, u64::MAX];
    let tag = u8::try_from(id).unwrap();
    let route = RecipientRoute::from_parts(
        DeviceId::from_bytes([0x71 + tag; 32]),
        hex(PK, 32).unwrap().try_into().unwrap(),
        epochs[id],
        if id == 1 {
            RouteDirection::Inbound
        } else {
            RouteDirection::Outbound
        },
        crate::OpaqueRouteHandle::from_bytes([0x51 + tag; 32]),
        crate::Lane::Standard,
        ExpiryBucket::new(expiries[id]).unwrap(),
    )
    .unwrap();
    (
        CarrierOperationId::from_opaque_bytes([0x31 + tag; 32]).unwrap(),
        route,
    )
}

fn plaintext(id: usize) -> Vec<u8> {
    (0..SIZES[id])
        .map(|i| u8::try_from((i * 73 + id * 17) % 256).unwrap())
        .collect()
}

fn open(
    key: &[u8],
    enc: &[u8],
    info: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, hpke::HpkeError> {
    let key = <RouteKem as KemTrait>::PrivateKey::from_bytes(key)?;
    let enc = <RouteKem as KemTrait>::EncappedKey::from_bytes(enc)?;
    single_shot_open::<RouteAead, RouteKdf, RouteKem>(&OpModeR::Base, &key, &enc, info, ct, aad)
}

#[test]
fn published_openssl_path_vectors_decrypt() {
    let cases = parse(VECTORS).unwrap();
    let key = <RouteKem as KemTrait>::PrivateKey::from_bytes(&hex(SK, 32).unwrap()).unwrap();
    same(
        RouteKem::sk_to_pk(&key).to_bytes().as_slice(),
        hex(PK, 32).unwrap(),
    );
    for (id, case) in cases.iter().enumerate() {
        let (operation, route) = descriptor(id);
        same(route_info(&route), &case.info);
        same(route_aad(operation, &route), &case.aad);
        let frame =
            decode_canonical_path_hpke_frame_v1(&case.frame, MAX_PATH_HPKE_FRAME_BYTES_V1).unwrap();
        same(
            open(
                &hex(SK, 32).unwrap(),
                &frame.encapsulated_key(),
                &case.info,
                &case.aad,
                frame.ciphertext(),
            )
            .unwrap(),
            plaintext(id),
        );
        same(
            encode_path_hpke_frame_v1(frame.encapsulated_key(), frame.ciphertext())
                .unwrap()
                .as_bytes(),
            &case.frame,
        );
        assert_eq!(
            case.frame.len(),
            [55, 312, MAX_PATH_HPKE_FRAME_BYTES_V1][id]
        );
    }
}

#[test]
fn published_openssl_path_tampering_is_rejected() {
    for (id, case) in parse(VECTORS).unwrap().iter().enumerate() {
        let key = hex(SK, 32).unwrap();
        let frame =
            decode_canonical_path_hpke_frame_v1(&case.frame, MAX_PATH_HPKE_FRAME_BYTES_V1).unwrap();
        let mut enc = frame.encapsulated_key();
        let mut ct = frame.ciphertext().to_vec();
        let mut info = case.info.clone();
        let mut aad = case.aad.clone();
        let mut count = 0;
        let mut refuse = |key: &[u8], enc: &[u8], info: &[u8], aad: &[u8], ct: &[u8]| {
            assert!(
                open(key, enc, info, aad, ct).is_err(),
                "tamper was not rejected"
            );
            count += 1;
        };
        for offset in 0..info.len() {
            info[offset] ^= 1;
            refuse(&key, &enc, &info, &aad, &ct);
            info[offset] ^= 1;
        }
        for offset in 0..aad.len() {
            aad[offset] ^= 1;
            refuse(&key, &enc, &info, &aad, &ct);
            aad[offset] ^= 1;
        }
        for offset in 0..enc.len() {
            enc[offset] ^= 1;
            refuse(&key, &enc, &info, &aad, &ct);
            enc[offset] ^= 1;
        }
        for offset in 0..ct.len() {
            if ct.len() > 512 && offset >= 2 && offset != ct.len() / 2 && offset < ct.len() - 17 {
                continue;
            }
            ct[offset] ^= 1;
            refuse(&key, &enc, &info, &aad, &ct);
            ct[offset] ^= 1;
        }
        refuse(&[0x99; 32], &enc, &info, &aad, &ct);
        refuse(&key, &enc, &info, &aad, &ct[..ct.len() - 1]);
        ct.push(0);
        refuse(&key, &enc, &info, &aad, &ct);
        ct.pop();
        let mut legacy = info.clone();
        legacy.drain(31..33);
        refuse(&key, &enc, &legacy, &aad, &ct);
        let mut legacy = aad.clone();
        legacy.drain(30..32);
        refuse(&key, &enc, &info, &legacy, &ct);
        info[81] ^= 3;
        refuse(&key, &enc, &info, &aad, &ct);
        assert_eq!(count, COUNTS[id]);
    }
}

#[test]
fn interop_fixture_admission_and_frame_bounds_are_strict() {
    assert!(parse(&VECTORS.replace("case1 ", "case0 ")).is_err());
    assert!(parse(&VECTORS.replace('\n', "\r\n")).is_err());
    assert!(parse(&VECTORS.to_uppercase()).is_err());
    assert!(parse(&format!("{VECTORS}\n")).is_err());
    assert!(parse(&"a".repeat(140_001)).is_err());
    assert!(hex("a", 32).is_err());
    assert!(hex("ff ", 32).is_err());
    for (id, case) in parse(VECTORS).unwrap().iter().enumerate() {
        let (operation, route) = descriptor(id);
        assert!(wrap_route(operation, &route, &[]).is_err());
        assert!(wrap_route(operation, &route, &vec![0; MAX_PATH_INNER_BYTES_V1 + 1]).is_err());
        let mut wrong = case.frame.clone();
        wrong[2] = 24;
        assert!(decode_canonical_path_hpke_frame_v1(&wrong, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err());
        assert!(decode_canonical_path_hpke_frame_v1(&case.frame, case.frame.len() - 1).is_err());
        let mut trailing = case.frame.clone();
        trailing.push(0);
        assert!(
            decode_canonical_path_hpke_frame_v1(&trailing, MAX_PATH_HPKE_FRAME_BYTES_V1).is_err()
        );
    }
}

fn exchange(driver: &Path, mode: &str, input: &[u8], maximum: usize) -> Vec<u8> {
    // The enclosing opt-in Python runner supervises this entire process group.
    // Trust is explicit: a freshly compiled, caller-owned fixture executable.
    let mut child = Command::new(driver)
        .arg(mode)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let mut result = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(u64::try_from(maximum + 1).unwrap())
        .read_to_end(&mut result)
        .unwrap();
    assert!(result.len() <= maximum, "fixture output exceeded limit");
    assert!(child.wait().unwrap().success(), "fixture refused exchange");
    result
}

#[test]
#[ignore = "requires the bounded run_path_hpke_interop.py native OpenSSL runner"]
fn openssl_path_exchange() {
    let driver =
        std::env::var_os("WOBBEGONG_HPKE_INTEROP_DRIVER").expect("native fixture required");
    let driver = Path::new(&driver);
    assert!(
        driver.is_absolute() && driver.is_file() && !driver.is_symlink(),
        "invalid fixture executable"
    );
    same(
        exchange(driver, "known-answer", &[], 64),
        b"hpke-rfc9180-a1.1-v1:2\n",
    );
    for (id, case) in parse(VECTORS).unwrap().iter().enumerate() {
        same(
            exchange(
                driver,
                &format!("seal-{id}"),
                &[],
                MAX_PATH_HPKE_FRAME_BYTES_V1,
            ),
            &case.frame,
        );
        let (operation, route) = descriptor(id);
        let frame = wrap_route(operation, &route, &plaintext(id)).unwrap();
        let parsed =
            decode_canonical_path_hpke_frame_v1(&frame, MAX_PATH_HPKE_FRAME_BYTES_V1).unwrap();
        same(
            open(
                &hex(SK, 32).unwrap(),
                &parsed.encapsulated_key(),
                &case.info,
                &case.aad,
                parsed.ciphertext(),
            )
            .unwrap(),
            plaintext(id),
        );
        same(
            exchange(driver, &format!("open-{id}"), &frame, 64),
            format!("hpke-open-v1:{id}:{}\n", COUNTS[id]).as_bytes(),
        );
    }
    const {
        assert!(!PRODUCTION_REMOTE_SEND_ENABLED);
    }
    println!("\nwobbegong-path-hpke-interop-v1:3:1021");
}
