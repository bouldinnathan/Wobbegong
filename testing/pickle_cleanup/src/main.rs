//! Isolated original/candidate comparison. Inputs are fresh synthetic fixtures.
use zeroize::Zeroizing;

const KEY: [u8; 32] = [37; 32];
const MARKER: &[u8] = b"WOBBEGONG_PUBLIC_PICKLE_CLEANUP_MARKER_20261016_0123456789";

fn finish_json(json: &mut Vec<u8>) {
    assert_eq!(json.pop(), Some(b'}'));
    assert!(json.len() + MARKER.len() + 32 < json.capacity());
    json.extend_from_slice(b",\"cleanup_probe\":\"");
    json.extend_from_slice(MARKER);
    json.extend_from_slice(b"\"}");
}

fn account_json() -> Zeroizing<Vec<u8>> {
    let mut account = reference::olm::Account::new();
    account.generate_one_time_keys(4);
    let mut json = Zeroizing::new(Vec::with_capacity(64 * 1024));
    serde_json::to_writer(&mut *json, &account.pickle()).unwrap();
    finish_json(&mut json);
    json
}

fn session_json() -> Zeroizing<Vec<u8>> {
    let alice = reference::olm::Account::new();
    let mut bob = reference::olm::Account::new();
    bob.generate_one_time_keys(1);
    let key = *bob.one_time_keys().values().next().unwrap();
    let session = alice
        .create_outbound_session(
            reference::olm::SessionConfig::version_1(),
            bob.curve25519_key(),
            key,
        )
        .unwrap();
    let mut json = Zeroizing::new(Vec::with_capacity(64 * 1024));
    serde_json::to_writer(&mut *json, &session.pickle()).unwrap();
    finish_json(&mut json);
    json
}

fn malformed_json() -> Zeroizing<Vec<u8>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    bytes.extend_from_slice(b"{\"cleanup_probe\":\"");
    bytes.extend_from_slice(MARKER);
    bytes.extend_from_slice(b"\",\"signing_key\":");
    bytes
}

fn encoded(case: &str) -> String {
    let cipher = reference::hazmat::Cipher::new_pickle(&KEY);
    let plaintext = match case {
        "account" => account_json(),
        "session" => session_json(),
        _ => malformed_json(),
    };
    let mut encrypted = cipher.encrypt_pickle(&plaintext);
    assert_eq!(
        encrypted,
        candidate::hazmat::Cipher::new_pickle(&KEY).encrypt_pickle(&plaintext)
    );
    if case == "bad-mac" {
        *encrypted.last_mut().unwrap() ^= 1;
    } else if case == "truncated" {
        encrypted.truncate(7);
    } else if case == "padding" {
        let mut plain = Zeroizing::new(Vec::with_capacity(256));
        plain.extend_from_slice(MARKER);
        plain.resize(128, b'x');
        encrypted = cipher.encrypt(&plain);
        // The final block is all 0x10 padding. Flip its final byte to zero
        // through the preceding CBC block, then authenticate the modified bytes.
        // The public marker is in earlier, unaffected plaintext blocks.
        let last_previous = encrypted.len() - 17;
        encrypted[last_previous] ^= 16;
        encrypted.extend_from_slice(&cipher.mac(&encrypted).truncate());
    }
    reference::base64_encode(encrypted)
}

macro_rules! implementation {
    ($module:ident, $library:ident) => {
        mod $module {
            use super::*;
            pub fn run(case: &str, encrypted: &str) {
                if case == "session" {
                    let pickle =
                        $library::olm::SessionPickle::from_encrypted(encrypted, &KEY).unwrap();
                    let restored = $library::olm::Session::from_pickle(pickle);
                    let original = reference::olm::Session::from_pickle(
                        reference::olm::SessionPickle::from_encrypted(encrypted, &KEY).unwrap(),
                    );
                    assert_eq!(restored.session_id(), original.session_id());
                    assert_eq!(
                        restored.pickle().encrypt(&KEY),
                        original.pickle().encrypt(&KEY)
                    );
                } else {
                    let wrong = [38; 32];
                    let key = if case == "wrong-key" { &wrong } else { &KEY };
                    let result = $library::olm::AccountPickle::from_encrypted(encrypted, key);
                    match case {
                        "account" => {
                            let restored = $library::olm::Account::from_pickle(result.unwrap());
                            let original = reference::olm::Account::from_pickle(
                                reference::olm::AccountPickle::from_encrypted(encrypted, &KEY)
                                    .unwrap(),
                            );
                            assert_eq!(
                                restored.curve25519_key().to_bytes(),
                                original.curve25519_key().to_bytes()
                            );
                            assert_eq!(restored.stored_one_time_key_count(), 4);
                            assert_eq!(
                                restored.pickle().encrypt(&KEY),
                                original.pickle().encrypt(&KEY)
                            );
                        }
                        "json" => assert!(matches!(
                            result,
                            Err($library::PickleError::Serialization(_))
                        )),
                        "padding" | "bad-mac" | "wrong-key" | "truncated" => {
                            assert!(matches!(result, Err($library::PickleError::Decryption(_))));
                        }
                        _ => panic!("unknown fixed fixture"),
                    }
                }
            }
        }
    };
}
implementation!(original, reference);
implementation!(patched, candidate);

fn exchange() {
    let alice = reference::olm::Account::new();
    let mut bob = candidate::olm::Account::new();
    bob.generate_one_time_keys(1);
    let key = *bob.one_time_keys().values().next().unwrap();
    let mut sender = alice
        .create_outbound_session(
            reference::olm::SessionConfig::version_1(),
            reference::Curve25519PublicKey::from_bytes(bob.curve25519_key().to_bytes()),
            reference::Curve25519PublicKey::from_bytes(key.to_bytes()),
        )
        .unwrap();
    let request = sender.encrypt(b"fixed cross-build fixture").unwrap();
    let (kind, bytes) = request.to_parts();
    let candidate::olm::OlmMessage::PreKey(request) =
        candidate::olm::OlmMessage::from_parts(kind, &bytes).unwrap()
    else {
        panic!("prekey expected")
    };
    let mut received = bob
        .create_inbound_session(
            candidate::olm::SessionConfig::version_1(),
            candidate::Curve25519PublicKey::from_bytes(alice.curve25519_key().to_bytes()),
            &request,
        )
        .unwrap();
    assert_eq!(received.plaintext, b"fixed cross-build fixture");
    let response = received
        .session
        .encrypt(b"fixed cross-build reply")
        .unwrap();
    let (kind, bytes) = response.to_parts();
    let response = reference::olm::OlmMessage::from_parts(kind, &bytes).unwrap();
    assert_eq!(
        sender.decrypt(&response).unwrap(),
        b"fixed cross-build reply"
    );
    println!("exchange=passed");
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    if args.as_slice().get(1).map(String::as_str) == Some("exchange") {
        assert_eq!(args.len(), 2);
        exchange();
        return;
    }
    assert_eq!(args.len(), 3);
    let implementation = args[1].as_str();
    let case = args[2].as_str();
    assert!(
        [
            "account",
            "session",
            "json",
            "padding",
            "bad-mac",
            "wrong-key",
            "truncated"
        ]
        .contains(&case)
    );
    let encrypted = encoded(case);
    match implementation {
        "original" => original::run(case, &encrypted),
        "patched" => patched::run(case, &encrypted),
        _ => panic!("unknown fixed implementation"),
    }
    println!("fixture={implementation}:{case}:passed");
}
