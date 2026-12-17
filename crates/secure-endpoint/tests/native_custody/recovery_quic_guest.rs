//! Local setup and vault readback for a two-guest recovery CLI exchange.

use super::{config, harness_root, path, wait_for_handle_release};
use sha2::{Digest, Sha256};
use std::{
    env,
    fmt::Write as _,
    fs::OpenOptions,
    io::{Read, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use wobbegong_secure_endpoint::{
    ExpiryBucket,
    integration_evidence::{
        ContactInviteRequestV1, MAX_CONTACT_INVITE_BYTES_V1, NativeFirstDeviceSessionV1,
        OwnedContactPinRequestV1, decode_canonical_contact_invite_v1,
        encode_canonical_contact_invite_v1,
    },
};
use wobbegong_secure_identity::{
    DeviceId, IdentityRoot, InviteDirectionV1, VerifiedContact, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, MAX_IDENTITY_HISTORY_BYTES_V2, decode_canonical_identity_history_v2,
};
use wobbegong_secure_repository_linux::SecretStoreHandle;

const HANDLE: [u8; 32] = [197; 32];
const REPLACEMENT: [u8; 32] = [198; 32];
const BUCKET: u64 = 10;

fn encode_hex(bytes: &[u8; 32]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(&mut output, "{byte:02x}").unwrap();
            output
        })
}

fn decode_hex(text: &str) -> [u8; 32] {
    assert!(text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let mut bytes = [0; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap();
    }
    bytes
}

fn write(root: &Path, name: &str, data: &[u8]) {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path(root, name))
        .unwrap()
        .write_all(data)
        .unwrap();
}

fn read(root: &Path, name: &str, limit: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    std::fs::File::open(path(root, name))
        .unwrap()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(!bytes.is_empty() && bytes.len() <= limit);
    bytes
}

fn verify_peer(root: &Path) -> (VerifiedContact, CanonicalIdentityHistoryV2) {
    // The operator passes the root separately from the signed history and invite.
    let peer = IdentityRoot::from_bytes(decode_hex(
        &env::var("WOBBEGONG_QUIC_GUEST_PEER_ROOT").unwrap(),
    ))
    .unwrap();
    let invite = read(root, "peer-invite.bin", MAX_CONTACT_INVITE_BYTES_V1);
    let invite = decode_canonical_contact_invite_v1(&invite, MAX_CONTACT_INVITE_BYTES_V1)
        .unwrap()
        .to_invite();
    let verified = verify_expiring_contact_v1(
        peer,
        peer.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        BUCKET,
    )
    .unwrap();
    let history = read(root, "peer-history.bin", MAX_IDENTITY_HISTORY_BYTES_V2);
    let history = decode_canonical_identity_history_v2(&history, Default::default()).unwrap();
    assert_eq!(history.current_manifest().manifest().identity_root(), peer);
    (verified, history)
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a disposable native vault on each guest and explicit public fixture handoff"]
async fn prepare_or_check_guest() {
    let root =
        harness_root().expect("use the explicit private native harness on a disposable guest");
    let phase = env::var("WOBBEGONG_QUIC_GUEST_PHASE").unwrap();
    let database = path(&root, "owner.db");
    let profile = config(
        &database,
        SecretStoreHandle::from_opaque_bytes(HANDLE).unwrap(),
    );
    let mut owner = NativeFirstDeviceSessionV1::locked();

    if phase == "initialize" {
        owner.create(profile).await.unwrap();
        let invite = owner
            .issue_contact_invite_v1(
                &ContactInviteRequestV1::new(
                    ExpiryBucket::new(BUCKET).unwrap(),
                    ExpiryBucket::new(BUCKET + 1).unwrap(),
                    InviteDirectionV1::Offer,
                )
                .unwrap(),
            )
            .await
            .unwrap();
        write(
            &root,
            "own-invite.bin",
            encode_canonical_contact_invite_v1(&invite).as_bytes(),
        );
        let launcher = format!(
            "wobbegong.native-profile-launcher.v1\nclient=/private/wbg-fixture\nwayland=/private/wayland-0\nidle_seconds=60\nslot1=open-existing:1:1:{}:{}\nslot2=open-recovered:1:1:{}:{}\nslot3=unused\nslot4=unused\n",
            encode_hex(&HANDLE),
            database.display(),
            encode_hex(&REPLACEMENT),
            path(&root, "replacement.db").display()
        );
        write(&root, "recovery.conf", launcher.as_bytes());
        let current = owner.manifest().await.unwrap();
        println!(
            "QUIC_GUEST_ROOT {}",
            encode_hex(&current.identity_root().to_bytes())
        );
        println!(
            "QUIC_GUEST_DEVICE {}",
            encode_hex(&current.devices().next().unwrap().0.to_bytes())
        );
    } else {
        owner.unlock(profile).await.unwrap();
        match phase.as_str() {
            "publish" => {
                let history = owner.identity_history().await.unwrap();
                write(&root, "own-history.bin", history.as_bytes());
            }
            "pin" => {
                let (peer, history) = verify_peer(&root);
                let request = OwnedContactPinRequestV1::new(peer, &history, None).unwrap();
                assert!(
                    owner
                        .pin_contact_history_v2(&request)
                        .await
                        .unwrap()
                        .contract_commit()
                        .is_some()
                );
            }
            "check" => {
                let (peer, _) = verify_peer(&root);
                let pinned = owner
                    .pinned_contact_history_v2(peer)
                    .await
                    .unwrap()
                    .unwrap();
                let expected = decode_hex(&env::var("WOBBEGONG_QUIC_GUEST_PIN_SHA256").unwrap());
                let lost = DeviceId::from_bytes(decode_hex(
                    &env::var("WOBBEGONG_QUIC_GUEST_LOST").unwrap(),
                ));
                let revoked = match env::var("WOBBEGONG_QUIC_GUEST_REVOKED").unwrap().as_str() {
                    "0" => false,
                    "1" => true,
                    _ => panic!("expected an explicit revocation state"),
                };
                assert_eq!(
                    <[u8; 32]>::from(Sha256::digest(pinned.as_bytes())),
                    expected
                );
                assert_eq!(
                    pinned
                        .current_manifest()
                        .manifest()
                        .device(lost)
                        .unwrap()
                        .is_revoked(),
                    revoked
                );
            }
            _ => panic!("unknown private guest test phase"),
        }
    }
    owner.lock();
    wait_for_handle_release(HANDLE).await;
    println!("QUIC_GUEST_PHASE_OK {phase}");
}
