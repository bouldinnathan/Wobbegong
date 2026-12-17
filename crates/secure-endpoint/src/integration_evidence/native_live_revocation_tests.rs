//! One owner-bound exchange against a provisioned second disposable guest.

use super::{
    Driver, NativePrivateRevocationDeliveryV1, NativePrivateRevocationPathV1,
    NativePrivateRevocationReceptionV1,
};
use crate::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeFirstDeviceSessionV1, NativeLifecycleControllerV1,
    NativeLifecycleObservationV1,
};
use std::{path::PathBuf, rc::Rc, time::Duration};
use tokio::{task::LocalSet, time::timeout};
use wobbegong_carrier_api::OpaqueRouteHandle;
use wobbegong_carrier_quic::private_path::PeerCredentials;
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, ProfileSlotV1, SecretStoreHandle};
use zeroize::Zeroizing;

fn reception() -> NativePrivateRevocationReceptionV1 {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose, PKCS_ED25519,
    };

    let ca_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let leaf = || {
        let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::new(vec![
            wobbegong_carrier_quic::private_path::PRIVATE_PATH_SERVER_NAME.into(),
        ])
        .unwrap();
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        (params.signed_by(&key, &issuer).unwrap(), key)
    };
    let (own, key) = leaf();
    let (peer, _) = leaf();
    let credentials = PeerCredentials::new(
        own.der().to_vec(),
        Zeroizing::new(key.serialize_der()),
        ca.der().to_vec(),
        peer.der().to_vec(),
    )
    .unwrap();
    let path = NativePrivateRevocationPathV1::new(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        IdentityRoot::from_bytes(
            ed25519_dalek::SigningKey::from_bytes(&[5; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap(),
        DeviceId::from_bytes([7; 32]),
        OpaqueRouteHandle::from_opaque_bytes([11; 32]).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes([13; 32]).unwrap(),
        credentials,
    )
    .unwrap();
    NativePrivateRevocationReceptionV1::new(ProfileSlotV1::One, path)
}

#[tokio::test(flavor = "current_thread")]
async fn receiver_refuses_locked_owner_and_staged_credentials_bind_twice() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let reception = Rc::new(reception());
            let (owner, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(30)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            assert!(Driver::start_receiving(&local, &owner, Rc::clone(&reception)).is_err());
            let listener = reception.path.listen().unwrap();
            assert!(listener.local_addr().unwrap().ip().is_loopback());
            drop(listener);
            let listener = reception.path.listen().unwrap();
            assert!(listener.local_addr().unwrap().ip().is_loopback());
            drop(listener);
            owner.shutdown().await;
        })
        .await;
}

fn field(line: &str, key: &str) -> [u8; 32] {
    let value = line.strip_prefix(key).unwrap();
    assert_eq!(value.len(), 64);
    core::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
}

fn delivery() -> NativePrivateRevocationDeliveryV1 {
    let file = PathBuf::from(std::env::var_os("WOBBEGONG_LIVE_REVOCATION_FIXTURE_PATH").unwrap());
    assert!(file.is_absolute());
    let text = std::fs::read_to_string(&file).unwrap();
    let lines: Vec<_> = text.lines().collect();
    let [header, local, peer, contact, device, inbound, outbound] = lines.as_slice() else {
        panic!("one private fixture path required");
    };
    assert_eq!(*header, "wobbegong.private-revocation-path.v1");
    let dir = file.parent().unwrap();
    let load = |name| std::fs::read(dir.join(name)).unwrap();
    let credentials = PeerCredentials::new(
        load("own.der"),
        Zeroizing::new(load("own-key.der")),
        load("peer-ca.der"),
        load("peer.der"),
    )
    .unwrap();
    let path = NativePrivateRevocationPathV1::new(
        local.strip_prefix("local=").unwrap().parse().unwrap(),
        peer.strip_prefix("peer=").unwrap().parse().unwrap(),
        IdentityRoot::from_bytes(field(contact, "contact_key=")).unwrap(),
        DeviceId::from_bytes(field(device, "contact_device=")),
        OpaqueRouteHandle::from_opaque_bytes(field(inbound, "inbound_route=")).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes(field(outbound, "outbound_route=")).unwrap(),
        credentials,
    )
    .unwrap();
    NativePrivateRevocationDeliveryV1::new(ProfileSlotV1::One, vec![path]).unwrap()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires a provisioned disposable native vault, queued notice, and pinned remote receiver"]
async fn delivers_while_the_original_native_controller_owns_the_vault() {
    let root = super::super::super::recovery_tests::test_root("live-revocation-completed")
        .expect("private native custody fixture is required");
    let config = NativeRepositoryConfig::new(
        &root.join("owner.db"),
        SecretStoreHandle::from_opaque_bytes([197; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let local = LocalSet::new();
    local
        .run_until(async {
            let delivery = Rc::new(delivery());
            let (owner, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            assert!(Driver::start(&local, &owner, Rc::clone(&delivery)).is_err());

            let mut check = NativeFirstDeviceSessionV1::locked();
            check.unlock(config.clone()).await.unwrap();
            assert_eq!(
                check.pending_contact_revocations_v1().await.unwrap().len(),
                1
            );
            check.lock();
            owner.unlock(config.clone()).await.unwrap();
            assert!(check.unlock(config.clone()).await.is_err());
            let deadline = owner.status.borrow().idle_deadline;

            let mut driver = Driver::start(&local, &owner, delivery).unwrap();
            timeout(Duration::from_secs(30), driver.worker.as_mut().unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Unlocked);
            assert_eq!(owner.status.borrow().idle_deadline, deadline);
            owner.manifest().await.unwrap();
            drop(driver);
            owner.shutdown().await;

            check.unlock(config).await.unwrap();
            assert!(
                check
                    .pending_contact_revocations_v1()
                    .await
                    .unwrap()
                    .is_empty()
            );
            check.lock();
            println!("NATIVE_LIVE_PRIVATE_REVOCATION_EXACT_RECEIPT_OK");
        })
        .await;
}
