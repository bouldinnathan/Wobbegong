//! Opt-in test for two separate disposable guests on a private network.

#![cfg(feature = "experimental-private-network")]

use std::{env, fs, net::SocketAddr, path::PathBuf};

use wobbegong_carrier_api::{
    CarrierError, DurableOperationId, Lane, OpaqueRouteHandle, SealedSubmission,
};
use wobbegong_carrier_quic::private_path::{
    PeerCredentials, PrivateConnection, PrivateListener, RoutePair,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};
use zeroize::Zeroizing;

const ROUTE_SERVER: u8 = 41;
const ROUTE_CLIENT: u8 = 97;
const NOW: u64 = 1_000;
const FUTURE: u64 = NOW + 60_000;

fn route(byte: u8) -> OpaqueRouteHandle {
    OpaqueRouteHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn submission(route: u8, expiry: u64) -> SealedSubmission {
    // Deterministic opaque input as seen by the carrier. The transport does not
    // have the endpoint keys and performs no inner decryption in this test.
    let envelope = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            [route; 32],
            vec![route ^ 0x38; 60 * 1024],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::from_canonical_ciphertext(
        DurableOperationId::from_opaque_bytes([route + 1; 32]).unwrap(),
        envelope.as_bytes(),
    )
    .unwrap()
}

fn address(name: &str) -> SocketAddr {
    env::var(name)
        .expect(name)
        .parse()
        .expect("explicit private socket")
}

#[tokio::test]
#[ignore = "requires the paired private-network guest and separately provisioned route credentials"]
async fn private_guest_path() {
    let mode = env::var("WBG_QUIC_TEST_MODE").unwrap();
    let local = address("WBG_QUIC_TEST_LOCAL");
    let peer = address("WBG_QUIC_TEST_PEER");
    let directory = PathBuf::from(env::var_os("WBG_QUIC_TEST_CREDENTIALS").unwrap());
    let input = |name| fs::read(directory.join(name)).unwrap();
    let peer_pin = if mode == "reject-server" {
        "wrong-peer.der"
    } else {
        "peer.der"
    };
    let credentials = PeerCredentials::new(
        input("own.der"),
        Zeroizing::new(input("own-key.der")),
        input("peer-ca.der"),
        input(peer_pin),
    )
    .unwrap();
    let pair = |out, inbound| RoutePair::new(route(out), route(inbound)).unwrap();
    if matches!(mode.as_str(), "listen" | "listen-rejection") {
        let listener = PrivateListener::bind(
            local,
            peer.ip(),
            credentials,
            pair(ROUTE_CLIENT, ROUTE_SERVER),
        )
        .unwrap();
        assert_eq!(listener.local_addr().unwrap(), local);
        println!("PINNED_QUIC_LISTEN_READY");
        let mut connection = listener.accept().await.unwrap();
        if mode == "listen-rejection" {
            assert!(connection.receive(NOW).await.is_err());
            println!("PINNED_QUIC_NO_SUBMISSION");
        } else {
            assert_eq!(
                connection.receive(NOW).await.unwrap(),
                submission(ROUTE_SERVER, FUTURE)
            );
            connection
                .send(&submission(ROUTE_CLIENT, FUTURE), NOW)
                .await
                .unwrap();
            connection.wait_for_peer_close().await.unwrap();
            println!("PINNED_QUIC_LISTENER_EXCHANGED");
        }
        connection.close().await;
    } else {
        let connection =
            PrivateConnection::dial(local, peer, credentials, pair(ROUTE_SERVER, ROUTE_CLIENT))
                .await;
        if mode == "reject-server" {
            assert!(matches!(
                connection,
                Err(CarrierError::AuthenticationFailed)
            ));
            println!("PINNED_QUIC_WRONG_LEAF_REJECTED");
            return;
        }
        assert_eq!(mode, "dial");
        let mut connection = connection.unwrap();
        assert_eq!(
            connection
                .send(&submission(ROUTE_CLIENT, FUTURE), NOW)
                .await,
            Err(CarrierError::EnvelopeFieldMismatch)
        );
        assert_eq!(
            connection.send(&submission(ROUTE_SERVER, NOW), NOW).await,
            Err(CarrierError::Expired)
        );
        connection
            .send(&submission(ROUTE_SERVER, FUTURE), NOW)
            .await
            .unwrap();
        assert_eq!(
            connection.receive(NOW).await.unwrap(),
            submission(ROUTE_CLIENT, FUTURE)
        );
        connection.close().await;
        println!("PINNED_QUIC_CLIENT_EXCHANGED");
    }
}
