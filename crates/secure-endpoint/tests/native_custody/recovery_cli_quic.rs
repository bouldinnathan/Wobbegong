//! One failed route and one successful native application on a fresh connection.

use super::{accepted, hex, private_write, read_field, run, start};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer,
    KeyPair, KeyUsagePurpose, PKCS_ED25519,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufReader, Read},
    net::UdpSocket,
    path::Path,
    process::Command,
};

const READY: &str = "Private QUIC revocation listener ready at ";

struct Tls {
    ca: Certificate,
    leaf: Certificate,
    key: KeyPair,
}

impl Tls {
    fn new() -> Self {
        let signer = KeyPair::generate_for(&PKCS_ED25519).unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&signer).unwrap();
        let issuer = Issuer::from_params(&params, &signer);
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
        let leaf = params.signed_by(&key, &issuer).unwrap();
        Self { ca, leaf, key }
    }

    fn write(&self, peer: &Self, directory: &Path) {
        fs::create_dir(directory).unwrap();
        private_write(&directory.join("own.der"), self.leaf.der());
        private_write(
            &directory.join("own-key.der"),
            &zeroize::Zeroizing::new(self.key.serialize_der()),
        );
        private_write(&directory.join("peer-ca.der"), peer.ca.der());
        private_write(&directory.join("peer.der"), peer.leaf.der());
    }
}

fn path_config(
    local: &str,
    peer: &str,
    contact: (&str, &str),
    inbound: [u8; 32],
    outbound: [u8; 32],
) -> String {
    format!(
        "wobbegong.private-revocation-path.v1\nlocal={local}\npeer={peer}\ncontact_key={}\ncontact_device={}\ninbound_route={}\noutbound_route={}\n",
        contact.0,
        contact.1,
        hex(&inbound),
        hex(&outbound)
    )
}

pub(super) fn verify_path(
    root: &Path,
    configuration: &Path,
    source: (&str, &str),
    peer: (&str, &str),
    lost: &str,
) {
    let source_dir = root.join("revocation-path-source");
    let peer_dir = root.join("revocation-path-peer");
    let source_tls = Tls::new();
    let peer_tls = Tls::new();
    source_tls.write(&peer_tls, &source_dir);
    peer_tls.write(&source_tls, &peer_dir);
    let notice = accepted(run(
        configuration,
        "1",
        &[
            "export-revocation",
            "--contact-key",
            peer.0,
            "--contact-device",
            peer.1,
            "--lost-device",
            lost,
            "--request-receipt",
        ],
        &[],
    ));
    let digest = hex(&Sha256::digest(&notice.stdout).into());
    let pending = ["pending-revocations"];
    let expected = format!(
        "{digest} contact={} device={} lost={lost}\n",
        peer.0, peer.1
    );

    for (name, peer_inbound, should_apply) in [
        ("wrong-route", [13; 32], false),
        ("matching-route", [11; 32], true),
    ] {
        let peer_config = peer_dir.join(name);
        private_write(
            &peer_config,
            path_config("127.0.0.1:0", "127.0.0.1:0", source, peer_inbound, [12; 32]).as_bytes(),
        );
        let mut listener = start(
            configuration,
            "3",
            &[
                if should_apply {
                    "serve-revocations-over-quic"
                } else {
                    "receive-revocation-over-quic"
                },
                "--path-config",
                peer_config.to_str().unwrap(),
            ],
        );
        let mut output = BufReader::new(listener.stdout.take().unwrap());
        let address = read_field(&mut output, READY);
        let source_config = source_dir.join(name);
        // A listening service on the sender already owns its configured port.
        let source_listener = UdpSocket::bind("127.0.0.1:0").unwrap();
        let source_bind = source_listener.local_addr().unwrap();
        let source_contents =
            path_config(&source_bind.to_string(), &address, peer, [12; 32], [11; 32]);
        private_write(&source_config, source_contents.as_bytes());
        let source_config = source_config.to_str().unwrap();
        let retry = [
            "retry-revocations-over-quic",
            "--path-config",
            source_config,
            "--once",
        ];
        let sent = if should_apply {
            let send = [
                "send-revocation-over-quic",
                "--path-config",
                source_config,
                "--lost-device",
                lost,
            ];
            let sent = accepted(run(configuration, "1", &send, &[]));
            read_field(&mut output, "Revocation applied on this device.");
            accepted(run(configuration, "3", &["devices"], &[]));
            let repeat = accepted(run(configuration, "1", &send, &[]));
            assert_eq!(
                repeat.stdout,
                b"Verified application receipt for this notice.\n"
            );
            read_field(&mut output, "Revocation already applied on this device.");
            assert!(
                Command::new("kill")
                    .args(["-TERM", &listener.id().to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            sent
        } else {
            run(configuration, "1", &retry, &[])
        };
        let observed = listener.wait_with_output().unwrap();
        let mut remaining = String::new();
        output.read_to_string(&mut remaining).unwrap();
        if should_apply {
            assert_eq!(
                sent.stdout,
                b"Verified application receipt for this notice.\n"
            );
            accepted(observed);
        } else {
            assert!(!sent.status.success());
            assert!(
                String::from_utf8_lossy(&sent.stderr)
                    .contains("No application receipt was verified.")
            );
            assert!(!observed.status.success());
            assert!(remaining.is_empty());
            let deferred = accepted(run(configuration, "1", &retry, &[]));
            assert!(
                deferred
                    .stdout
                    .starts_with(b"Retry deferred until Unix milliseconds ")
            );
            assert_eq!(
                accepted(run(configuration, "1", &pending, &[])).stdout,
                expected.as_bytes()
            );
        }
    }
    assert_eq!(
        accepted(run(configuration, "1", &pending, &[])).stdout,
        b"No pending contact revocations.\n"
    );
}
