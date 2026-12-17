//! Optional `quinn` QUIC transport helper enforcing `SealedEnvelope` wire framing.
//!
//! Carrier TLS 1.3 provides opportunistic UDP transport framing only. WBG0
//! envelopes protect routed content; bootstrap replies prove the advertised hop
//! key, and callers may pin that key. TLS certificates are not peer identity,
//! and this optional helper has no public-network admission.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use quinn::{ClientConfig, Endpoint, IdleTimeout, ServerConfig, TransportConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

use crate::error::{OverlayError, Result};

/// Fixed SNI server name used on carrier QUIC handshakes (no peer identity leaked in SNI).
pub const QUIC_CARRIER_SNI: &str = "wbg0.overlay";

/// Builds a dual-role (server + client) `quinn::Endpoint` bound to `bind_addr`.
///
/// # Errors
///
/// Returns [`OverlayError::Transport`] if certificate generation, TLS configuration,
/// or UDP socket binding fails.
pub fn bind_quic_endpoint(bind_addr: SocketAddr) -> Result<Endpoint> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let certified = rcgen::generate_simple_self_signed(vec![QUIC_CARRIER_SNI.to_string()])
        .map_err(|_| OverlayError::Transport("quic self-signed cert generation failed"))?;
    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let mut transport = TransportConfig::default();
    if let Ok(idle) = IdleTimeout::try_from(Duration::from_secs(15)) {
        transport.max_idle_timeout(Some(idle));
    }
    let transport_arc = Arc::new(transport);

    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| OverlayError::Transport("quic server tls13 config failed"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|_| OverlayError::Transport("quic server cert install failed"))?;

    let quic_server_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
        .map_err(|_| OverlayError::Transport("quic server crypto conversion failed"))?;
    let mut server_cfg = ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    server_cfg.transport_config(Arc::clone(&transport_arc));

    let client_tls = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| OverlayError::Transport("quic client tls13 config failed"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CarrierTlsVerifier(provider)))
        .with_no_client_auth();

    let quic_client_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|_| OverlayError::Transport("quic client crypto conversion failed"))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_client_crypto));
    client_cfg.transport_config(transport_arc);

    let mut endpoint = Endpoint::server(server_cfg, bind_addr)
        .map_err(|_| OverlayError::Transport("quic udp bind failed"))?;
    endpoint.set_default_client_config(client_cfg);
    Ok(endpoint)
}

#[derive(Debug)]
struct CarrierTlsVerifier(Arc<CryptoProvider>);

impl ServerCertVerifier for CarrierTlsVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
