//! One explicitly configured, mutually authenticated development path.
//!
//! This connection owns only route credentials and opaque submissions. It has
//! no endpoint keys, application delivery authority, discovery, or public bind.

use std::{
    marker::PhantomData,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use quinn::{
    ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig, VarInt,
    crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig},
};
use rustls::{
    NoKeyLog, RootCertStore,
    client::Resumption,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
};
use tokio::time::timeout;
use wobbegong_carrier_api::{
    CarrierError, DurableOperationId, MAX_WHOLE_WIRE_BYTES_V1, OpaqueRouteHandle, SealedSubmission,
};
use zeroize::Zeroizing;

/// Fixed TLS name for the private path. It carries no contact information.
pub const PRIVATE_PATH_SERVER_NAME: &str = "wobbegong-quic.invalid";
const ALPN: &[u8] = b"wobbegong-native-carrier-evidence/1";
const DEADLINE: Duration = Duration::from_secs(12);
const MAX_DER: usize = 4096;
const OPERATION_BYTES: usize = 32;
const MAX_FRAME: usize = OPERATION_BYTES + MAX_WHOLE_WIRE_BYTES_V1;
const ACCEPTED: [u8; 1] = [1];

/// Only the two opaque envelope routes for this connection.
#[derive(Clone, Copy)]
pub struct RoutePair {
    outbound: OpaqueRouteHandle,
    inbound: OpaqueRouteHandle,
}

impl RoutePair {
    /// Binds separate directions to their route handles supplied by the owner.
    /// # Errors
    /// Rejects using the same handle in both directions.
    pub fn new(
        outbound: OpaqueRouteHandle,
        inbound: OpaqueRouteHandle,
    ) -> Result<Self, CarrierError> {
        if outbound == inbound {
            return Err(CarrierError::InvalidRouteHandle);
        }
        Ok(Self { outbound, inbound })
    }
}

/// Dedicated transport identity and the one provisioned peer's public trust material.
/// This stays inside the carrier process. There is no key export or debug output.
#[derive(Clone)]
pub struct PeerCredentials {
    own_certificate: CertificateDer<'static>,
    own_key: Zeroizing<Vec<u8>>,
    peer_ca: CertificateDer<'static>,
    peer_pin: CertificateDer<'static>,
}

impl PeerCredentials {
    /// Loads bounded DER from the carrier's dedicated credential slot.
    /// # Errors
    /// Rejects out-of-bounds and non-distinct certificate roles. TLS validates DER and proofs.
    pub fn new(
        own_certificate: Vec<u8>,
        own_key_pkcs8: Zeroizing<Vec<u8>>,
        peer_ca: Vec<u8>,
        peer_pin: Vec<u8>,
    ) -> Result<Self, CarrierError> {
        if [&own_certificate, &peer_ca, &peer_pin, &*own_key_pkcs8]
            .iter()
            .any(|material| material.is_empty() || material.len() > MAX_DER)
            || own_certificate == peer_pin
            || own_certificate == peer_ca
            || peer_pin == peer_ca
        {
            return Err(CarrierError::AuthenticationFailed);
        }
        Ok(Self {
            own_certificate: own_certificate.into(),
            own_key: own_key_pkcs8,
            peer_ca: peer_ca.into(),
            peer_pin: peer_pin.into(),
        })
    }

    fn own_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.own_key.to_vec()))
    }

    fn peer_roots(&self) -> Result<RootCertStore, CarrierError> {
        let mut roots = RootCertStore::empty();
        roots
            .add(self.peer_ca.clone())
            .map_err(|_| CarrierError::AuthenticationFailed)?;
        Ok(roots)
    }

    fn client_config(&self) -> Result<ClientConfig, CarrierError> {
        let rejected = CarrierError::AuthenticationFailed;
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| rejected)?
            .with_root_certificates(self.peer_roots()?)
            .with_client_auth_cert(vec![self.own_certificate.clone()], self.own_key())
            .map_err(|_| rejected)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.check_selected_alpn = true;
        tls.resumption = Resumption::disabled();
        tls.enable_early_data = false;
        tls.enable_sni = false;
        tls.key_log = Arc::new(NoKeyLog);
        tls.cert_compressors.clear();
        tls.cert_decompressors.clear();
        let mut config = ClientConfig::new(Arc::new(
            QuicClientConfig::try_from(tls).map_err(|_| rejected)?,
        ));
        config.transport_config(transport());
        Ok(config)
    }

    fn server_config(&self) -> Result<ServerConfig, CarrierError> {
        let rejected = CarrierError::AuthenticationFailed;
        let provider = provider();
        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(self.peer_roots()?),
            provider.clone(),
        )
        .build()
        .map_err(|_| rejected)?;
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| rejected)?
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.own_certificate.clone()], self.own_key())
            .map_err(|_| rejected)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        tls.session_storage = Arc::new(NoServerSessionStorage {});
        tls.send_tls13_tickets = 0;
        tls.max_tls13_tickets = 0;
        tls.max_early_data_size = 0;
        tls.send_half_rtt_data = false;
        tls.key_log = Arc::new(NoKeyLog);
        tls.cert_compressors.clear();
        tls.cert_decompressors.clear();
        let mut config = ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls).map_err(|_| rejected)?,
        ));
        config.transport_config(transport());
        config.migration(false);
        config.max_incoming(4);
        config.incoming_buffer_size(16 * 1024);
        config.incoming_buffer_size_total(64 * 1024);
        Ok(config)
    }
}

/// An explicitly bound listener for one pinned peer.
pub struct PrivateListener {
    endpoint: Endpoint,
    peer_ip: IpAddr,
    peer_pin: CertificateDer<'static>,
    routes: RoutePair,
}

impl PrivateListener {
    /// Binds to one explicit private or loopback address and one provisioned peer IP.
    /// # Errors
    /// Rejects public, unspecified, mismatched address families, or unavailable TLS and sockets.
    pub fn bind(
        local: SocketAddr,
        peer_ip: IpAddr,
        credentials: PeerCredentials,
        routes: RoutePair,
    ) -> Result<Self, CarrierError> {
        validate_addresses(local.ip(), peer_ip)?;
        let endpoint = Endpoint::server(credentials.server_config()?, local)
            .map_err(|_| CarrierError::Closed)?;
        Ok(Self {
            endpoint,
            peer_ip,
            peer_pin: credentials.peer_pin,
            routes,
        })
    }

    /// Reports the exact bound socket for the private operator's setup.
    /// # Errors
    /// Returns a bounded error if the socket is unavailable.
    pub fn local_addr(&self) -> Result<SocketAddr, CarrierError> {
        self.endpoint.local_addr().map_err(|_| CarrierError::Closed)
    }

    /// Accepts one authenticated, source-address-validated session before the deadline.
    /// # Errors
    /// Returns a bounded failure on timeout, invalid peer proof, or socket loss.
    pub async fn accept(self) -> Result<PrivateConnection, CarrierError> {
        let connection = self
            .authenticate_next()
            .await?
            .ok_or(CarrierError::Closed)?;
        self.endpoint.set_server_config(None);
        Ok(PrivateConnection {
            connection,
            endpoint: self.endpoint,
            routes: self.routes,
        })
    }

    /// Borrows the listener for one authenticated connection while keeping its socket bound.
    /// An idle or incomplete handshake deadline returns `None`.
    /// # Errors
    /// Returns a bounded failure on invalid peer proof or socket loss.
    pub async fn accept_next(&mut self) -> Result<Option<PrivateSession<'_>>, CarrierError> {
        Ok(self
            .authenticate_next()
            .await?
            .map(|connection| PrivateSession {
                inner: PrivateConnection {
                    connection,
                    endpoint: self.endpoint.clone(),
                    routes: self.routes,
                },
                listener: PhantomData,
            }))
    }

    async fn authenticate_next(&self) -> Result<Option<Connection>, CarrierError> {
        let Ok(result) = timeout(DEADLINE, accept_connection(&self.endpoint, self.peer_ip)).await
        else {
            return Ok(None);
        };
        let connection = result?;
        check_peer(&connection, &self.peer_pin)?;
        Ok(Some(connection))
    }
}

/// One sequential connection. The listener remains borrowed until the session ends.
pub struct PrivateSession<'listener> {
    inner: PrivateConnection,
    listener: PhantomData<&'listener mut PrivateListener>,
}

impl PrivateSession<'_> {
    /// Borrows the authenticated session for the bounded exchange.
    pub fn connection(&mut self) -> &mut PrivateConnection {
        &mut self.inner
    }

    /// Ends this connection and releases the listening socket for the next peer session.
    pub async fn close(self) {
        self.inner.close().await;
    }
}

async fn accept_connection(
    endpoint: &Endpoint,
    peer_ip: IpAddr,
) -> Result<Connection, CarrierError> {
    loop {
        let attempt = endpoint.accept().await.ok_or(CarrierError::Closed)?;
        if attempt.remote_address().ip() != peer_ip {
            attempt.ignore();
        } else if attempt.remote_address_validated() {
            return attempt
                .await
                .map_err(|_| CarrierError::AuthenticationFailed);
        } else {
            attempt
                .retry()
                .map_err(|_| CarrierError::AuthenticationFailed)?;
        }
    }
}

/// One authenticated QUIC session with a single ordered stream per in-flight request.
/// Successful operations carry transport evidence only.
pub struct PrivateConnection {
    connection: Connection,
    endpoint: Endpoint,
    routes: RoutePair,
}

impl PrivateConnection {
    /// Opens a session to one explicitly selected private socket. DNS is never used.
    /// # Errors
    /// Refuses invalid addresses, expired handshakes, and certificates outside the exact pin.
    pub async fn dial(
        local: SocketAddr,
        remote: SocketAddr,
        credentials: impl std::borrow::Borrow<PeerCredentials>,
        routes: RoutePair,
    ) -> Result<Self, CarrierError> {
        let credentials = credentials.borrow();
        validate_addresses(local.ip(), remote.ip())?;
        if remote.port() == 0 {
            return Err(CarrierError::InvalidRouteHandle);
        }
        let endpoint = Endpoint::client(local).map_err(|_| CarrierError::Closed)?;
        let attempt = endpoint
            .connect_with(
                credentials.client_config()?,
                remote,
                PRIVATE_PATH_SERVER_NAME,
            )
            .map_err(|_| CarrierError::AuthenticationFailed)?;
        let connection = timeout(DEADLINE, attempt)
            .await
            .map_err(|_| CarrierError::Closed)?
            .map_err(|_| CarrierError::AuthenticationFailed)?;
        check_peer(&connection, &credentials.peer_pin)?;
        Ok(Self {
            connection,
            endpoint,
            routes,
        })
    }

    /// Sends exact sealed bytes and waits for the peer carrier's intake signal.
    /// # Errors
    /// Refuses a mismatched route or expired submission. An uncertain write or reply is ambiguous.
    pub async fn send(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> Result<(), CarrierError> {
        check_submission(submission, self.routes.outbound, now_ms)?;
        let started = Instant::now();
        timeout(DEADLINE, async {
            let (mut request, mut reply) = self
                .connection
                .open_bi()
                .await
                .map_err(|_| CarrierError::Closed)?;
            check_submission(
                submission,
                self.routes.outbound,
                advanced_time(started, now_ms),
            )?;
            let uncertain = CarrierError::Ambiguous;
            request
                .write_all(&submission.durable_operation_id().as_bytes())
                .await
                .map_err(|_| uncertain)?;
            request
                .write_all(submission.ciphertext().as_bytes())
                .await
                .map_err(|_| uncertain)?;
            request.finish().map_err(|_| uncertain)?;
            let received = reply
                .read_to_end(ACCEPTED.len())
                .await
                .map_err(|_| uncertain)?;
            if received != ACCEPTED {
                return Err(uncertain);
            }
            Ok(())
        })
        .await
        .map_err(|_| CarrierError::Ambiguous)?
    }

    /// Receives one bounded canonical submission on the configured inbound route.
    /// # Errors
    /// Refuses invalid canonical data, a mismatched route, expiry, and incomplete reads.
    pub async fn receive(&mut self, now_ms: u64) -> Result<SealedSubmission, CarrierError> {
        let started = Instant::now();
        timeout(DEADLINE, async {
            let (mut reply, mut request) = self
                .connection
                .accept_bi()
                .await
                .map_err(|_| CarrierError::Closed)?;
            let bytes = request
                .read_to_end(MAX_FRAME)
                .await
                .map_err(|_| CarrierError::Malformed)?;
            let (operation, envelope) = bytes
                .split_at_checked(OPERATION_BYTES)
                .ok_or(CarrierError::Malformed)?;
            let operation = DurableOperationId::from_opaque_bytes(
                operation.try_into().map_err(|_| CarrierError::Malformed)?,
            )?;
            let submission = SealedSubmission::from_canonical_ciphertext(operation, envelope)?;
            check_submission(
                &submission,
                self.routes.inbound,
                advanced_time(started, now_ms),
            )?;
            reply
                .write_all(&ACCEPTED)
                .await
                .map_err(|_| CarrierError::Ambiguous)?;
            reply.finish().map_err(|_| CarrierError::Ambiguous)?;
            // Keep the path alive until the peer receives its transport response.
            if reply
                .stopped()
                .await
                .map_err(|_| CarrierError::Ambiguous)?
                .is_some()
            {
                return Err(CarrierError::Ambiguous);
            }
            Ok(submission)
        })
        .await
        .map_err(|_| CarrierError::Closed)?
    }

    /// Waits for the peer to close the session after the final exchange.
    /// # Errors
    /// Returns a bounded error if the path stays open past its deadline.
    pub async fn wait_for_peer_close(&self) -> Result<(), CarrierError> {
        timeout(DEADLINE, self.connection.closed())
            .await
            .map_err(|_| CarrierError::Closed)?;
        Ok(())
    }

    /// Closes this connection and waits a bounded time for QUIC cleanup.
    pub async fn close(self) {
        self.connection.close(VarInt::from_u32(0), &[]);
        let _ = timeout(DEADLINE, self.endpoint.wait_idle()).await;
    }
}

impl Drop for PrivateConnection {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(0), &[]);
    }
}

fn validate_addresses(local: IpAddr, remote: IpAddr) -> Result<(), CarrierError> {
    fn private(address: IpAddr) -> bool {
        match address {
            IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
            IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
        }
    }
    if !private(local) || !private(remote) || local.is_ipv4() != remote.is_ipv4() {
        return Err(CarrierError::InvalidRouteHandle);
    }
    Ok(())
}

fn check_submission(
    submission: &SealedSubmission,
    route: OpaqueRouteHandle,
    now_ms: u64,
) -> Result<(), CarrierError> {
    if submission.opaque_route_handle() != route {
        return Err(CarrierError::EnvelopeFieldMismatch);
    }
    if submission.expiry().is_expired_at(now_ms) {
        return Err(CarrierError::Expired);
    }
    Ok(())
}

fn check_peer(connection: &Connection, pin: &CertificateDer<'static>) -> Result<(), CarrierError> {
    let rejected = CarrierError::AuthenticationFailed;
    let identity = connection
        .peer_identity()
        .and_then(|identity| identity.downcast::<Vec<CertificateDer<'static>>>().ok());
    let handshake = connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok());
    if !identity
        .as_deref()
        .is_some_and(|chain| chain.as_slice() == std::slice::from_ref(pin))
        || !handshake.is_some_and(|data| data.protocol.as_deref() == Some(ALPN))
    {
        connection.close(VarInt::from_u32(1), &[]);
        return Err(rejected);
    }
    Ok(())
}

fn advanced_time(started: Instant, base: u64) -> u64 {
    base.saturating_add(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn transport() -> Arc<TransportConfig> {
    let mut config = TransportConfig::default();
    let window =
        VarInt::from_u32(u32::try_from(MAX_FRAME).expect("the fixed frame limit fits u32"));
    config.max_concurrent_bidi_streams(VarInt::from_u32(1));
    config.max_concurrent_uni_streams(VarInt::from_u32(0));
    config.stream_receive_window(window);
    config.receive_window(window);
    config.send_window(window.into_inner());
    config.max_idle_timeout(Some(VarInt::from_u32(15_000).into()));
    config.datagram_receive_buffer_size(None);
    config.datagram_send_buffer_size(0);
    Arc::new(config)
}
