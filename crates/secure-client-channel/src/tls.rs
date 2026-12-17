use core::fmt;
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, NoKeyLog, ProtocolVersion,
    RootCertStore, ServerConfig, ServerConnection,
    client::Resumption,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::{NoServerSessionStorage, WebPkiClientVerifier},
};
use std::{
    io::{Cursor, ErrorKind, Read, Write},
    sync::Arc,
    vec,
    vec::Vec,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const MAX_CERT_BYTES: usize = 4096;
const MAX_KEY_BYTES: usize = 4096;
const MAX_TLS_CHUNK: usize = 4096;
const MAX_HANDSHAKE_DIRECTION_BYTES: usize = 32 * 1024;
const MAX_PAIR_BINDING_BYTES: usize = 256;
const PAIR_DOMAIN: &[u8] = b"org.wobbegong.secure-client.tls-pair";
const DATA_EXPORTER_LABEL: &[u8] = b"EXPORTER-Wobbegong-client-data-v1";
const PAIR_EXPORTER_LABEL: &[u8] = b"EXPORTER-Wobbegong-client-pair-v1";
const TLS_SERVER_NAME: &str = "wobbegong.invalid";

#[cfg(feature = "tls-authentication-pair-v1-evidence")]
#[path = "authentication.rs"]
mod authentication;
#[cfg(feature = "tls-authentication-pair-v1-evidence")]
pub use authentication::AuthenticationTlsPairV1;

#[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
#[path = "contact_confirmation.rs"]
mod contact_confirmation;
#[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
pub use contact_confirmation::ContactConfirmationTlsPairV1;

#[cfg(feature = "tls-display-pair-v2-evidence")]
const DISPLAY_PAIR_DOMAIN_V2: &[u8] = b"org.wobbegong.secure-client.display-tls-pair.v2";

#[cfg(feature = "tls-display-pair-v2-evidence")]
struct DisplayBindingV2 {
    grant: [u8; 32],
    transcript: [u8; 32],
}

/// Two independent ordered byte streams, never one multiplexed blocking pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsLaneV1 {
    /// Up to 1024 application bytes per control record.
    Control,
    /// Up to 65536 application bytes per data record.
    Data,
}

impl TlsLaneV1 {
    pub(crate) const fn maximum(self) -> usize {
        match self {
            Self::Control => 1024,
            Self::Data => 65_536,
        }
    }
    fn alpn(self) -> &'static [u8] {
        match self {
            Self::Control => b"wobbegong-client-control-evidence/1",
            Self::Data => b"wobbegong-client-data-evidence/1",
        }
    }
    fn tls_output_limit(self) -> usize {
        match self {
            Self::Control => 8192,
            Self::Data => 131_072,
        }
    }
}

/// Fixed, content-free transport failure. No TLS/backend diagnostics escape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsChannelErrorV1;
impl fmt::Display for TlsChannelErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure client channel unavailable")
    }
}
impl core::error::Error for TlsChannelErrorV1 {}

/// Non-cloneable bounded certificate material from a future trusted broker.
///
/// Construction checks shape only. No system trust store, path, password, OS
/// identity or user-authentication assertion is accepted. The constructor cannot
/// establish that this material was issued to an authorized process or role.
pub struct TlsPeerMaterialV1 {
    certificate: CertificateDer<'static>,
    private_key: Zeroizing<Vec<u8>>,
    peer_root: CertificateDer<'static>,
    peer_certificate: CertificateDer<'static>,
}

impl TlsPeerMaterialV1 {
    /// Copy bounded DER inputs. The caller must separately clear its key input.
    ///
    /// # Errors
    /// Refuses empty or over-limit (4096-byte) certificate/PKCS#8 inputs and an
    /// identical local/peer leaf. Actual certificate/signature checks occur in TLS.
    pub fn new(
        certificate: &[u8],
        private_key_pkcs8: &[u8],
        peer_root: &[u8],
        peer_certificate: &[u8],
    ) -> Result<Self, TlsChannelErrorV1> {
        if [certificate, peer_root, peer_certificate]
            .iter()
            .any(|v| v.is_empty() || v.len() > MAX_CERT_BYTES)
            || private_key_pkcs8.is_empty()
            || private_key_pkcs8.len() > MAX_KEY_BYTES
            || certificate == peer_certificate
        {
            return Err(TlsChannelErrorV1);
        }
        Ok(Self {
            certificate: CertificateDer::from(certificate.to_vec()),
            private_key: Zeroizing::new(private_key_pkcs8.to_vec()),
            peer_root: CertificateDer::from(peer_root.to_vec()),
            peer_certificate: CertificateDer::from(peer_certificate.to_vec()),
        })
    }
}

/// Queued bytes are encrypted output, not delivered, applied, acknowledged or durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsQueueResultV1 {
    /// The complete framed record entered this lane's bounded TLS output.
    Queued,
    /// No input was accepted; drain this lane's existing output first.
    Backpressure,
}

/// One decrypted opaque application record. Not parsed intent or authorization.
///
/// Owned application bytes are zeroized on drop. This does not prove erasure of
/// TLS-library, allocator, kernel, renderer or caller copies. No Clone/Copy API.
pub struct DecryptedApplicationV1(Zeroizing<Vec<u8>>);
impl DecryptedApplicationV1 {
    /// Borrow only for the later bounded decoder/current owner. Never log it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

#[derive(Clone, Copy)]
enum Role {
    Core = 1,
    Gui = 2,
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    AuthenticationBroker = 3,
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    AuthenticationWorker = 4,
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    ContactConfirmationCore = 5,
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    ContactConfirmationPrompt = 6,
}
impl Role {
    fn peer(self) -> Self {
        match self {
            Self::Core => Self::Gui,
            Self::Gui => Self::Core,
            #[cfg(feature = "tls-authentication-pair-v1-evidence")]
            Self::AuthenticationBroker => Self::AuthenticationWorker,
            #[cfg(feature = "tls-authentication-pair-v1-evidence")]
            Self::AuthenticationWorker => Self::AuthenticationBroker,
            #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
            Self::ContactConfirmationCore => Self::ContactConfirmationPrompt,
            #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
            Self::ContactConfirmationPrompt => Self::ContactConfirmationCore,
        }
    }
    fn is_client(self) -> bool {
        match self {
            Self::Core => false,
            Self::Gui => true,
            #[cfg(feature = "tls-authentication-pair-v1-evidence")]
            Self::AuthenticationBroker => false,
            #[cfg(feature = "tls-authentication-pair-v1-evidence")]
            Self::AuthenticationWorker => true,
            #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
            Self::ContactConfirmationCore => false,
            #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
            Self::ContactConfirmationPrompt => true,
        }
    }
    fn server_name(self) -> &'static str {
        match self {
            Self::Core | Self::Gui => TLS_SERVER_NAME,
            #[cfg(feature = "tls-authentication-pair-v1-evidence")]
            Self::AuthenticationBroker | Self::AuthenticationWorker => {
                "wobbegong-authentication.invalid"
            }
            #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
            Self::ContactConfirmationCore | Self::ContactConfirmationPrompt => {
                "wobbegong-contact-confirmation.invalid"
            }
        }
    }
}

/// A manually driven, bounded TLS 1.3 control/data pair, not a native client.
///
/// All I/O is external. Feed/drain distinct ordered streams; a blocked data
/// stream must never block driving control. There is no listener, clock, wakeup,
/// process launcher, resource registry, semantic control queue or native access.
/// The outer owner must enforce absolute handshake/partial/control deadlines,
/// teardown, count/byte reservations and authenticated process/session admission.
pub struct SecureClientTlsPairV1 {
    state: Option<PairState>,
}

struct PairState {
    role: Role,
    attachment: [u8; 16],
    control: Lane,
    data: Lane,
    expected_binding: Option<Zeroizing<Vec<u8>>>,
    #[cfg(feature = "tls-display-pair-v2-evidence")]
    display: Option<DisplayBindingV2>,
    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
    authentication: Option<authentication::Binding>,
    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
    contact_confirmation: Option<contact_confirmation::Binding>,
}

struct Lane {
    connection: Connection,
    kind: TlsLaneV1,
    alpn: &'static [u8],
    expected_peer: CertificateDer<'static>,
    tls_authenticated: bool,
    paired: bool,
    handshake_received: usize,
    handshake_sent: usize,
    frame: FrameReader,
    application: Option<DecryptedApplicationV1>,
}

#[derive(Default)]
struct FrameReader {
    prefix: Zeroizing<[u8; 4]>,
    prefix_used: usize,
    expected: Option<usize>,
    body: Zeroizing<Vec<u8>>,
}

#[cfg(test)]
std::thread_local! {
    // Per-test-thread observation only; no production counter or payload data.
    static FRAME_SCRATCH_STARTS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
pub(crate) struct OwnerProgress {
    pub(crate) output_bytes: usize,
    pub(crate) retained_input: bool,
    pub(crate) held_application: bool,
}

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
pub(crate) struct OwnerReadiness {
    pub(crate) wants_write: bool,
    pub(crate) held_application: bool,
}

impl SecureClientTlsPairV1 {
    // Private sealed-owner output helpers: unlike ordinary APIs, these never
    // drive inbound TLS packets or application framing. The pipe owner retains
    // the sole reference and permits only its pre-seal queue to use this seam.
    #[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
    pub(crate) fn owner_output_pending(&self, lane: TlsLaneV1) -> Result<bool, TlsChannelErrorV1> {
        let state = self.state.as_ref().ok_or(TlsChannelErrorV1)?;
        if !state.ready() {
            return Err(TlsChannelErrorV1);
        }
        Ok(match lane {
            TlsLaneV1::Control => state.control.connection.wants_write(),
            TlsLaneV1::Data => state.data.connection.wants_write(),
        })
    }

    #[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
    pub(crate) fn owner_queue_output(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.run(|state| {
            if !state.ready() || body.is_empty() || body.len() > lane.maximum() {
                return Err(TlsChannelErrorV1);
            }
            let selected = state.lane(lane);
            if selected.connection.wants_write() {
                return Ok(TlsQueueResultV1::Backpressure);
            }
            selected.write_frame(body)?;
            Ok(TlsQueueResultV1::Queued)
        })
    }

    #[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
    pub(crate) fn owner_drain_output(
        &mut self,
        lane: TlsLaneV1,
        output: &mut [u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.run(|state| {
            if !state.ready() || output.is_empty() || output.len() > MAX_TLS_CHUNK {
                return Err(TlsChannelErrorV1);
            }
            state
                .lane(lane)
                .connection
                .write_tls(&mut Cursor::new(output))
                .map_err(|_| TlsChannelErrorV1)
        })
    }

    // Readiness observation must not drive framing, process TLS packets or
    // generate a binding. The owner uses this before and after wait-only polls.
    #[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
    pub(crate) fn owner_readiness(
        &self,
        lane: TlsLaneV1,
    ) -> Result<OwnerReadiness, TlsChannelErrorV1> {
        let state = self.state.as_ref().ok_or(TlsChannelErrorV1)?;
        let selected = match lane {
            TlsLaneV1::Control => &state.control,
            TlsLaneV1::Data => &state.data,
        };
        Ok(OwnerReadiness {
            wants_write: selected.connection.wants_write(),
            held_application: selected.application.is_some(),
        })
    }

    #[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
    pub(crate) fn owner_progress(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<OwnerProgress, TlsChannelErrorV1> {
        self.run(|state| {
            state.drive()?;
            let selected = state.lane(lane);
            let io = selected
                .connection
                .process_new_packets()
                .map_err(|_| TlsChannelErrorV1)?;
            if io.peer_has_closed() {
                return Err(TlsChannelErrorV1);
            }
            Ok(OwnerProgress {
                output_bytes: io.tls_bytes_to_write(),
                retained_input: selected.frame.prefix_used != 0
                    || !selected.frame.body.is_empty()
                    || selected.application.is_some()
                    || io.plaintext_bytes_to_read() != 0,
                held_application: selected.application.is_some(),
            })
        })
    }

    /// Configure a GUI-side TLS client using only the supplied exact peer trust.
    ///
    /// # Errors
    /// Refuses zero attachment, malformed material or unavailable cryptography.
    /// Calling this function does not grant the secure GUI role or native access.
    pub fn gui(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, Role::Gui)
    }

    /// Configure a core-side TLS server; mandatory client certificates, no listener.
    ///
    /// # Errors
    /// Refuses zero attachment, malformed material or unavailable cryptography.
    /// This neither opens a profile nor authenticates a process/user/session.
    pub fn core(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, Role::Core)
    }

    fn new(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        role: Role,
    ) -> Result<Self, TlsChannelErrorV1> {
        if attachment == [0; 16] {
            return Err(TlsChannelErrorV1);
        }
        let control = Lane::new(&material, role, TlsLaneV1::Control)?;
        let data = Lane::new(&material, role, TlsLaneV1::Data)?;
        // Consume the broker input and clear our temporary PKCS#8 copy now;
        // the two TLS configurations own their separately parsed signing keys.
        drop(material);
        Ok(Self {
            state: Some(PairState {
                role,
                attachment,
                control,
                data,
                expected_binding: None,
                #[cfg(feature = "tls-display-pair-v2-evidence")]
                display: None,
                #[cfg(feature = "tls-authentication-pair-v1-evidence")]
                authentication: None,
                #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
                contact_confirmation: None,
            }),
        })
    }

    /// Feed at most 4096 ciphertext bytes from the indicated independent stream.
    ///
    /// Returns bytes consumed; retain the unconsumed suffix externally within a
    /// bounded buffer. Empty input only drives buffered processing, **not EOF**.
    /// Call `close` on transport loss. A held application record applies local
    /// lane backpressure; it does not prevent driving the other lane.
    ///
    /// # Errors
    /// Any TLS, pin, pairing, record-shape or budget failure closes **both** lanes.
    pub fn ingest_tls(
        &mut self,
        lane: TlsLaneV1,
        input: &[u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.run(|state| {
            if input.len() > MAX_TLS_CHUNK {
                return Err(TlsChannelErrorV1);
            }
            state.drive()?;
            let ready = state.ready();
            let selected = state.lane(lane);
            if selected.application.is_some() {
                return Ok(0);
            }
            let consumed = if input.is_empty() {
                0
            } else {
                if !ready
                    && selected.handshake_received.saturating_add(input.len())
                        > MAX_HANDSHAKE_DIRECTION_BYTES
                {
                    return Err(TlsChannelErrorV1);
                }
                let count = selected
                    .connection
                    .read_tls(&mut Cursor::new(input))
                    .map_err(|_| TlsChannelErrorV1)?;
                if count == 0 {
                    return Err(TlsChannelErrorV1);
                }
                let io = selected
                    .connection
                    .process_new_packets()
                    .map_err(|_| TlsChannelErrorV1)?;
                if io.peer_has_closed() {
                    return Err(TlsChannelErrorV1);
                }
                if !ready {
                    selected.handshake_received += count;
                }
                count
            };
            state.drive()?;
            Ok(consumed)
        })
    }

    /// Drain at most 4096 encrypted bytes into a caller-owned output slice.
    ///
    /// Removed bytes must be written once, in order, to this exact lane. Retain
    /// partial writes within a bounded external buffer; never replay or reroute.
    /// The input/output operations themselves perform no OS I/O and cannot block
    /// on the data pipe. Empty/over-limit output is a terminal misuse.
    ///
    /// # Errors
    /// Refuses closed state, invalid slice size or exhausted handshake output.
    pub fn drain_tls(
        &mut self,
        lane: TlsLaneV1,
        output: &mut [u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.run(|state| {
            if output.is_empty() || output.len() > MAX_TLS_CHUNK {
                return Err(TlsChannelErrorV1);
            }
            state.drive()?;
            let ready = state.ready();
            let selected = state.lane(lane);
            let count = selected
                .connection
                .write_tls(&mut Cursor::new(output))
                .map_err(|_| TlsChannelErrorV1)?;
            if !ready {
                selected.handshake_sent = selected
                    .handshake_sent
                    .checked_add(count)
                    .ok_or(TlsChannelErrorV1)?;
                if selected.handshake_sent > MAX_HANDSHAKE_DIRECTION_BYTES {
                    return Err(TlsChannelErrorV1);
                }
            }
            Ok(count)
        })
    }

    /// Queue one bounded opaque application record only after full two-lane pairing.
    ///
    /// # Errors
    /// Empty/oversized input or use before pairing closes the pair. This method
    /// never validates commands, reserves native work or produces delivery proof.
    pub fn queue_application(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.run(|state| {
            state.drive()?;
            if !state.ready() || body.is_empty() || body.len() > lane.maximum() {
                return Err(TlsChannelErrorV1);
            }
            let selected = state.lane(lane);
            if selected.connection.wants_write() {
                return Ok(TlsQueueResultV1::Backpressure);
            }
            selected.write_frame(body)?;
            Ok(TlsQueueResultV1::Queued)
        })
    }

    /// Take at most one already-decrypted record after both peer bindings verify.
    ///
    /// # Errors
    /// Any pending TLS/framing/pairing failure fences both lanes before returning
    /// data. Success still requires semantic parsing and current-owner admission.
    pub fn take_application(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<Option<DecryptedApplicationV1>, TlsChannelErrorV1> {
        self.run(|state| {
            state.drive()?;
            if !state.ready() {
                return Ok(None);
            }
            Ok(state.lane(lane).application.take())
        })
    }

    /// Transport pairing only, not process identity, authorization or user consent.
    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.state.as_ref().is_some_and(PairState::ready)
    }

    /// Permanently drop both TLS sessions and zeroize this component's owned data.
    /// No cleanup acknowledgment or library/kernel erasure guarantee is implied.
    pub fn close(&mut self) {
        self.state = None;
    }

    /// Whether this local transport context is permanently fenced.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_none()
    }

    fn run<T>(
        &mut self,
        work: impl FnOnce(&mut PairState) -> Result<T, TlsChannelErrorV1>,
    ) -> Result<T, TlsChannelErrorV1> {
        let result = work(self.state.as_mut().ok_or(TlsChannelErrorV1)?);
        if result.is_err() {
            self.close();
        }
        result
    }
}

/// Explicit display-v2 TLS transport, never a display grant or Ready acceptor.
///
/// This nondefault type selects fixed v2 lane ALPNs and binds both authenticated
/// TLS sessions to the supplied attachment, grant and transcript digest. The
/// caller must supply independently trusted peer material, compute the exact
/// Offer/Reply transcript and retain its association with actual sent records,
/// child, provider and descriptors. This constructor verifies none of those
/// provenance claims. Matching invented public context can also pair.
///
/// Existing V1 lane/error/opaque-record types describe shared transport values,
/// not wire negotiation. There is no public conversion/extraction into a V1 pair or OS
/// owner. Application records remain opaque: duplicate Ready and application
/// replay prevention belong to the future authenticated protocol/lifetime owner.
/// All I/O, original deadlines, cancellation and exclusive cleanup remain external.
///
/// ```compile_fail,E0308
/// use wobbegong_secure_client_channel::{DisplayTlsPairV2, SecureClientTlsPairV1};
/// fn cannot_downgrade(pair: DisplayTlsPairV2) -> SecureClientTlsPairV1 { pair }
/// ```
#[cfg(feature = "tls-display-pair-v2-evidence")]
pub struct DisplayTlsPairV2 {
    inner: SecureClientTlsPairV1,
}

#[cfg(feature = "tls-display-pair-v2-evidence")]
impl DisplayTlsPairV2 {
    // Private engine sharing, not a public downgrade or already-paired import.
    // The only caller constructs fresh v2 TLS inside the pipe owner's clock.
    #[cfg(all(target_os = "linux", feature = "linux-display-pipe-owner-v2-evidence"))]
    pub(super) fn into_pipe_engine(self) -> SecureClientTlsPairV1 {
        self.inner
    }

    /// Select only the display-v2 GUI/client profile, using process-local keys.
    ///
    /// # Errors
    /// Zero attachment/grant, malformed TLS material or unavailable crypto.
    /// Any 32-byte transcript digest is accepted as caller context, not verified.
    pub fn gui(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript_sha256: [u8; 32],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, grant, transcript_sha256, Role::Gui)
    }

    /// Select only the display-v2 core/server profile with mandatory client auth.
    ///
    /// # Errors
    /// Zero attachment/grant, malformed TLS material or unavailable crypto.
    /// No native, process, provider or human authority follows from construction.
    pub fn core(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript_sha256: [u8; 32],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(material, attachment, grant, transcript_sha256, Role::Core)
    }

    fn new(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        grant: [u8; 32],
        transcript: [u8; 32],
        role: Role,
    ) -> Result<Self, TlsChannelErrorV1> {
        if attachment == [0; 16] || grant == [0; 32] {
            return Err(TlsChannelErrorV1);
        }
        let control = Lane::new_alpn(
            &material,
            role,
            TlsLaneV1::Control,
            b"wobbegong-client-display-control-evidence/2",
        )?;
        let data = Lane::new_alpn(
            &material,
            role,
            TlsLaneV1::Data,
            b"wobbegong-client-display-data-evidence/2",
        )?;
        drop(material);
        Ok(Self {
            inner: SecureClientTlsPairV1 {
                state: Some(PairState {
                    role,
                    attachment,
                    control,
                    data,
                    expected_binding: None,
                    display: Some(DisplayBindingV2 { grant, transcript }),
                    #[cfg(feature = "tls-authentication-pair-v1-evidence")]
                    authentication: None,
                    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
                    contact_confirmation: None,
                }),
            },
        })
    }

    /// Feed up to 4096 ordered lane-local ciphertext bytes; empty is not EOF.
    /// Retain unconsumed bytes externally; held records backpressure one lane.
    ///
    /// # Errors
    /// Same bounds/fatal fencing as [`SecureClientTlsPairV1::ingest_tls`].
    pub fn ingest_tls(
        &mut self,
        lane: TlsLaneV1,
        input: &[u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.inner.ingest_tls(lane, input)
    }

    /// Drain up to 4096 ciphertext bytes, to be written once to the exact lane.
    ///
    /// # Errors
    /// Same bounds/fatal fencing as [`SecureClientTlsPairV1::drain_tls`].
    pub fn drain_tls(
        &mut self,
        lane: TlsLaneV1,
        output: &mut [u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.inner.drain_tls(lane, output)
    }

    /// Queue an opaque record after both v2 bindings match, never plaintext IPC.
    /// Control/data maximum bodies remain 1024/65536 bytes. No Ready is parsed.
    ///
    /// # Errors
    /// Pre-pair, empty/oversized, closed or invalid TLS state closes both lanes.
    pub fn queue_application(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_application(lane, body)
    }

    /// Take one opaque decrypted record only after both v2 bindings match.
    /// Success is not mapped-window readiness or application authorization.
    ///
    /// # Errors
    /// Framing/TLS/binding failure or previously closed state refuses all output.
    pub fn take_application(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<Option<DecryptedApplicationV1>, TlsChannelErrorV1> {
        self.inner.take_application(lane)
    }

    /// Both pinned TLS lanes agreed on the supplied context, not display readiness.
    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.inner.is_paired()
    }

    /// Permanently fence both lanes and drop this component's owned buffers.
    /// This is not proof of erasure of backend/kernel/caller copies.
    pub fn close(&mut self) {
        self.inner.close();
    }

    /// Whether this transport is permanently fenced.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}

impl PairState {
    fn lane(&mut self, kind: TlsLaneV1) -> &mut Lane {
        match kind {
            TlsLaneV1::Control => &mut self.control,
            TlsLaneV1::Data => &mut self.data,
        }
    }
    fn ready(&self) -> bool {
        self.control.paired && self.data.paired
    }

    fn drive(&mut self) -> Result<(), TlsChannelErrorV1> {
        self.control.check_tls()?;
        self.data.check_tls()?;
        if self.control.tls_authenticated
            && self.data.tls_authenticated
            && self.expected_binding.is_none()
        {
            let own = self.binding(self.role)?;
            let expected = self.binding(self.role.peer())?;
            self.control.write_frame(&own)?;
            self.data.write_frame(&own)?;
            self.expected_binding = Some(expected);
        }
        let Some(expected) = self.expected_binding.as_ref() else {
            return Ok(());
        };
        // Control first; processing a bounded data frame performs no OS writes.
        self.control.read_frame(expected)?;
        self.data.read_frame(expected)?;
        Ok(())
    }

    fn binding(&self, role: Role) -> Result<Zeroizing<Vec<u8>>, TlsChannelErrorV1> {
        #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
        if let Some(confirmation) = &self.contact_confirmation {
            return confirmation.encode(self, role);
        }
        #[cfg(feature = "tls-authentication-pair-v1-evidence")]
        if let Some(authentication) = &self.authentication {
            return authentication.encode(self, role);
        }
        #[cfg(feature = "tls-display-pair-v2-evidence")]
        if let Some(display) = &self.display {
            return self.display_binding(role, display);
        }
        let mut data_exporter = Zeroizing::new([0; 32]);
        self.data
            .connection
            .export_keying_material(
                &mut *data_exporter,
                DATA_EXPORTER_LABEL,
                Some(&self.attachment),
            )
            .map_err(|_| TlsChannelErrorV1)?;
        let mut context = Zeroizing::new([0; 49]);
        context[..32].copy_from_slice(&*data_exporter);
        context[32..48].copy_from_slice(&self.attachment);
        context[48] = role as u8;
        let mut binding = Zeroizing::new([0; 32]);
        self.control
            .connection
            .export_keying_material(&mut *binding, PAIR_EXPORTER_LABEL, Some(&*context))
            .map_err(|_| TlsChannelErrorV1)?;
        encode_pair_binding(self.attachment, role, &binding)
    }

    #[cfg(feature = "tls-display-pair-v2-evidence")]
    fn display_binding(
        &self,
        role: Role,
        display: &DisplayBindingV2,
    ) -> Result<Zeroizing<Vec<u8>>, TlsChannelErrorV1> {
        let mut context = Zeroizing::new([0; 80]);
        context[..16].copy_from_slice(&self.attachment);
        context[16..48].copy_from_slice(&display.grant);
        context[48..].copy_from_slice(&display.transcript);
        let mut data_exporter = Zeroizing::new([0; 32]);
        self.data
            .connection
            .export_keying_material(
                &mut *data_exporter,
                b"EXPORTER-Wobbegong-client-display-data-v2",
                Some(&*context),
            )
            .map_err(|_| TlsChannelErrorV1)?;
        let mut pair_context = Zeroizing::new([0; 113]);
        pair_context[..32].copy_from_slice(&*data_exporter);
        pair_context[32..112].copy_from_slice(&*context);
        pair_context[112] = role as u8;
        let mut exporter = Zeroizing::new([0; 32]);
        self.control
            .connection
            .export_keying_material(
                &mut *exporter,
                b"EXPORTER-Wobbegong-client-display-pair-v2",
                Some(&*pair_context),
            )
            .map_err(|_| TlsChannelErrorV1)?;
        let mut record = Zeroizing::new(Vec::with_capacity(DISPLAY_PAIR_DOMAIN_V2.len() + 114));
        record.extend_from_slice(DISPLAY_PAIR_DOMAIN_V2);
        record.push(1);
        record.extend_from_slice(&*context);
        record.push(role as u8);
        record.extend_from_slice(&*exporter);
        Ok(record)
    }
}

fn encode_pair_binding(
    attachment: [u8; 16],
    role: Role,
    binding: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, TlsChannelErrorV1> {
    // Canonical CBOR {0: domain bstr, 1: 1, 2: attachment bstr16,
    //                 3: role (core=1/gui=2), 4: exporter binding bstr32}.
    let domain_len = u8::try_from(PAIR_DOMAIN.len()).map_err(|_| TlsChannelErrorV1)?;
    // Reserve the full record before copying scope or binding bytes. The
    // current domain produces 97 bytes; a guessed 96-byte capacity reallocates.
    let mut record = Zeroizing::new(Vec::with_capacity(61 + PAIR_DOMAIN.len()));
    record.extend_from_slice(&[0xa5, 0, 0x58, domain_len]);
    record.extend_from_slice(PAIR_DOMAIN);
    record.extend_from_slice(&[1, 1, 2, 0x50]);
    record.extend_from_slice(&attachment);
    record.extend_from_slice(&[3, role as u8, 4, 0x58, 0x20]);
    record.extend_from_slice(binding);
    Ok(record)
}

impl Lane {
    fn new(
        material: &TlsPeerMaterialV1,
        role: Role,
        kind: TlsLaneV1,
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new_alpn(material, role, kind, kind.alpn())
    }

    fn new_alpn(
        material: &TlsPeerMaterialV1,
        role: Role,
        kind: TlsLaneV1,
        alpn: &'static [u8],
    ) -> Result<Self, TlsChannelErrorV1> {
        let mut provider = ring::default_provider();
        provider.cipher_suites = vec![ring::cipher_suite::TLS13_AES_256_GCM_SHA384];
        provider.kx_groups = vec![ring::kx_group::X25519];
        let provider: Arc<CryptoProvider> = Arc::new(provider);
        let mut roots = RootCertStore::empty();
        roots
            .add(material.peer_root.clone())
            .map_err(|_| TlsChannelErrorV1)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(material.private_key.to_vec()));
        let certificates = vec![material.certificate.clone()];
        let mut connection = if role.is_client() {
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| TlsChannelErrorV1)?
                .with_root_certificates(roots)
                .with_client_auth_cert(certificates, key)
                .map_err(|_| TlsChannelErrorV1)?;
            config.alpn_protocols = vec![alpn.to_vec()];
            config.check_selected_alpn = true;
            config.resumption = Resumption::disabled();
            config.enable_early_data = false;
            config.enable_sni = false;
            config.enable_secret_extraction = false;
            config.key_log = Arc::new(NoKeyLog);
            config.cert_compressors.clear();
            config.cert_decompressors.clear();
            config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
            config.send_ticket_request = None;
            config.max_fragment_size = Some(kind.maximum().min(16_384));
            let name = ServerName::try_from(role.server_name()).map_err(|_| TlsChannelErrorV1)?;
            Connection::Client(
                ClientConnection::new(Arc::new(config), name).map_err(|_| TlsChannelErrorV1)?,
            )
        } else {
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                    .build()
                    .map_err(|_| TlsChannelErrorV1)?;
            let mut config = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .map_err(|_| TlsChannelErrorV1)?
                .with_client_cert_verifier(verifier)
                .with_single_cert(certificates, key)
                .map_err(|_| TlsChannelErrorV1)?;
            config.alpn_protocols = vec![alpn.to_vec()];
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
            config.max_tls13_tickets = 0;
            config.max_early_data_size = 0;
            config.send_half_rtt_data = false;
            config.enable_secret_extraction = false;
            config.key_log = Arc::new(NoKeyLog);
            config.cert_compressors.clear();
            config.cert_decompressors.clear();
            config.cert_compression_cache = Arc::new(rustls::compress::CompressionCache::Disabled);
            config.max_fragment_size = Some(kind.maximum().min(16_384));
            Connection::Server(
                ServerConnection::new(Arc::new(config)).map_err(|_| TlsChannelErrorV1)?,
            )
        };
        connection.set_buffer_limit(Some(kind.tls_output_limit()));
        Ok(Self {
            connection,
            kind,
            alpn,
            expected_peer: material.peer_certificate.clone(),
            tls_authenticated: false,
            paired: false,
            handshake_received: 0,
            handshake_sent: 0,
            frame: FrameReader::default(),
            application: None,
        })
    }

    fn check_tls(&mut self) -> Result<(), TlsChannelErrorV1> {
        if self.tls_authenticated || self.connection.is_handshaking() {
            return Ok(());
        }
        let peer = self
            .connection
            .peer_certificates()
            .ok_or(TlsChannelErrorV1)?;
        if peer.len() != 1
            || peer[0].as_ref() != self.expected_peer.as_ref()
            || self.connection.alpn_protocol() != Some(self.alpn)
            || self.connection.protocol_version() != Some(ProtocolVersion::TLSv1_3)
            || self.connection.handshake_kind() != Some(HandshakeKind::Full)
            || self.connection.negotiated_cipher_suite()
                != Some(ring::cipher_suite::TLS13_AES_256_GCM_SHA384)
        {
            return Err(TlsChannelErrorV1);
        }
        self.tls_authenticated = true;
        Ok(())
    }

    fn write_frame(&mut self, body: &[u8]) -> Result<(), TlsChannelErrorV1> {
        if !self.tls_authenticated || body.is_empty() || body.len() > self.kind.maximum() {
            return Err(TlsChannelErrorV1);
        }
        let mut framed = Zeroizing::new(Vec::with_capacity(4 + body.len()));
        framed.extend_from_slice(
            &u32::try_from(body.len())
                .map_err(|_| TlsChannelErrorV1)?
                .to_be_bytes(),
        );
        framed.extend_from_slice(body);
        self.connection
            .writer()
            .write_all(&framed)
            .map_err(|_| TlsChannelErrorV1)
    }

    fn read_frame(&mut self, expected_binding: &[u8]) -> Result<(), TlsChannelErrorV1> {
        if self.application.is_some() {
            return Ok(());
        }
        let limit = if self.paired {
            self.kind.maximum()
        } else {
            MAX_PAIR_BINDING_BYTES
        };
        // An idle or incomplete/invalid prefix has no body bytes to protect.
        // Initialize the same bounded zeroizing scratch only when attempting
        // a body read, then retain it across this invocation's read loop.
        let mut scratch: Option<Zeroizing<[u8; MAX_TLS_CHUNK]>> = None;
        loop {
            if self.frame.prefix_used < 4 {
                match self
                    .connection
                    .reader()
                    .read(&mut self.frame.prefix[self.frame.prefix_used..])
                {
                    Ok(0) => return Err(TlsChannelErrorV1),
                    Ok(count) => self.frame.prefix_used += count,
                    Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                    Err(_) => return Err(TlsChannelErrorV1),
                }
                if self.frame.prefix_used < 4 {
                    continue;
                }
                let expected = usize::try_from(u32::from_be_bytes(*self.frame.prefix))
                    .map_err(|_| TlsChannelErrorV1)?;
                if expected == 0 || expected > limit {
                    return Err(TlsChannelErrorV1);
                }
                self.frame
                    .body
                    .try_reserve_exact(expected)
                    .map_err(|_| TlsChannelErrorV1)?;
                self.frame.expected = Some(expected);
            }
            let expected = self.frame.expected.ok_or(TlsChannelErrorV1)?;
            let remaining = expected
                .checked_sub(self.frame.body.len())
                .ok_or(TlsChannelErrorV1)?;
            if remaining == 0 {
                let body = core::mem::take(&mut self.frame.body);
                self.frame.prefix.zeroize();
                self.frame.prefix_used = 0;
                self.frame.expected = None;
                if self.paired {
                    self.application = Some(DecryptedApplicationV1(body));
                } else {
                    if !bool::from(body.as_slice().ct_eq(expected_binding)) {
                        return Err(TlsChannelErrorV1);
                    }
                    self.paired = true;
                }
                return Ok(());
            }
            let scratch = scratch.get_or_insert_with(|| {
                #[cfg(test)]
                FRAME_SCRATCH_STARTS.with(|count| {
                    count.set(count.get().checked_add(1).expect("bounded frame fixture"));
                });
                Zeroizing::new([0; MAX_TLS_CHUNK])
            });
            let request = remaining.min(scratch.len());
            match self.connection.reader().read(&mut scratch[..request]) {
                Ok(0) => return Err(TlsChannelErrorV1),
                Ok(count) => {
                    self.frame.body.extend_from_slice(&scratch[..count]);
                    scratch[..count].zeroize();
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(_) => return Err(TlsChannelErrorV1),
            }
        }
    }
}

macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {$(impl fmt::Debug for $ty {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(concat!(stringify!($ty), "([redacted])"))
        }
    })+};
}
redacted_debug!(
    TlsPeerMaterialV1,
    SecureClientTlsPairV1,
    DecryptedApplicationV1
);
#[cfg(feature = "tls-display-pair-v2-evidence")]
redacted_debug!(DisplayTlsPairV2);

#[cfg(test)]
#[path = "tls_fixtures.rs"]
pub(crate) mod fixtures;
#[cfg(all(test, target_os = "linux"))]
#[path = "tls_io_tests.rs"]
mod io_tests;
#[cfg(test)]
#[path = "tls_tests.rs"]
mod tests;
