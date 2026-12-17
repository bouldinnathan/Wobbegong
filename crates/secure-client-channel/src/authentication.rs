//! Authentication-only transport profile. No PAM, prompt or operation admission.
use super::{
    DecryptedApplicationV1, Lane, PairState, Role, SecureClientTlsPairV1, TlsChannelErrorV1,
    TlsLaneV1, TlsPeerMaterialV1, TlsQueueResultV1,
};
use core::fmt;
use std::vec::Vec;
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"org.wobbegong.authentication.tls-pair.v1";

pub(super) struct Binding {
    challenge: [u8; 32],
    context: [u8; 32],
}
impl Binding {
    pub(super) fn encode(
        &self,
        state: &PairState,
        role: Role,
    ) -> Result<Zeroizing<Vec<u8>>, TlsChannelErrorV1> {
        let mut context = Zeroizing::new([0; 80]);
        context[..16].copy_from_slice(&state.attachment);
        context[16..48].copy_from_slice(&self.challenge);
        context[48..].copy_from_slice(&self.context);
        let mut data = Zeroizing::new([0; 32]);
        state
            .data
            .connection
            .export_keying_material(
                &mut *data,
                b"EXPORTER-Wobbegong-authentication-data-v1",
                Some(&*context),
            )
            .map_err(|_| TlsChannelErrorV1)?;
        let mut paired_context = Zeroizing::new([0; 113]);
        paired_context[..32].copy_from_slice(&*data);
        paired_context[32..112].copy_from_slice(&*context);
        paired_context[112] = role as u8;
        let mut exporter = Zeroizing::new([0; 32]);
        state
            .control
            .connection
            .export_keying_material(
                &mut *exporter,
                b"EXPORTER-Wobbegong-authentication-pair-v1",
                Some(&*paired_context),
            )
            .map_err(|_| TlsChannelErrorV1)?;
        let mut record = Zeroizing::new(Vec::with_capacity(DOMAIN.len() + 114));
        record.extend_from_slice(DOMAIN);
        record.push(1);
        record.extend_from_slice(&*context);
        record.push(role as u8);
        record.extend_from_slice(&*exporter);
        Ok(record)
    }
}

/// Distinct broker/worker mutual-TLS transport, never a human-authentication result.
///
/// Fixed ALPNs, server name, role bytes and exporter domains separate this from
/// GUI v1/display v2. Existing framing, cipher, pinning and bounds are shared;
/// there is no configurable profile or downgrade. Both lanes must bind the same
/// nonzero attempt, challenge and context digest. Matching caller-invented values
/// are still not admitted or fresh context.
///
/// An enclosing owner must authenticate executable/bootstrap provenance, retain
/// the original ceremony deadline, cancel on lifecycle loss, supervise the worker
/// and consume an operation-bound result once. This opaque transport implements
/// none of those steps; no PAM, human or native operation API is exposed.
///
/// ```compile_fail,E0308
/// use wobbegong_secure_client_channel::{AuthenticationTlsPairV1, SecureClientTlsPairV1};
/// fn no_gui_conversion(pair: AuthenticationTlsPairV1) -> SecureClientTlsPairV1 { pair }
/// ```
pub struct AuthenticationTlsPairV1 {
    inner: SecureClientTlsPairV1,
}
impl AuthenticationTlsPairV1 {
    /// Construct the broker/server side without a listener or authentication claim.
    /// # Errors
    /// Zero context fields, malformed material or unavailable cryptography refuse.
    pub fn broker(
        material: TlsPeerMaterialV1,
        attempt: [u8; 16],
        challenge: [u8; 32],
        context_sha256: [u8; 32],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(
            material,
            attempt,
            challenge,
            context_sha256,
            Role::AuthenticationBroker,
        )
    }

    /// Construct the worker/client side. Private material must stay process-local.
    /// # Errors
    /// Same refusal rules as [`Self::broker`]; supplied provenance is not checked.
    pub fn worker(
        material: TlsPeerMaterialV1,
        attempt: [u8; 16],
        challenge: [u8; 32],
        context_sha256: [u8; 32],
    ) -> Result<Self, TlsChannelErrorV1> {
        Self::new(
            material,
            attempt,
            challenge,
            context_sha256,
            Role::AuthenticationWorker,
        )
    }

    fn new(
        material: TlsPeerMaterialV1,
        attempt: [u8; 16],
        challenge: [u8; 32],
        context: [u8; 32],
        role: Role,
    ) -> Result<Self, TlsChannelErrorV1> {
        if attempt == [0; 16] || challenge == [0; 32] || context == [0; 32] {
            return Err(TlsChannelErrorV1);
        }
        let control = Lane::new_alpn(
            &material,
            role,
            TlsLaneV1::Control,
            b"wobbegong-authentication-control-evidence/1",
        )?;
        let data = Lane::new_alpn(
            &material,
            role,
            TlsLaneV1::Data,
            b"wobbegong-authentication-data-evidence/1",
        )?;
        drop(material);
        Ok(Self {
            inner: SecureClientTlsPairV1 {
                state: Some(PairState {
                    role,
                    attachment: attempt,
                    control,
                    data,
                    expected_binding: None,
                    #[cfg(feature = "tls-display-pair-v2-evidence")]
                    display: None,
                    authentication: Some(Binding { challenge, context }),
                    #[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
                    contact_confirmation: None,
                }),
            },
        })
    }

    #[cfg(all(
        target_os = "linux",
        feature = "linux-authentication-pipe-owner-v1-evidence"
    ))]
    pub(crate) fn into_pipe_engine(self) -> SecureClientTlsPairV1 {
        self.inner
    }

    /// Feed up to 4096 ordered ciphertext bytes to one lane; empty is not EOF.
    /// # Errors
    /// TLS, pin, profile, pairing or size failure permanently closes both lanes.
    pub fn ingest_tls(
        &mut self,
        lane: TlsLaneV1,
        input: &[u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.inner.ingest_tls(lane, input)
    }
    /// Drain up to 4096 ciphertext bytes for one exact lane, preserving partial I/O.
    /// # Errors
    /// Closed state, invalid buffer or exhausted handshake output refuses.
    pub fn drain_tls(
        &mut self,
        lane: TlsLaneV1,
        output: &mut [u8],
    ) -> Result<usize, TlsChannelErrorV1> {
        self.inner.drain_tls(lane, output)
    }
    /// Queue bounded opaque bytes only after both lanes pair; not a receipt.
    /// # Errors
    /// Unpaired, closed, empty or oversized input closes; full returns backpressure.
    pub fn queue_application(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
    ) -> Result<TlsQueueResultV1, TlsChannelErrorV1> {
        self.inner.queue_application(lane, body)
    }
    /// Take one opaque zeroizing record. This does not parse or consume authority.
    /// # Errors
    /// Failed transport cannot release application records.
    pub fn take_application(
        &mut self,
        lane: TlsLaneV1,
    ) -> Result<Option<DecryptedApplicationV1>, TlsChannelErrorV1> {
        self.inner.take_application(lane)
    }
    /// Current pinned two-lane context agreement, not fresh-user authentication.
    #[must_use]
    pub fn is_paired(&self) -> bool {
        self.inner.is_paired()
    }
    /// Permanently drop both lanes. No retry or receipt is generated.
    pub fn close(&mut self) {
        self.inner.close();
    }
    /// Local closure only; no clock or process supervision is provided here.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
}
impl fmt::Debug for AuthenticationTlsPairV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthenticationTlsPairV1([redacted])")
    }
}

#[cfg(all(test, feature = "tls-material-issuer-evidence"))]
#[path = "authentication_tests.rs"]
mod tests;
