//! One encrypted request/debit exchange; no password, login or native permit.
use super::{
    NativeAuthenticationAttemptLedgerV1, NativeAuthenticationAttemptPeerV1, REFUSED, Result,
    checked,
};
use rustix::{
    fd::OwnedFd,
    io::Errno,
    net::{self, SendFlags},
};
use std::{fmt, time::Instant};
use wobbegong_secure_client_channel::{
    AuthenticationTlsPairV1 as Pair, LocalTlsIdentityV1, TlsLaneV1 as Lane, TlsQueueResultV1,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
use super::super::super::native_authentication_attempt_protocol::{
    APPLICATION, DOMAIN, PACKETS_MAX, TRANSCRIPT_MAX,
};
use super::super::super::native_authentication_attempt_protocol::{
    Budget, CHUNK, Input, LANES, PUBLIC_MAX, WIRE_MAX, application, parse_public, parse_tls,
    public_packet, request_scope, tls_packet, transcript,
};

struct Offer {
    identity: LocalTlsIdentityV1,
    bytes: Vec<u8>,
    sent: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Request,
    Debiting,
    Reply,
    Confirmation,
}

/// Root-side owner of one kernel-account-bound encrypted attempt debit.
///
/// Only public certificates/challenges and ciphertext cross the supplied,
/// exclusively owned SEQPACKET connection. All packets require the original
/// kernel sender. Fresh process-local certificates and the exact bootstrap
/// transcript bind both existing authentication-TLS lanes. Private operation
/// context is sent only inside TLS; no password or arbitrary application is read.
///
/// A trusted service must independently admit its listener and execution. It
/// accepts one nonzero encrypted correlation digest, not an out-of-band assertion
/// of native intent. The retained client must bind that digest to its own live
/// operation and account. No daemon, privilege setup, NSS/PAM account mapping or
/// native-owner join is installed here. This component cannot authorize
/// a credential attempt or unlock; a successful Boolean is only an observation.
/// Same-UID callers may exhaust the account's budget. Root/OS/input/display and
/// canonical persistent storage remain trusted.
///
/// Drive off live GUI/native supervision: proc/storage/crypto work is bounded,
/// not preemptible. Both the original Instant and fixed BOOTTIME budget cover
/// issuance, handshake, synchronized debit and confirmation without renewal.
/// Error, cancellation, drop or lost confirmation never refunds a debit.
pub struct NativeAuthenticationAttemptChannelV1 {
    peer: NativeAuthenticationAttemptPeerV1,
    offer: Option<Offer>,
    pair: Option<Pair>,
    input: Option<Input>,
    output: Option<Vec<u8>>,
    scope: Zeroizing<[u8; 32]>,
    confirmation: Zeroizing<[u8; 32]>,
    phase: Phase,
    received: Budget,
    sent: Budget,
}
impl fmt::Debug for NativeAuthenticationAttemptChannelV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeAuthenticationAttemptChannelV1([REDACTED])")
    }
}
impl NativeAuthenticationAttemptLedgerV1 {
    /// Begin one encrypted request/debit exchange on an independently admitted fd.
    /// The request correlation arrives only inside TLS. Its value is not native
    /// intent or human authority. The peer's UID is kernel-derived; no account
    /// selector is accepted and no out-of-band expected digest is required.
    /// # Errors
    /// Peer/ledger/deadline checks or fresh local TLS issuance.
    /// Never debits here and never extends the original deadline.
    pub fn begin_encrypted_peer_debit(
        &self,
        socket: OwnedFd,
        original_deadline: Instant,
    ) -> Result<NativeAuthenticationAttemptChannelV1> {
        let peer = self.begin_peer_debit(socket, original_deadline)?;
        if peer.challenge[..16] == [0; 16] {
            return Err(REFUSED);
        }
        let identity = checked(LocalTlsIdentityV1::authentication_broker())?;
        let bytes = public_packet(1, &peer.challenge, identity.public_identity())?;
        peer.check(self)?;
        Ok(NativeAuthenticationAttemptChannelV1 {
            peer,
            offer: Some(Offer {
                identity,
                bytes,
                sent: false,
            }),
            pair: None,
            input: None,
            output: None,
            scope: Zeroizing::new([0; 32]),
            confirmation: Zeroizing::new([0; 32]),
            phase: Phase::Request,
            received: Budget::default(),
            sent: Budget::default(),
        })
    }
}
impl NativeAuthenticationAttemptChannelV1 {
    /// Perform bounded nonblocking IPC progress and at most one synchronous debit.
    /// `false` means pending. `true` means a matching encrypted request was charged
    /// once and its live kernel peer echoed a fresh encrypted post-debit nonce.
    /// This is neither credential verification nor a transferable authorization.
    /// Completion/error spends this owner and erases its context; no retry/refund.
    /// # Errors
    /// Peer/deadline loss, malformed/extra/profile-mismatched input, exceeded byte/
    /// packet caps, TLS/cooldown/storage refusal or reuse. All close permanently.
    pub fn poll_debit(&mut self, ledger: &mut NativeAuthenticationAttemptLedgerV1) -> Result<bool> {
        let result = self.advance(ledger);
        if !matches!(result, Ok(false)) {
            self.cancel();
        }
        result
    }
    /// Permanently retire this exchange; no refund or authentication result.
    pub fn cancel(&mut self) {
        self.peer.close();
        self.offer = None;
        if let Some(mut pair) = self.pair.take() {
            pair.close();
        }
        self.input = None;
        self.output = None;
        self.scope.zeroize();
        self.confirmation.zeroize();
    }
    fn send(&self, bytes: &[u8]) -> Result<bool> {
        match net::send(
            self.peer.socket.as_ref().ok_or(REFUSED)?,
            bytes,
            SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
        ) {
            Ok(n) if n == bytes.len() => Ok(true),
            Err(Errno::AGAIN | Errno::INTR) => Ok(false),
            _ => Err(REFUSED),
        }
    }
    fn bootstrap(&mut self, ledger: &NativeAuthenticationAttemptLedgerV1) -> Result<()> {
        let offer = self.offer.as_ref().ok_or(REFUSED)?;
        if offer.sent {
            let mut bytes = [0; PUBLIC_MAX + 1];
            if let Some(n) = self.peer.receive_bounded(&mut bytes)? {
                self.received.charge(n)?;
                let public = parse_public(&bytes[..n], 2, &self.peer.challenge)?;
                self.peer.check(ledger)?;
                let offer = self.offer.take().ok_or(REFUSED)?;
                let context = transcript(&offer.bytes, &bytes[..n]);
                let material = checked(offer.identity.bind_peer(public))?;
                self.pair = Some(checked(Pair::broker(
                    material,
                    checked(self.peer.challenge[..16].try_into())?,
                    self.peer.challenge,
                    context,
                ))?);
            }
        } else if self.send(&offer.bytes)? {
            self.sent.charge(offer.bytes.len())?;
            self.offer.as_mut().ok_or(REFUSED)?.sent = true;
        }
        self.peer.check(ledger)
    }
    fn receive_tls(&mut self) -> Result<()> {
        if self.input.is_none() {
            let mut bytes = [0; WIRE_MAX + 1];
            if let Some(n) = self.peer.receive_bounded(&mut bytes)? {
                self.received.charge(n)?;
                let (lane, bytes) = parse_tls(&bytes[..n])?;
                self.input = Some(Input {
                    lane,
                    bytes: bytes.to_vec(),
                    used: 0,
                });
            }
        }
        if let Some(input) = &mut self.input {
            let n = checked(
                self.pair
                    .as_mut()
                    .ok_or(REFUSED)?
                    .ingest_tls(input.lane, &input.bytes[input.used..]),
            )?;
            if n > input.bytes.len() - input.used {
                return Err(REFUSED);
            }
            input.used += n;
            if input.used == input.bytes.len() {
                self.input = None;
            }
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        if let Some(bytes) = &self.output {
            if !self.send(bytes)? {
                return Ok(());
            }
            self.output = None;
        }
        for lane in LANES {
            let mut bytes = [0; CHUNK];
            let n = checked(
                self.pair
                    .as_mut()
                    .ok_or(REFUSED)?
                    .drain_tls(lane, &mut bytes),
            )?;
            if n == 0 {
                continue;
            }
            let packet = tls_packet(lane, &bytes[..n])?;
            self.sent.charge(packet.len())?;
            if !self.send(&packet)? {
                self.output = Some(packet);
                break;
            }
        }
        Ok(())
    }
    fn advance(&mut self, ledger: &mut NativeAuthenticationAttemptLedgerV1) -> Result<bool> {
        self.peer.check(ledger)?;
        if self.phase == Phase::Debiting {
            return Err(REFUSED);
        }
        if self.offer.is_some() {
            self.bootstrap(ledger)?;
            return Ok(false);
        }
        self.receive_tls()?;
        self.peer.check(ledger)?;
        let pair = self.pair.as_mut().ok_or(REFUSED)?;
        if checked(pair.take_application(Lane::Data))?.is_some() {
            return Err(REFUSED);
        }
        if let Some(body) = checked(pair.take_application(Lane::Control))? {
            if checked(pair.take_application(Lane::Control))?.is_some() || self.input.is_some() {
                return Err(REFUSED);
            }
            match self.phase {
                Phase::Request => {
                    self.scope = request_scope(body.as_bytes())?;
                    checked(getrandom::fill(&mut *self.confirmation))?;
                    if *self.confirmation == [0; 32] {
                        return Err(REFUSED);
                    }
                    self.peer.check(ledger)?;
                    // Mark first, so even a caught unwinding storage call cannot
                    // make this owner enter the debit transition a second time.
                    self.phase = Phase::Debiting;
                    ledger.debit_scoped(self.peer.expected.uid.as_raw(), &self.peer.deadline)?;
                    self.peer.check(ledger)?;
                    // The only debit transition; no retry even if queuing stalls.
                    self.phase = Phase::Reply;
                }
                Phase::Confirmation => {
                    if body.as_bytes()
                        != application(3, &self.scope, Some(&self.confirmation))?.as_slice()
                        || self.output.is_some()
                    {
                        return Err(REFUSED);
                    }
                    let mut extra = [0; WIRE_MAX + 1];
                    if self.peer.receive_bounded(&mut extra)?.is_some() {
                        return Err(REFUSED);
                    }
                    self.peer.check(ledger)?;
                    return Ok(true);
                }
                Phase::Reply | Phase::Debiting => return Err(REFUSED),
            }
        }
        if self.phase == Phase::Reply {
            let reply = application(2, &self.scope, Some(&self.confirmation))?;
            if checked(
                self.pair
                    .as_mut()
                    .ok_or(REFUSED)?
                    .queue_application(Lane::Control, &reply),
            )? == TlsQueueResultV1::Queued
            {
                self.phase = Phase::Confirmation;
            }
        }
        self.flush()?;
        self.peer.check(ledger)?;
        Ok(false)
    }
}
impl Drop for NativeAuthenticationAttemptChannelV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[cfg(all(test, feature = "native-linux-authentication-attempt-client-evidence"))]
#[path = "native_authentication_attempt_client_tests.rs"]
mod client_tests;
#[cfg(test)]
#[path = "native_authentication_attempt_channel_tests.rs"]
mod tests;
