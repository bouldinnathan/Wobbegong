//! Exact candidate display transcript calculations, never capability admission.
//!
//! All inputs are caller-supplied, unauthenticated bytes. Matching public hashes
//! cannot authenticate their sender, the attached descriptors or the display.
//! The pure helpers own no runtime or authority. The separately gated exchange
//! module joins byte/certificate bindings, v2 pipes and a bounded claim lifetime;
//! it still does not establish provider, actual delivery or display admission.
use contract::display_bootstrap::{
    DISPLAY_TRANSCRIPT_DOMAIN_V2, UntrustedDisplayBootstrapV2, decode_display_bootstrap_v2,
    decode_display_ready_v2,
};
use core::fmt;
use sha2::{Digest, Sha256};

/// Content-free candidate syntax or byte-binding mismatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisplayTranscriptErrorV2;
impl fmt::Display for DisplayTranscriptErrorV2 {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("display transcript binding refused")
    }
}
impl core::error::Error for DisplayTranscriptErrorV2 {}
type Result<T> = core::result::Result<T, DisplayTranscriptErrorV2>;

fn offer_binding(bytes: &[u8]) -> Result<(&[u8; 16], &[u8; 32])> {
    match decode_display_bootstrap_v2(bytes).map_err(|_| DisplayTranscriptErrorV2)? {
        UntrustedDisplayBootstrapV2::Offer {
            attachment, grant, ..
        } => Ok((attachment, grant)),
        UntrustedDisplayBootstrapV2::Reply { .. } => Err(DisplayTranscriptErrorV2),
    }
}

/// SHA-256 of a complete, syntactically valid candidate v2 Offer, without reencoding.
///
/// This is the reply's byte binding, not a capability identifier or authority.
/// It includes the domain, kind, attachment, grant, role tags and certificates.
/// Public certificates remain opaque bounded bytes, not authenticated chains.
/// No allocation or I/O is performed; the codec bounds input before hashing.
///
/// # Errors
/// Invalid/oversized/trailing/cross-version bytes or a non-Offer record.
pub fn hash_display_offer_v2(offer: &[u8]) -> Result<[u8; 32]> {
    offer_binding(offer)?;
    Ok(Sha256::digest(offer).into())
}

/// Hash the exact candidate domain and length-prefixed Offer/Reply transcript.
///
/// First verifies both record kinds, attachment/grant equality, and the Reply's
/// SHA-256 against the complete Offer. Neither input is reencoded. The transcript
/// is `domain || u32be(offer.len) || offer || u32be(reply.len) || reply`.
/// Input size is bounded by the candidate codec before any hashing or copying.
/// Comparisons concern public bootstrap fields; this is not a secret verifier.
///
/// # Errors
/// Any invalid syntax, wrong kind, mismatching association or Offer hash. No
/// credential, descriptor, provider, replay, lifetime or deadline is validated.
pub fn hash_display_transcript_v2(offer: &[u8], reply: &[u8]) -> Result<[u8; 32]> {
    let (attachment, grant) = offer_binding(offer)?;
    let UntrustedDisplayBootstrapV2::Reply {
        attachment: reply_attachment,
        grant: reply_grant,
        offer_sha256,
        ..
    } = decode_display_bootstrap_v2(reply).map_err(|_| DisplayTranscriptErrorV2)?
    else {
        return Err(DisplayTranscriptErrorV2);
    };
    if reply_attachment != attachment || reply_grant != grant {
        return Err(DisplayTranscriptErrorV2);
    }
    let offer_digest: [u8; 32] = Sha256::digest(offer).into();
    if *offer_sha256 != offer_digest {
        return Err(DisplayTranscriptErrorV2);
    }
    let offer_len = u32::try_from(offer.len()).map_err(|_| DisplayTranscriptErrorV2)?;
    let reply_len = u32::try_from(reply.len()).map_err(|_| DisplayTranscriptErrorV2)?;
    let mut transcript = Sha256::new();
    transcript.update(DISPLAY_TRANSCRIPT_DOMAIN_V2);
    transcript.update(offer_len.to_be_bytes());
    transcript.update(offer);
    transcript.update(reply_len.to_be_bytes());
    transcript.update(reply);
    Ok(transcript.finalize().into())
}

/// Check that one candidate Ready's bytes bind to this exact Offer and Reply.
///
/// **Success is not readiness acceptance.** The caller supplies all three
/// records and could create mutually consistent forgeries. This stateless
/// function also succeeds on repeated identical input. The separately gated
/// exchange owner checks an encrypted claim once under its own original clock;
/// actual rights/provider/child association, the earlier parent deadline and
/// continuing supervision still require concrete integration and review.
/// No unlock, private output, display authorization or production gate follows.
///
/// # Errors
/// Invalid candidate syntax or mismatch in attachment, grant, Offer digest or
/// full transcript digest. Errors never contain any supplied data.
pub fn verify_display_ready_bytes_v2(offer: &[u8], reply: &[u8], ready: &[u8]) -> Result<()> {
    let ready = decode_display_ready_v2(ready).map_err(|_| DisplayTranscriptErrorV2)?;
    let (attachment, grant) = offer_binding(offer)?;
    if ready.attachment != attachment || ready.grant != grant {
        return Err(DisplayTranscriptErrorV2);
    }
    if *ready.transcript_sha256 != hash_display_transcript_v2(offer, reply)? {
        return Err(DisplayTranscriptErrorV2);
    }
    Ok(())
}

#[cfg(feature = "linux-display-exchange-v2-evidence")]
pub(crate) mod exchange {
    use super::{hash_display_transcript_v2, verify_display_ready_bytes_v2};
    use crate::clock::ProtocolClock;
    use channel::{
        LinuxDisplayPipeOwnerV2, LinuxPipeDescriptorsV1, LocalTlsIdentityV1, TlsChannelErrorV1,
        TlsLaneV1, TlsPublicIdentityV1, TlsQueueResultV1,
    };
    use contract::display_bootstrap::{
        DISPLAY_READY_BYTES_V2, UntrustedDisplayBootstrapV2, UntrustedDisplayReadyV2,
        decode_display_bootstrap_v2, encode_display_ready_into_v2,
    };
    use core::fmt;
    use std::{boxed::Box, vec::Vec};
    use zeroize::Zeroizing;

    /// Content-free exchange refusal, never a child-reaping or display receipt.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DisplayExchangeErrorV2;
    impl fmt::Display for DisplayExchangeErrorV2 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("display exchange unavailable")
        }
    }
    impl core::error::Error for DisplayExchangeErrorV2 {}
    type Result<T> = core::result::Result<T, DisplayExchangeErrorV2>;

    /// Observed transport/claim progress, never accepted display readiness.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DisplayExchangeProgressV2 {
        /// Local identity exists; bounded Offer/Reply association is not installed.
        Preparing,
        /// Both pinned TLS lanes and exporter bindings are not yet complete.
        Pairing,
        /// Both lanes paired; no readiness claim has been sent or observed.
        Paired,
        /// GUI queued its sole claim locally; no peer receipt is implied.
        ClaimQueued,
        /// Core observed one exact encrypted claim; its original deadline remains.
        /// Repeated progress observations are not new claims or reusable permits.
        ClaimObserved,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Role {
        Core,
        Gui,
    }

    enum Phase {
        Preparing(LocalTlsIdentityV1),
        Active(Box<Active>),
    }
    struct Active {
        pipes: LinuxDisplayPipeOwnerV2,
        offer: Zeroizing<Vec<u8>>,
        reply: Zeroizing<Vec<u8>>,
        expected_ready: Zeroizing<[u8; DISPLAY_READY_BYTES_V2]>,
        claimed: bool,
    }
    struct State {
        clock: ProtocolClock,
        role: Role,
        phase: Option<Phase>,
    }

    /// Two-stage, thread-bound v2 certificate/transcript/claim lifetime owner.
    ///
    /// Construction captures one five-second BOOTTIME deadline before local key
    /// generation. Supply the resulting public identity in the candidate records,
    /// then bind those exact records and four consumed FIFO ends. This component
    /// matches its own certificates and pins the opposite record's certificates;
    /// it computes, never imports, the transcript digest used by fresh v2 TLS.
    ///
    /// No bootstrap or fifth display right is sent/received here. Caller-supplied
    /// records may be mutually consistent but unsent; attachment/grant generation,
    /// actual child/provider/delivery association and independent authorization
    /// remain external. This deadline is not automatically the earlier parent
    /// attachment deadline. A later concrete owner must retain that earlier clock.
    ///
    /// A GUI can emit one CLAIM; the core can observe it once on encrypted control.
    /// Claim observation never clears this deadline, authorizes output or hands out
    /// a reusable permit. There is deliberately no finish/clock/pipe extraction
    /// API pending the real supervised admission join. Keep driving or close/drop;
    /// expiry closes even after a valid claim. Data/application commands are refused.
    /// Synchronous OS/crypto work is checked cooperatively, not preempted. No child,
    /// provider, GTK object or external copy is cleaned up by this transport owner.
    pub struct LinuxDisplayExchangeV2 {
        state: Option<State>,
    }

    impl LinuxDisplayExchangeV2 {
        /// Capture the fixed exchange budget, then generate a local core identity.
        /// # Errors
        /// Clock, entropy, certificate or elapsed-budget failure refuses creation.
        pub fn core() -> Result<Self> {
            Self::new(Role::Core)
        }

        /// Capture the fixed exchange budget, then generate a local GUI identity.
        /// # Errors
        /// Same bounded local-identity and clock checks as [`Self::core`].
        pub fn gui() -> Result<Self> {
            Self::new(Role::Gui)
        }

        fn new(role: Role) -> Result<Self> {
            let mut clock = ProtocolClock::new().map_err(|_| DisplayExchangeErrorV2)?;
            let identity = match role {
                Role::Core => LocalTlsIdentityV1::core(),
                Role::Gui => LocalTlsIdentityV1::gui(),
            }
            .map_err(|_| DisplayExchangeErrorV2)?;
            clock.check().map_err(|_| DisplayExchangeErrorV2)?;
            Ok(Self {
                state: Some(State {
                    clock,
                    role,
                    phase: Some(Phase::Preparing(identity)),
                }),
            })
        }

        /// Copy only the bounded public certificates, before exchange binding.
        /// No private key, caller-selected certificate or trust decision is exposed.
        /// # Errors
        /// Bound/closed/expired state or copying failure closes this owner.
        pub fn public_identity(&mut self) -> Result<TlsPublicIdentityV1> {
            self.run(|state| {
                let Some(Phase::Preparing(identity)) = state.phase.as_ref() else {
                    return Err(DisplayExchangeErrorV2);
                };
                let public = identity.public_identity();
                TlsPublicIdentityV1::new(public.root_der(), public.leaf_der())
                    .map_err(|_| DisplayExchangeErrorV2)
            })
        }

        /// Bind exact bounded Offer/Reply bytes and consume four protocol FIFOs.
        /// Local root AND leaf must match our role's record; peer pins come only
        /// from the opposite record. Byte copies are retained through closure.
        /// This neither witnesses an actual send nor validates a display right.
        /// # Errors
        /// Duplicate binding, wrong local certificates, malformed/mismatched bytes,
        /// failed TLS setup or original expiry closes and drops all supplied ends.
        pub fn bind_exchange(
            &mut self,
            offer: &[u8],
            reply: &[u8],
            pipes: LinuxPipeDescriptorsV1,
        ) -> Result<()> {
            self.run(|state| {
                let Some(Phase::Preparing(identity)) = state.phase.take() else {
                    return Err(DisplayExchangeErrorV2);
                };
                let transcript =
                    hash_display_transcript_v2(offer, reply).map_err(|_| DisplayExchangeErrorV2)?;
                let UntrustedDisplayBootstrapV2::Offer {
                    attachment,
                    grant,
                    root_certificate: cr,
                    leaf_certificate: cl,
                } = decode_display_bootstrap_v2(offer).map_err(|_| DisplayExchangeErrorV2)?
                else {
                    return Err(DisplayExchangeErrorV2);
                };
                let UntrustedDisplayBootstrapV2::Reply {
                    root_certificate: gr,
                    leaf_certificate: gl,
                    ..
                } = decode_display_bootstrap_v2(reply).map_err(|_| DisplayExchangeErrorV2)?
                else {
                    return Err(DisplayExchangeErrorV2);
                };
                let (own_root, own_leaf, peer_root, peer_leaf) = if state.role == Role::Core {
                    (cr, cl, gr, gl)
                } else {
                    (gr, gl, cr, cl)
                };
                let local = identity.public_identity();
                if local.root_der() != own_root || local.leaf_der() != own_leaf {
                    return Err(DisplayExchangeErrorV2);
                }
                let peer = TlsPublicIdentityV1::new(peer_root, peer_leaf)
                    .map_err(|_| DisplayExchangeErrorV2)?;
                let material = identity
                    .bind_peer(peer)
                    .map_err(|_| DisplayExchangeErrorV2)?;
                state.clock.check().map_err(|_| DisplayExchangeErrorV2)?;
                let pipes = if state.role == Role::Core {
                    LinuxDisplayPipeOwnerV2::core(material, *attachment, *grant, transcript, pipes)
                } else {
                    LinuxDisplayPipeOwnerV2::gui(material, *attachment, *grant, transcript, pipes)
                }
                .map_err(|_| DisplayExchangeErrorV2)?;
                let mut expected_ready = Zeroizing::new([0; DISPLAY_READY_BYTES_V2]);
                let size = encode_display_ready_into_v2(
                    &UntrustedDisplayReadyV2 {
                        attachment,
                        grant,
                        transcript_sha256: &transcript,
                    },
                    &mut *expected_ready,
                )
                .map_err(|_| DisplayExchangeErrorV2)?;
                if size != DISPLAY_READY_BYTES_V2 {
                    return Err(DisplayExchangeErrorV2);
                }
                state.phase = Some(Phase::Active(Box::new(Active {
                    pipes,
                    offer: Zeroizing::new(offer.to_vec()),
                    reply: Zeroizing::new(reply.to_vec()),
                    expected_ready,
                    claimed: false,
                })));
                Ok(())
            })
        }

        /// Drive bounded TLS/claim work under the original exchange budget.
        /// # Errors
        /// Expiry, transport loss, data-lane input, wrong-role/malformed/duplicate
        /// control or invalid transcript closes before returning claim progress.
        pub fn poll_once(&mut self) -> Result<DisplayExchangeProgressV2> {
            self.run(State::advance)
        }

        /// Wait only on pipes and the ORIGINAL exchange timer, then recheck it
        /// before any active TLS work. Waits at most one second; drive again.
        /// # Errors
        /// Requires a bound exchange. Expiry/readiness/TLS/claim loss closes.
        pub fn wait_once(&mut self) -> Result<DisplayExchangeProgressV2> {
            self.run(|state| {
                let Some(Phase::Active(active)) = state.phase.as_mut() else {
                    return Err(DisplayExchangeErrorV2);
                };
                active
                    .pipes
                    .wait_for_activity_with_wakeup(state.clock.wakeup())
                    .map_err(|_| DisplayExchangeErrorV2)?;
                state.clock.check().map_err(|_| DisplayExchangeErrorV2)?;
                state.advance()
            })
        }

        /// Queue the GUI's single exact encrypted readiness CLAIM after pairing.
        /// The caller must establish actual mapping/provider ownership elsewhere;
        /// calling this method supplies no such evidence or native authority.
        /// # Errors
        /// Core role, duplicate/premature/late call or failed queue closes.
        pub fn queue_ready_claim(&mut self) -> Result<()> {
            self.run(|state| {
                let Some(Phase::Active(active)) = state.phase.as_mut() else {
                    return Err(DisplayExchangeErrorV2);
                };
                if state.role != Role::Gui
                    || active.claimed
                    || !active
                        .pipes
                        .is_paired()
                        .map_err(|_| DisplayExchangeErrorV2)?
                {
                    return Err(DisplayExchangeErrorV2);
                }
                if active
                    .pipes
                    .queue_reserved_control(&*active.expected_ready)
                    .map_err(|_| DisplayExchangeErrorV2)?
                    != TlsQueueResultV1::Queued
                {
                    return Err(DisplayExchangeErrorV2);
                }
                active.claimed = true;
                Ok(())
            })
        }

        /// Drop owned keys, retained records, pipes and timer; no child reaping.
        pub fn close(&mut self) {
            self.state = None;
        }

        /// Local closure only, not provider/child cleanup or undriven age checking.
        #[must_use]
        pub fn is_closed(&self) -> bool {
            self.state.is_none()
        }

        fn run<T>(&mut self, work: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
            let mut state = self.state.take().ok_or(DisplayExchangeErrorV2)?;
            state.check()?;
            let result = work(&mut state)?;
            state.check()?;
            self.state = Some(state);
            Ok(result)
        }
    }

    impl State {
        fn check(&mut self) -> Result<()> {
            self.clock.check().map_err(|_| DisplayExchangeErrorV2)?;
            if let Some(Phase::Active(active)) = self.phase.as_mut() {
                active
                    .pipes
                    .is_paired()
                    .map_err(|_| DisplayExchangeErrorV2)?;
            }
            self.clock.check().map_err(|_| DisplayExchangeErrorV2)
        }

        fn advance(&mut self) -> Result<DisplayExchangeProgressV2> {
            let Some(phase) = self.phase.as_mut() else {
                return Err(DisplayExchangeErrorV2);
            };
            let Phase::Active(active) = phase else {
                return Ok(DisplayExchangeProgressV2::Preparing);
            };
            active
                .pipes
                .poll_once()
                .map_err(|_| DisplayExchangeErrorV2)?;
            self.clock.check().map_err(|_| DisplayExchangeErrorV2)?;
            if !active
                .pipes
                .is_paired()
                .map_err(|_| DisplayExchangeErrorV2)?
            {
                return Ok(DisplayExchangeProgressV2::Pairing);
            }
            // No application data is admitted by this unfinished startup owner.
            active
                .pipes
                .with_application(TlsLaneV1::Data, |_, _| Err::<(), _>(TlsChannelErrorV1))
                .map_err(|_| DisplayExchangeErrorV2)?;
            // Consume at most one claim and check one buffered successor before
            // reporting it. A later-arriving duplicate is fatal on the next drive.
            for _ in 0..2 {
                let role = self.role;
                let claimed = active.claimed;
                let clock = &mut self.clock;
                let found = active
                    .pipes
                    .with_application(TlsLaneV1::Control, |body, fence| {
                        clock.check().map_err(|_| TlsChannelErrorV1)?;
                        if role != Role::Core || claimed {
                            return Err(TlsChannelErrorV1);
                        }
                        verify_display_ready_bytes_v2(&active.offer, &active.reply, body)
                            .map_err(|_| TlsChannelErrorV1)?;
                        fence.check_current()?;
                        clock.check().map_err(|_| TlsChannelErrorV1)?;
                        Ok(())
                    })
                    .map_err(|_| DisplayExchangeErrorV2)?;
                if found.is_none() {
                    break;
                }
                active.claimed = true;
            }
            Ok(match (self.role, active.claimed) {
                (_, false) => DisplayExchangeProgressV2::Paired,
                (Role::Core, true) => DisplayExchangeProgressV2::ClaimObserved,
                (Role::Gui, true) => DisplayExchangeProgressV2::ClaimQueued,
            })
        }
    }

    impl fmt::Debug for LinuxDisplayExchangeV2 {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("LinuxDisplayExchangeV2([REDACTED])")
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::hash_display_offer_v2;
        use contract::display_bootstrap::{
            encode_display_bootstrap_into_v2, encoded_display_bootstrap_len_v2,
        };
        use rustix::{
            event::{PollFd, PollFlags, poll},
            fd::{AsRawFd, OwnedFd},
            pipe::{PipeFlags, pipe_with},
            time::{Timespec, timerfd_gettime},
        };
        use std::{
            format,
            panic::{AssertUnwindSafe, catch_unwind},
            string::ToString,
            thread,
            time::{Duration, Instant},
            vec,
        };

        const ATTACHMENT: [u8; 16] = [0x51; 16];
        const GRANT: [u8; 32] = [0x62; 32];

        fn encode(value: &UntrustedDisplayBootstrapV2<'_>) -> Vec<u8> {
            let mut bytes = vec![0; encoded_display_bootstrap_len_v2(value).unwrap()];
            assert_eq!(
                encode_display_bootstrap_into_v2(value, &mut bytes).unwrap(),
                bytes.len()
            );
            bytes
        }

        fn records(core: &TlsPublicIdentityV1, gui: &TlsPublicIdentityV1) -> (Vec<u8>, Vec<u8>) {
            let offer = encode(&UntrustedDisplayBootstrapV2::Offer {
                attachment: &ATTACHMENT,
                grant: &GRANT,
                root_certificate: core.root_der(),
                leaf_certificate: core.leaf_der(),
            });
            let reply = encode(&UntrustedDisplayBootstrapV2::Reply {
                attachment: &ATTACHMENT,
                grant: &GRANT,
                offer_sha256: &hash_display_offer_v2(&offer).unwrap(),
                root_certificate: gui.root_der(),
                leaf_certificate: gui.leaf_der(),
            });
            (offer, reply)
        }

        fn ready(offer: &[u8], reply: &[u8]) -> [u8; DISPLAY_READY_BYTES_V2] {
            let mut bytes = [0; DISPLAY_READY_BYTES_V2];
            assert_eq!(
                encode_display_ready_into_v2(
                    &UntrustedDisplayReadyV2 {
                        attachment: &ATTACHMENT,
                        grant: &GRANT,
                        transcript_sha256: &hash_display_transcript_v2(offer, reply).unwrap(),
                    },
                    &mut bytes
                )
                .unwrap(),
                bytes.len()
            );
            bytes
        }

        fn endpoints() -> (LinuxPipeDescriptorsV1, [OwnedFd; 4]) {
            let flags = PipeFlags::NONBLOCK | PipeFlags::CLOEXEC;
            let (control_input, control_peer_output) = pipe_with(flags).unwrap();
            let (control_peer_input, control_output) = pipe_with(flags).unwrap();
            let (data_input, data_peer_output) = pipe_with(flags).unwrap();
            let (data_peer_input, data_output) = pipe_with(flags).unwrap();
            (
                LinuxPipeDescriptorsV1::new(control_input, control_output, data_input, data_output)
                    .unwrap(),
                [
                    control_peer_output,
                    control_peer_input,
                    data_peer_output,
                    data_peer_input,
                ],
            )
        }

        fn opposite([co, ci, d_o, di]: [OwnedFd; 4]) -> LinuxPipeDescriptorsV1 {
            LinuxPipeDescriptorsV1::new(ci, co, di, d_o).unwrap()
        }

        fn closed_ends(peers: &[OwnedFd; 4]) {
            // Observe retained opposite ends, never a dropped/reused numeric FD.
            for (index, peer) in peers.iter().enumerate() {
                closed_end(peer, index % 2 == 0);
            }
        }

        fn closed_end(peer: &OwnedFd, writer: bool) {
            let mut fds = [PollFd::new(
                peer,
                if writer {
                    PollFlags::OUT
                } else {
                    PollFlags::IN
                },
            )];
            poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .unwrap();
            assert!(
                fds[0].revents().contains(if writer {
                    PollFlags::ERR
                } else {
                    PollFlags::HUP
                }),
                "owned fixture pipe was not closed"
            );
        }

        fn active(owner: &LinuxDisplayExchangeV2) -> &Active {
            match owner.state.as_ref().unwrap().phase.as_ref().unwrap() {
                Phase::Active(active) => active,
                Phase::Preparing(_) => panic!("fixture not active"),
            }
        }

        fn timer(owner: &LinuxDisplayExchangeV2) -> (i32, Duration) {
            let fd = owner.state.as_ref().unwrap().clock.wakeup();
            let remaining = timerfd_gettime(fd).unwrap().it_value;
            (
                fd.as_raw_fd(),
                Duration::new(
                    remaining.tv_sec.try_into().unwrap(),
                    remaining.tv_nsec.try_into().unwrap(),
                ),
            )
        }

        fn wait_for_original_expiry(owner: &LinuxDisplayExchangeV2) {
            let timer = owner.state.as_ref().unwrap().clock.wakeup();
            let mut fds = [PollFd::new(&timer, PollFlags::IN)];
            assert_eq!(
                poll(
                    &mut fds,
                    Some(&Timespec {
                        tv_sec: 6,
                        tv_nsec: 0
                    })
                )
                .unwrap(),
                1
            );
            assert!(fds[0].revents().contains(PollFlags::IN));
        }

        fn pair(core: &mut LinuxDisplayExchangeV2, gui: &mut LinuxDisplayExchangeV2) {
            let start = Instant::now();
            for _ in 0..8192 {
                let c = core.poll_once().unwrap();
                let g = gui.poll_once().unwrap();
                if c == DisplayExchangeProgressV2::Paired && g == DisplayExchangeProgressV2::Paired
                {
                    return;
                }
                assert!(start.elapsed() < Duration::from_secs(5));
                thread::yield_now();
            }
            panic!("fixture pairing did not finish");
        }

        fn paired() -> (LinuxDisplayExchangeV2, LinuxDisplayExchangeV2) {
            let mut core = LinuxDisplayExchangeV2::core().unwrap();
            let mut gui = LinuxDisplayExchangeV2::gui().unwrap();
            let (offer, reply) = records(
                &core.public_identity().unwrap(),
                &gui.public_identity().unwrap(),
            );
            let (pipes, peers) = endpoints();
            core.bind_exchange(&offer, &reply, pipes).unwrap();
            gui.bind_exchange(&offer, &reply, opposite(peers)).unwrap();
            pair(&mut core, &mut gui);
            (core, gui)
        }

        fn claim(core: &mut LinuxDisplayExchangeV2, gui: &mut LinuxDisplayExchangeV2) {
            gui.queue_ready_claim().unwrap();
            for _ in 0..8192 {
                assert_eq!(
                    gui.poll_once().unwrap(),
                    DisplayExchangeProgressV2::ClaimQueued
                );
                if core.poll_once().unwrap() == DisplayExchangeProgressV2::ClaimObserved {
                    return;
                }
                thread::yield_now();
            }
            panic!("fixture claim not delivered");
        }

        // Real pinned TLS peer with access to opaque application queues: permits
        // adversarial wire records without faking handshake/readiness state.
        fn raw_peer(role: Role) -> (LinuxDisplayExchangeV2, LinuxDisplayPipeOwnerV2, Vec<u8>) {
            let mut owner = LinuxDisplayExchangeV2::new(role).unwrap();
            let local = owner.public_identity().unwrap();
            let remote = if role == Role::Core {
                LocalTlsIdentityV1::gui().unwrap()
            } else {
                LocalTlsIdentityV1::core().unwrap()
            };
            let (offer, reply) = if role == Role::Core {
                records(&local, remote.public_identity())
            } else {
                records(remote.public_identity(), &local)
            };
            let (pipes, peers) = endpoints();
            owner.bind_exchange(&offer, &reply, pipes).unwrap();
            let material = remote.bind_peer(local).unwrap();
            let transcript = hash_display_transcript_v2(&offer, &reply).unwrap();
            let mut peer = if role == Role::Core {
                LinuxDisplayPipeOwnerV2::gui(
                    material,
                    ATTACHMENT,
                    GRANT,
                    transcript,
                    opposite(peers),
                )
            } else {
                LinuxDisplayPipeOwnerV2::core(
                    material,
                    ATTACHMENT,
                    GRANT,
                    transcript,
                    opposite(peers),
                )
            }
            .unwrap();
            for _ in 0..8192 {
                peer.poll_once().unwrap();
                if owner.poll_once().unwrap() == DisplayExchangeProgressV2::Paired
                    && peer.is_paired().unwrap()
                {
                    return (owner, peer, ready(&offer, &reply).to_vec());
                }
                thread::yield_now();
            }
            panic!("raw fixture did not pair");
        }

        fn flush(peer: &mut LinuxDisplayPipeOwnerV2, lane: TlsLaneV1) {
            for _ in 0..8192 {
                peer.poll_once().unwrap();
                if peer.is_output_idle(lane).unwrap() {
                    return;
                }
                thread::yield_now();
            }
            panic!("small fixture record was not written");
        }

        fn refuses(owner: &mut LinuxDisplayExchangeV2) {
            for _ in 0..8192 {
                if owner.poll_once().is_err() {
                    assert!(owner.is_closed());
                    return;
                }
                thread::yield_now();
            }
            panic!("invalid fixture input was not refused");
        }

        #[test]
        fn actual_exchange_copies_records_and_observes_claim_without_admission() {
            let mut core = LinuxDisplayExchangeV2::core().unwrap();
            let mut gui = LinuxDisplayExchangeV2::gui().unwrap();
            assert_eq!(
                core.poll_once().unwrap(),
                DisplayExchangeProgressV2::Preparing
            );
            let (mut offer, mut reply) = records(
                &core.public_identity().unwrap(),
                &gui.public_identity().unwrap(),
            );
            let expected = ready(&offer, &reply);
            let (pipes, peers) = endpoints();
            core.bind_exchange(&offer, &reply, pipes).unwrap();
            gui.bind_exchange(&offer, &reply, opposite(peers)).unwrap();
            assert!(
                active(&core).offer.as_slice() == offer && active(&core).reply.as_slice() == reply
            );
            assert!(
                active(&core).expected_ready.as_slice().eq(&expected),
                "fixed fixture Ready changed"
            );
            offer.fill(0);
            reply.fill(0);
            pair(&mut core, &mut gui);
            claim(&mut core, &mut gui);
            assert!(active(&core).claimed && active(&gui).claimed);
            // This is retained progress, not a newly consumed record or permit.
            assert_eq!(
                core.poll_once().unwrap(),
                DisplayExchangeProgressV2::ClaimObserved
            );
            assert!(timer(&core).1 > Duration::ZERO && timer(&gui).1 > Duration::ZERO);
        }

        #[test]
        fn original_timer_is_retained_across_bind_pair_wait_and_claim() {
            let mut core = LinuxDisplayExchangeV2::core().unwrap();
            let before = timer(&core);
            let mut gui = LinuxDisplayExchangeV2::gui().unwrap();
            let (offer, reply) = records(
                &core.public_identity().unwrap(),
                &gui.public_identity().unwrap(),
            );
            thread::sleep(Duration::from_millis(25));
            let (pipes, peers) = endpoints();
            core.bind_exchange(&offer, &reply, pipes).unwrap();
            let bound = timer(&core);
            assert_eq!(before.0, bound.0);
            assert!(bound.1 < before.1);
            gui.bind_exchange(&offer, &reply, opposite(peers)).unwrap();
            pair(&mut core, &mut gui);
            gui.queue_ready_claim().unwrap();
            // Explicitly place bytes in the FIFO before the bounded wait-only join.
            for _ in 0..16 {
                gui.poll_once().unwrap();
            }
            assert_eq!(
                core.wait_once().unwrap(),
                DisplayExchangeProgressV2::ClaimObserved
            );
            let observed = timer(&core);
            assert_eq!(before.0, observed.0);
            assert!(observed.1 > Duration::ZERO && observed.1 < bound.1);
        }

        #[test]
        fn each_local_root_and_leaf_substitution_refuses_and_retires_pipes() {
            for role in [Role::Core, Role::Gui] {
                for substitution in 0..3 {
                    let mut owner = LinuxDisplayExchangeV2::new(role).unwrap();
                    let local = owner.public_identity().unwrap();
                    let other = LocalTlsIdentityV1::core().unwrap();
                    let remote = LocalTlsIdentityV1::gui().unwrap();
                    let changed = TlsPublicIdentityV1::new(
                        if substitution == 1 {
                            local.root_der()
                        } else {
                            other.public_identity().root_der()
                        },
                        if substitution != 0 {
                            other.public_identity().leaf_der()
                        } else {
                            local.leaf_der()
                        },
                    )
                    .unwrap();
                    let (offer, reply) = if role == Role::Core {
                        records(&changed, remote.public_identity())
                    } else {
                        records(remote.public_identity(), &changed)
                    };
                    let (pipes, peers) = endpoints();
                    assert!(owner.bind_exchange(&offer, &reply, pipes).is_err());
                    assert!(owner.is_closed());
                    closed_ends(&peers);
                }
            }
        }

        #[test]
        fn swapped_role_records_and_invalid_transcript_refuse_before_pairing() {
            for mutation in 0..9 {
                let mut owner = LinuxDisplayExchangeV2::core().unwrap();
                let local = owner.public_identity().unwrap();
                let peer = LocalTlsIdentityV1::gui().unwrap();
                let (mut offer, mut reply) = records(&local, peer.public_identity());
                match mutation {
                    0 => (offer, reply) = records(peer.public_identity(), &local),
                    1 => {
                        offer.pop();
                    }
                    2 => {
                        reply.pop();
                    }
                    3 => offer.push(0),
                    4 => reply.push(0),
                    5 => offer[0] ^= 1,
                    6 => reply[42] ^= 1, // attachment disagreement
                    7 => reply[90] ^= 1, // Offer hash disagreement
                    8 => core::mem::swap(&mut offer, &mut reply),
                    _ => unreachable!(),
                }
                let (pipes, peers) = endpoints();
                assert!(owner.bind_exchange(&offer, &reply, pipes).is_err());
                assert!(owner.is_closed());
                closed_ends(&peers);
            }
        }

        #[test]
        fn each_recorded_peer_root_and_leaf_is_enforced_by_actual_tls() {
            for role in [Role::Core, Role::Gui] {
                for substitution in 0..3 {
                    let mut owner = LinuxDisplayExchangeV2::new(role).unwrap();
                    let local = owner.public_identity().unwrap();
                    let actual_peer = if role == Role::Core {
                        LocalTlsIdentityV1::gui()
                    } else {
                        LocalTlsIdentityV1::core()
                    }
                    .unwrap();
                    let other = if role == Role::Core {
                        LocalTlsIdentityV1::gui()
                    } else {
                        LocalTlsIdentityV1::core()
                    }
                    .unwrap();
                    let claimed_peer = TlsPublicIdentityV1::new(
                        if substitution == 1 {
                            actual_peer.public_identity().root_der()
                        } else {
                            other.public_identity().root_der()
                        },
                        if substitution == 0 {
                            actual_peer.public_identity().leaf_der()
                        } else {
                            other.public_identity().leaf_der()
                        },
                    )
                    .unwrap();
                    let (offer, reply) = if role == Role::Core {
                        records(&local, &claimed_peer)
                    } else {
                        records(&claimed_peer, &local)
                    };
                    let (pipes, peers) = endpoints();
                    owner.bind_exchange(&offer, &reply, pipes).unwrap();
                    let material = actual_peer.bind_peer(local).unwrap();
                    let transcript = hash_display_transcript_v2(&offer, &reply).unwrap();
                    let mut peer = if role == Role::Core {
                        LinuxDisplayPipeOwnerV2::gui(
                            material,
                            ATTACHMENT,
                            GRANT,
                            transcript,
                            opposite(peers),
                        )
                    } else {
                        LinuxDisplayPipeOwnerV2::core(
                            material,
                            ATTACHMENT,
                            GRANT,
                            transcript,
                            opposite(peers),
                        )
                    }
                    .unwrap();
                    for _ in 0..8192 {
                        let _ = peer.poll_once();
                        if owner.poll_once().is_err() {
                            break;
                        }
                        thread::yield_now();
                    }
                    assert!(owner.is_closed(), "unpinned peer was not refused");
                }
            }
        }

        #[test]
        fn malformed_and_misbound_encrypted_ready_claims_are_refused() {
            for mutation in 0..7 {
                let (mut owner, mut peer, mut bytes) = raw_peer(Role::Core);
                match mutation {
                    0 => bytes[0] ^= 1,
                    1 => bytes[37] ^= 1,  // kind
                    2 => bytes[38] ^= 1,  // attachment
                    3 => bytes[54] ^= 1,  // grant
                    4 => bytes[100] ^= 1, // transcript hash
                    5 => {
                        bytes.pop();
                    }
                    6 => bytes.push(0),
                    _ => unreachable!(),
                }
                assert_eq!(
                    peer.queue_control(&bytes).unwrap(),
                    TlsQueueResultV1::Queued
                );
                flush(&mut peer, TlsLaneV1::Control);
                refuses(&mut owner);
            }
        }

        #[test]
        fn buffered_duplicate_claim_refuses_before_returning_observed_progress() {
            let (mut owner, mut peer, bytes) = raw_peer(Role::Core);
            for _ in 0..2 {
                assert_eq!(
                    peer.queue_control(&bytes).unwrap(),
                    TlsQueueResultV1::Queued
                );
            }
            flush(&mut peer, TlsLaneV1::Control);
            assert!(owner.poll_once().is_err());
            assert!(owner.is_closed());
        }

        #[test]
        fn later_duplicate_cannot_be_observed_twice() {
            let (mut owner, mut peer, bytes) = raw_peer(Role::Core);
            assert_eq!(
                peer.queue_control(&bytes).unwrap(),
                TlsQueueResultV1::Queued
            );
            flush(&mut peer, TlsLaneV1::Control);
            assert_eq!(
                owner.poll_once().unwrap(),
                DisplayExchangeProgressV2::ClaimObserved
            );
            assert_eq!(
                peer.queue_control(&bytes).unwrap(),
                TlsQueueResultV1::Queued
            );
            flush(&mut peer, TlsLaneV1::Control);
            assert!(owner.poll_once().is_err());
            assert!(owner.is_closed());
        }

        #[test]
        fn data_lane_and_core_to_gui_control_are_not_ready() {
            for role in [Role::Core, Role::Gui] {
                let (mut owner, mut peer, bytes) = raw_peer(role);
                assert_eq!(peer.queue_data(&bytes).unwrap(), TlsQueueResultV1::Queued);
                flush(&mut peer, TlsLaneV1::Data);
                refuses(&mut owner);
            }
            let (mut owner, mut peer, bytes) = raw_peer(Role::Gui);
            assert_eq!(
                peer.queue_control(&bytes).unwrap(),
                TlsQueueResultV1::Queued
            );
            flush(&mut peer, TlsLaneV1::Control);
            refuses(&mut owner);
        }

        #[test]
        fn claim_queue_requires_gui_paired_and_not_already_queued() {
            let mut preparing = LinuxDisplayExchangeV2::gui().unwrap();
            assert!(preparing.queue_ready_claim().is_err() && preparing.is_closed());
            let mut gui = LinuxDisplayExchangeV2::gui().unwrap();
            let core = LocalTlsIdentityV1::core().unwrap();
            let (offer, reply) = records(core.public_identity(), &gui.public_identity().unwrap());
            let (pipes, peers) = endpoints();
            gui.bind_exchange(&offer, &reply, pipes).unwrap();
            assert!(gui.queue_ready_claim().is_err() && gui.is_closed());
            closed_ends(&peers);
            let (mut core, mut gui) = paired();
            assert!(core.queue_ready_claim().is_err() && core.is_closed());
            gui.close();
            let (_core, mut gui) = paired();
            gui.queue_ready_claim().unwrap();
            assert!(gui.queue_ready_claim().is_err() && gui.is_closed());
        }

        #[test]
        fn bound_identity_access_and_preparing_wait_fail_closed() {
            let mut owner = LinuxDisplayExchangeV2::core().unwrap();
            assert!(owner.wait_once().is_err() && owner.is_closed());
            let (mut core, _gui) = paired();
            assert!(core.public_identity().is_err() && core.is_closed());
        }

        #[test]
        fn duplicate_binding_retires_both_existing_and_new_pipe_sets() {
            let mut owner = LinuxDisplayExchangeV2::core().unwrap();
            let remote = LocalTlsIdentityV1::gui().unwrap();
            let (offer, reply) =
                records(&owner.public_identity().unwrap(), remote.public_identity());
            let (pipes, peers) = endpoints();
            owner.bind_exchange(&offer, &reply, pipes).unwrap();
            let (new_pipes, new_peers) = endpoints();
            assert!(owner.bind_exchange(&offer, &reply, new_pipes).is_err());
            assert!(owner.is_closed());
            closed_ends(&peers);
            closed_ends(&new_peers);
            let (late_pipes, late_peers) = endpoints();
            assert!(owner.bind_exchange(&offer, &reply, late_pipes).is_err());
            closed_ends(&late_peers);
        }

        #[test]
        fn close_drop_callback_failure_and_unwind_retire_all_owned_pipe_ends() {
            for mode in 0..4 {
                let mut owner = LinuxDisplayExchangeV2::core().unwrap();
                let remote = LocalTlsIdentityV1::gui().unwrap();
                let (offer, reply) =
                    records(&owner.public_identity().unwrap(), remote.public_identity());
                let (pipes, peers) = endpoints();
                owner.bind_exchange(&offer, &reply, pipes).unwrap();
                match mode {
                    0 => {
                        owner.close();
                        assert!(owner.is_closed());
                    }
                    1 => drop(owner),
                    2 => {
                        assert!(owner.run(|_| Err::<(), _>(DisplayExchangeErrorV2)).is_err());
                        assert!(owner.is_closed());
                    }
                    3 => {
                        assert!(
                            catch_unwind(AssertUnwindSafe(|| {
                                let _ = owner.run::<()>(|_| panic!("fixed fixture unwind"));
                            }))
                            .is_err()
                        );
                        assert!(owner.is_closed());
                    }
                    _ => unreachable!(),
                }
                closed_ends(&peers);
            }
        }

        #[test]
        fn loss_of_each_peer_end_closes_exchange() {
            for index in 0..4 {
                let mut owner = LinuxDisplayExchangeV2::core().unwrap();
                let remote = LocalTlsIdentityV1::gui().unwrap();
                let (offer, reply) =
                    records(&owner.public_identity().unwrap(), remote.public_identity());
                let (pipes, peers) = endpoints();
                owner.bind_exchange(&offer, &reply, pipes).unwrap();
                let mut peers = peers.map(Some);
                drop(peers[index].take());
                assert!(owner.poll_once().is_err());
                assert!(owner.is_closed());
                for (position, peer) in peers.iter().enumerate() {
                    if let Some(peer) = peer {
                        closed_end(peer, position % 2 == 0);
                    }
                }
            }
        }

        #[test]
        fn prebinding_expiry_refuses_poll_identity_and_new_binding() {
            let mut bind = LinuxDisplayExchangeV2::core().unwrap();
            let local = bind.public_identity().unwrap();
            let mut identity = LinuxDisplayExchangeV2::core().unwrap();
            let mut drive = LinuxDisplayExchangeV2::core().unwrap();
            let peer = LocalTlsIdentityV1::gui().unwrap();
            let (offer, reply) = records(&local, peer.public_identity());
            wait_for_original_expiry(&drive);
            let (pipes, peers) = endpoints();
            assert!(drive.poll_once().is_err() && drive.is_closed());
            assert!(identity.public_identity().is_err() && identity.is_closed());
            assert!(bind.bind_exchange(&offer, &reply, pipes).is_err() && bind.is_closed());
            closed_ends(&peers);
        }

        #[test]
        fn observed_claim_never_clears_original_expiry() {
            let (mut core, mut gui) = paired();
            claim(&mut core, &mut gui);
            wait_for_original_expiry(&gui);
            assert!(core.wait_once().is_err() && core.is_closed());
            assert!(gui.poll_once().is_err() && gui.is_closed());
        }

        #[test]
        fn late_buffered_claim_cannot_be_returned_by_poll_or_wait() {
            for wait in [false, true] {
                let (mut owner, mut peer, bytes) = raw_peer(Role::Core);
                assert_eq!(
                    peer.queue_control(&bytes).unwrap(),
                    TlsQueueResultV1::Queued
                );
                flush(&mut peer, TlsLaneV1::Control);
                wait_for_original_expiry(&owner);
                let result = if wait {
                    owner.wait_once()
                } else {
                    owner.poll_once()
                };
                assert!(result.is_err() && owner.is_closed());
            }
        }

        #[test]
        fn owner_remains_nonclone_thread_bound_and_errors_are_content_free() {
            macro_rules! not_impl {
                ($bound:path) => {{
                    trait AmbiguousIfImplemented<A> {
                        fn probe() {}
                    }
                    impl<T> AmbiguousIfImplemented<()> for T {}
                    impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                    let _ = <LinuxDisplayExchangeV2 as AmbiguousIfImplemented<_>>::probe;
                }};
            }
            not_impl!(Clone);
            not_impl!(Send);
            not_impl!(Sync);
            let mut owner = LinuxDisplayExchangeV2::core().unwrap();
            assert_eq!(format!("{owner:?}"), "LinuxDisplayExchangeV2([REDACTED])");
            assert_eq!(
                DisplayExchangeErrorV2.to_string(),
                "display exchange unavailable"
            );
            assert_eq!(
                format!("{DisplayExchangeErrorV2:?}"),
                "DisplayExchangeErrorV2"
            );
            owner.close();
            owner.close();
            assert!(owner.poll_once().is_err());
            assert!(owner.wait_once().is_err());
            assert!(owner.public_identity().is_err());
            assert!(owner.queue_ready_claim().is_err());
            assert!(owner.is_closed());
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::{format, string::ToString, vec, vec::Vec};

    const DOMAIN: &[u8] = b"org.wobbegong.client.display-bootstrap.v2";
    const READY: &[u8] = b"org.wobbegong.client.display-ready.v2";
    const OFFER_HASH: &str = "a06a08dd7417ac6b0e87462b08bd0961c660fe1f1df2d5bf847ca373e91bd3d3";
    const TRANSCRIPT_HASH: &str =
        "389a637a67c200dd9c758b20513dbb49f710d7353d3fe6345ea92045a0072fd2";

    fn digest_literal(value: &str) -> [u8; 32] {
        assert_eq!(value.len(), 64);
        core::array::from_fn(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap()
        })
    }

    fn certificate(bytes: &mut Vec<u8>, value: &[u8]) {
        bytes.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(value);
    }

    // Literal independently constructed layouts, not encoder/decoder round trips.
    // These synthetic certificate bytes are deliberately not valid TLS identities.
    fn offer(root: &[u8], leaf: &[u8]) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.push(1);
        bytes.extend(1..=16);
        bytes.extend(33..=64);
        bytes.extend(1..=5);
        certificate(&mut bytes, root);
        certificate(&mut bytes, leaf);
        bytes
    }

    fn reply(hash: [u8; 32], root: &[u8], leaf: &[u8]) -> Vec<u8> {
        let mut bytes = DOMAIN.to_vec();
        bytes.push(2);
        bytes.extend(1..=16);
        bytes.extend(33..=64);
        bytes.extend_from_slice(&hash);
        certificate(&mut bytes, root);
        certificate(&mut bytes, leaf);
        bytes
    }

    fn ready(hash: [u8; 32]) -> Vec<u8> {
        let mut bytes = READY.to_vec();
        bytes.push(1);
        bytes.extend(1..=16);
        bytes.extend(33..=64);
        bytes.extend_from_slice(&hash);
        bytes
    }

    fn literal_records() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        (
            offer(&[0xa1, 0, 0xff], &[0xb1, 0xb2]),
            reply(digest_literal(OFFER_HASH), &[0xc1], &[0xd1, 0, 0xd2]),
            ready(digest_literal(TRANSCRIPT_HASH)),
        )
    }

    #[test]
    fn independent_known_answers_bind_exact_bytes_including_nuls_and_certificates() {
        // Expected hashes were computed independently with Python hashlib over
        // the literal domains, big-endian lengths and marker bytes above.
        let (offer, reply, ready) = literal_records();
        assert_eq!((offer.len(), reply.len(), ready.len()), (104, 130, 118));
        assert_eq!(
            hash_display_offer_v2(&offer),
            Ok(digest_literal(OFFER_HASH))
        );
        assert_eq!(
            hash_display_transcript_v2(&offer, &reply),
            Ok(digest_literal(TRANSCRIPT_HASH))
        );
        assert_eq!(
            verify_display_ready_bytes_v2(&offer, &reply, &ready),
            Ok(())
        );
    }

    #[test]
    fn independent_maximum_certificate_known_answers_match_without_reencoding() {
        let offer = offer(&[0xa1; 4096], &[0xb1; 4096]);
        let hash =
            digest_literal("2be424e11e47175a32104826b01328ecb7b43d0fe7a8c0ebd50c943bcc2ef879");
        let reply = reply(hash, &[0xc1; 4096], &[0xd1; 4096]);
        let transcript =
            digest_literal("3e742b108e4447660cbe053b6cde20ebeadee08e3bb412fe1f7185ce6fd9bf9b");
        assert_eq!((offer.len(), reply.len()), (8291, 8318));
        assert_eq!(hash_display_offer_v2(&offer), Ok(hash));
        assert_eq!(hash_display_transcript_v2(&offer, &reply), Ok(transcript));
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &ready(transcript)).is_ok());
    }

    #[test]
    fn every_single_bit_mutation_breaks_the_complete_ready_binding() {
        let (offer, reply, ready) = literal_records();
        for bit in 0..8 {
            for index in 0..offer.len() {
                let mut changed = offer.clone();
                changed[index] ^= 1 << bit;
                assert!(verify_display_ready_bytes_v2(&changed, &reply, &ready).is_err());
            }
            for index in 0..reply.len() {
                let mut changed = reply.clone();
                changed[index] ^= 1 << bit;
                assert!(verify_display_ready_bytes_v2(&offer, &changed, &ready).is_err());
            }
            for index in 0..ready.len() {
                let mut changed = ready.clone();
                changed[index] ^= 1 << bit;
                assert!(verify_display_ready_bytes_v2(&offer, &reply, &changed).is_err());
            }
        }
    }

    #[test]
    fn hash_checks_offer_identity_even_when_reply_contains_its_correct_digest() {
        let (offer, reply, _) = literal_records();
        for index in DOMAIN.len() + 1..DOMAIN.len() + 49 {
            let mut changed = reply.clone();
            changed[index] ^= 0x80;
            assert!(hash_display_transcript_v2(&offer, &changed).is_err());
        }
    }

    #[test]
    fn correct_transcript_digest_does_not_replace_ready_attachment_or_grant_checks() {
        let (offer, reply, ready) = literal_records();
        for index in READY.len() + 1..READY.len() + 49 {
            let mut changed = ready.clone();
            changed[index] ^= 0x80;
            assert!(verify_display_ready_bytes_v2(&offer, &reply, &changed).is_err());
        }
    }

    #[test]
    fn identical_ids_cannot_substitute_another_offer_or_reply_certificate() {
        let (original, original_reply, original_ready) = literal_records();
        let changed_offer = offer(&[0xa2, 0, 0xff], &[0xb1, 0xb2]);
        assert!(hash_display_transcript_v2(&changed_offer, &original_reply).is_err());
        let new_reply = reply(
            hash_display_offer_v2(&changed_offer).unwrap(),
            &[0xc1],
            &[0xd1, 0, 0xd2],
        );
        assert!(hash_display_transcript_v2(&changed_offer, &new_reply).is_ok());
        assert!(
            verify_display_ready_bytes_v2(&changed_offer, &new_reply, &original_ready).is_err()
        );
        let changed_reply = reply(digest_literal(OFFER_HASH), &[0xc2], &[0xd1, 0, 0xd2]);
        assert!(hash_display_transcript_v2(&original, &changed_reply).is_ok());
        assert!(verify_display_ready_bytes_v2(&original, &changed_reply, &original_ready).is_err());
    }

    #[test]
    fn missing_trailing_oversized_and_wrong_kind_inputs_never_hash_as_valid_records() {
        let (offer, reply, ready) = literal_records();
        for end in 0..offer.len() {
            assert!(hash_display_offer_v2(&offer[..end]).is_err());
            assert!(hash_display_transcript_v2(&offer[..end], &reply).is_err());
        }
        for end in 0..reply.len() {
            assert!(hash_display_transcript_v2(&offer, &reply[..end]).is_err());
        }
        for end in 0..ready.len() {
            assert!(verify_display_ready_bytes_v2(&offer, &reply, &ready[..end]).is_err());
        }
        let mut extra_offer = offer.clone();
        extra_offer.push(0);
        let mut extra_reply = reply.clone();
        extra_reply.push(0);
        let mut extra_ready = ready.clone();
        extra_ready.push(0);
        assert!(hash_display_offer_v2(&extra_offer).is_err());
        assert!(hash_display_transcript_v2(&offer, &extra_reply).is_err());
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &extra_ready).is_err());
        assert!(hash_display_offer_v2(&reply).is_err());
        assert!(hash_display_offer_v2(&ready).is_err());
        assert!(hash_display_transcript_v2(&offer, &offer).is_err());
        assert!(hash_display_transcript_v2(&reply, &offer).is_err());
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &offer).is_err());
        let huge = vec![0; 1 << 20];
        assert!(hash_display_offer_v2(&huge).is_err());
        assert!(hash_display_transcript_v2(&offer, &huge).is_err());
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &huge).is_err());
    }

    #[test]
    fn empty_and_oversized_certificates_are_rejected_independently() {
        let (valid_offer, valid_reply, _) = literal_records();
        for (root, leaf) in [(0, 1), (1, 0), (4097, 1), (1, 4097), (4097, 4097)] {
            let invalid_offer = offer(&vec![0x91; root], &vec![0x92; leaf]);
            assert!(hash_display_offer_v2(&invalid_offer).is_err());
            assert!(hash_display_transcript_v2(&invalid_offer, &valid_reply).is_err());
            let invalid_reply = reply(
                digest_literal(OFFER_HASH),
                &vec![0x93; root],
                &vec![0x94; leaf],
            );
            assert!(hash_display_transcript_v2(&valid_offer, &invalid_reply).is_err());
        }
    }

    #[test]
    fn valid_certificate_size_edges_are_bounded_but_not_authenticated() {
        for (root, leaf) in [(1, 1), (1, 4096), (4096, 1), (4096, 4096)] {
            let offer = offer(&vec![0x91; root], &vec![0x92; leaf]);
            let reply = reply(
                hash_display_offer_v2(&offer).unwrap(),
                &vec![0x93; root],
                &vec![0x94; leaf],
            );
            let ready = ready(hash_display_transcript_v2(&offer, &reply).unwrap());
            assert!(verify_display_ready_bytes_v2(&offer, &reply, &ready).is_ok());
        }
    }

    #[test]
    fn zero_digest_syntax_does_not_skip_comparison() {
        let (offer, valid_reply, _) = literal_records();
        let reply = reply([0; 32], &[0xc1], &[0xd1]);
        assert!(decode_display_bootstrap_v2(&reply).is_ok());
        assert!(hash_display_transcript_v2(&offer, &reply).is_err());
        let ready = ready([0; 32]);
        assert!(decode_display_ready_v2(&ready).is_ok());
        assert!(verify_display_ready_bytes_v2(&offer, &valid_reply, &ready).is_err());
    }

    #[test]
    fn whole_zero_attachment_or_grant_refuses_in_each_record() {
        let (offer, reply, ready) = literal_records();
        for (start, count) in [(1, 16), (17, 32)] {
            let mut changed = offer.clone();
            changed[DOMAIN.len() + start..DOMAIN.len() + start + count].fill(0);
            assert!(hash_display_offer_v2(&changed).is_err());
            assert!(hash_display_transcript_v2(&changed, &reply).is_err());
            let mut changed = reply.clone();
            changed[DOMAIN.len() + start..DOMAIN.len() + start + count].fill(0);
            assert!(hash_display_transcript_v2(&offer, &changed).is_err());
            let mut changed = ready.clone();
            changed[READY.len() + start..READY.len() + start + count].fill(0);
            assert!(verify_display_ready_bytes_v2(&offer, &reply, &changed).is_err());
        }
    }

    #[test]
    fn transcript_requires_its_domain_and_big_endian_record_lengths() {
        let (offer, reply, _) = literal_records();
        let expected = hash_display_transcript_v2(&offer, &reply).unwrap();
        let mut wrong = Sha256::new();
        wrong.update(&offer);
        wrong.update(&reply);
        assert_ne!(expected, <[u8; 32]>::from(wrong.finalize()));
        let mut wrong = Sha256::new();
        wrong.update(DISPLAY_TRANSCRIPT_DOMAIN_V2);
        wrong.update([0]); // Domain must not have an implicit C terminator.
        wrong.update(u32::try_from(offer.len()).unwrap().to_be_bytes());
        wrong.update(&offer);
        wrong.update(u32::try_from(reply.len()).unwrap().to_be_bytes());
        wrong.update(&reply);
        assert_ne!(expected, <[u8; 32]>::from(wrong.finalize()));
        let mut wrong = Sha256::new();
        wrong.update(DISPLAY_TRANSCRIPT_DOMAIN_V2);
        wrong.update(u32::try_from(offer.len()).unwrap().to_le_bytes());
        wrong.update(&offer);
        wrong.update(u32::try_from(reply.len()).unwrap().to_le_bytes());
        wrong.update(&reply);
        assert_ne!(expected, <[u8; 32]>::from(wrong.finalize()));
    }

    #[test]
    fn mixed_version_and_cross_domain_records_refuse_without_negotiation() {
        let (offer, reply, ready) = literal_records();
        for (from, to) in [
            (
                DOMAIN,
                b"org.wobbegong.client.public-bootstrap.v1".as_slice(),
            ),
            (
                DOMAIN,
                b"org.wobbegong.client.display-bootstrap.v1".as_slice(),
            ),
        ] {
            let mut old = to.to_vec();
            old.extend_from_slice(&offer[from.len()..]);
            assert!(hash_display_offer_v2(&old).is_err());
            assert!(verify_display_ready_bytes_v2(&old, &reply, &ready).is_err());
            let mut old_reply = to.to_vec();
            old_reply.extend_from_slice(&reply[from.len()..]);
            assert!(hash_display_transcript_v2(&offer, &old_reply).is_err());
        }
        let mut old_ready = ready.clone();
        old_ready[READY.len() - 1] = b'1';
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &old_ready).is_err());
    }

    #[test]
    fn stateless_match_is_not_one_use_or_readiness_acceptance_and_errors_are_content_free() {
        let (offer, reply, ready) = literal_records();
        // Repetition intentionally succeeds. Replay/lifetime/authority checks
        // must belong to a future owner, not be inferred from this function.
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &ready).is_ok());
        assert!(verify_display_ready_bytes_v2(&offer, &reply, &ready).is_ok());
        let failure =
            verify_display_ready_bytes_v2(&offer, &reply, b"PRIVATE-SENTINEL").unwrap_err();
        assert_eq!(format!("{failure:?}"), "DisplayTranscriptErrorV2");
        assert_eq!(failure.to_string(), "display transcript binding refused");
        const { assert!(!crate::SECURE_CLIENT_SESSION_RUNTIME_ENABLED) };
        const { assert!(!crate::SECURE_CLIENT_RESOURCE_RUNTIME_ENABLED) };
        const { assert!(!crate::SECURE_CLIENT_ARTIFACT_RUNTIME_ENABLED) };
        const { assert!(!crate::SECURE_CLIENT_CHILD_RUNTIME_ENABLED) };
    }
}
