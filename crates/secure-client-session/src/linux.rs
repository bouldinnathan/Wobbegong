use crate::clock::ProtocolClock;
use channel::{
    LinuxPipeDescriptorsV1, LinuxPipeOwnerV1, TlsChannelErrorV1, TlsLaneV1, TlsPeerMaterialV1,
    TlsQueueResultV1,
};
use contract::{
    command::{CommandDecodeLimitsV1, UntrustedRequestV1},
    decode_canonical_command_v1, decode_canonical_control_v1, decode_canonical_protocol_hello_v1,
    decode_canonical_response_v1, encode_command_into_v1, encode_control_into_v1,
    encode_protocol_hello_into_v1, encode_response_into_v1, encoded_command_len_v1,
    encoded_control_len_v1, encoded_response_len_v1,
    response::{
        ProtocolLaneV1, ProtocolRoleV1, ResponseDecodeLimitsV1, UntrustedControlRequestV1,
        UntrustedProtocolHelloV1, UntrustedResponseEnvelopeV1,
    },
};
use core::{fmt, marker::PhantomData};
use std::{rc::Rc, vec::Vec};
use zeroize::Zeroizing;

#[cfg(feature = "linux-renderer-startup-evidence")]
#[path = "renderer_startup.rs"]
mod renderer_startup;

/// Closed protocol/transport refusal; never raw content or a backend diagnostic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtocolErrorV1;

impl fmt::Display for ProtocolErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure-client protocol unavailable")
    }
}
impl core::error::Error for ProtocolErrorV1 {}

/// Local queue result, never peer receipt, request acceptance or an effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProtocolQueueResultV1 {
    /// Copied into a bounded encrypted transport queue; the number is consumed.
    Queued,
    /// No queue admission and no counter advance; original queued records remain.
    Backpressure,
    /// The complete original-deadline suite exchange is not finished yet.
    NotReady,
}

/// Protocol-qualified but still unauthorized borrowed input from the pinned peer.
///
/// No constructor here authenticates a human, resolves resources, proves native
/// state/effects, or authorizes rendering. Core receives only Command/Control;
/// GUI receives only Response on the exact response-classified encrypted lane.
#[allow(missing_docs)]
pub enum IncomingProtocolV1<'a> {
    Command(UntrustedRequestV1<'a>),
    Control(UntrustedControlRequestV1<'a>),
    Response(UntrustedResponseEnvelopeV1<'a>),
}

impl fmt::Debug for IncomingProtocolV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IncomingProtocolV1([redacted])")
    }
}

#[derive(Default)]
struct HelloLane {
    queued: bool,
    received: bool,
}

struct Sequence {
    next: Option<u64>,
}
impl Default for Sequence {
    fn default() -> Self {
        Self { next: Some(1) }
    }
}
impl Sequence {
    fn check(&self, value: u64) -> Result<(), ProtocolErrorV1> {
        if self.next != Some(value) {
            return Err(ProtocolErrorV1);
        }
        Ok(())
    }
    fn advance(&mut self, value: u64) -> Result<(), ProtocolErrorV1> {
        self.check(value)?;
        self.next = value.checked_add(1);
        Ok(())
    }
}

struct State {
    transport: LinuxPipeOwnerV1,
    clock: ProtocolClock,
    attachment: Zeroizing<[u8; 16]>,
    role: ProtocolRoleV1,
    control_hello: HelloLane,
    data_hello: HelloLane,
    ready: bool,
    output_retiring: bool,
    commands: Sequence,
    controls: Sequence,
    #[cfg(feature = "linux-renderer-startup-evidence")]
    renderer: Option<renderer_startup::RendererStartup>,
    #[cfg(feature = "linux-core-session-evidence")]
    responses_sent: bool,
}

/// Thread-bound owner of actual TLS pipes and the exact declared client protocol.
///
/// It enforces suite/peer-role/attachment/lane binding and exact command/control
/// sequencing, not full peer/process admission or native command authorization.
/// No raw queue/take API or underlying transport reference is exposed. The
/// caller must drive it and provide future reviewed broker/profile/auth owners.
pub struct LinuxProtocolOwnerV1 {
    state: Option<State>,
    _thread: PhantomData<Rc<()>>,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
struct ChargedResponseConstraint {
    constraint: channel::TlsOutputConstraintV1,
    // Destroy the original guard before releasing its copy/wrapper backing.
    backing: crate::retained::OutputCopyCharge,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl ChargedResponseConstraint {
    fn check(&mut self) -> Result<(), TlsChannelErrorV1> {
        self.backing
            .check_current()
            .map_err(|_| TlsChannelErrorV1)?;
        self.constraint.check_current()?;
        self.backing.check_current().map_err(|_| TlsChannelErrorV1)
    }
}

// Avoid moving the inline transport buffers on every nested checked call.
// This exclusive guard closes the complete protocol on any error or unwind;
// it is disarmed only after the unchanged post-operation check succeeds.
struct Operation<'a> {
    owner: &'a mut LinuxProtocolOwnerV1,
    armed: bool,
}

impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.close();
        }
    }
}

impl LinuxProtocolOwnerV1 {
    #[cfg(feature = "linux-core-profile-evidence")]
    pub(crate) fn begin_output_retirement(&mut self) -> Result<(), ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            if !state.application_ready() || state.output_retiring {
                return Err(ProtocolErrorV1);
            }
            state
                .transport
                .begin_output_retirement()
                .map_err(|_| ProtocolErrorV1)?;
            state.output_retiring = true;
            Ok(())
        })
    }

    #[cfg(feature = "linux-core-profile-evidence")]
    pub(crate) fn poll_output_retirement(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            if !state.output_retiring {
                return Err(ProtocolErrorV1);
            }
            state
                .transport
                .poll_output_retirement()
                .map_err(|_| ProtocolErrorV1)
        })
    }

    #[cfg(feature = "linux-core-session-evidence")]
    pub(crate) fn control_output_idle(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state
                .transport
                .is_output_idle(TlsLaneV1::Control)
                .map_err(|_| ProtocolErrorV1)
        })
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn data_output_idle(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state
                .transport
                .is_output_idle(TlsLaneV1::Data)
                .map_err(|_| ProtocolErrorV1)
        })
    }

    #[cfg(feature = "linux-core-session-evidence")]
    pub(crate) fn fresh_core_context(&mut self) -> Result<[u8; 16], ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state.commands.check(1)?;
            state.controls.check(1)?;
            if state.responses_sent {
                return Err(ProtocolErrorV1);
            }
            Ok(*state.attachment)
        })
    }

    #[cfg(feature = "linux-core-session-evidence")]
    pub(crate) fn queue_retained_response(
        &mut self,
        bytes: &[u8],
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            let response = decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                .map_err(|_| ProtocolErrorV1)?;
            state.expect_role(ProtocolRoleV1::Core)?;
            state.expect_attachment(response.attachment())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            if state.clock.current_time()? >= deadline {
                return Err(ProtocolErrorV1);
            }
            let queued = state.queue_before(
                tls_lane(response.record().lane()),
                bytes,
                response.record().requires_reserved_control(),
                deadline,
            )?;
            if queued == ProtocolQueueResultV1::Queued {
                state.responses_sent = true;
            }
            Ok(queued)
        })
    }

    /// Queue a complete charged response candidate with its narrowing constraint.
    ///
    /// Requires canonical data-lane syntax, this core role and exact attachment,
    /// the actual source storage/handle pair, and the original absolute BOOTTIME
    /// deadline. Independently reserves a maximum-size queued body plus wrapper
    /// metadata from that storage's ordinary data budget. The source and queued
    /// copy are charged separately; closing storage revokes the queued copy even
    /// when the caller's guard would allow it. Dropping only the source is safe.
    ///
    /// The supplied constraint must already account for its own captures; this
    /// wrapper never charges arbitrary caller memory. It is consumed on every
    /// result, including NotReady/Backpressure, without invocation on those paths.
    /// This is checked protocol syntax, NOT native authorization, successful core
    /// bookkeeping, publication, peer receipt or private-output admission. The
    /// enclosing owner still supplies actual request/resource/child/desktop fences.
    /// # Errors
    /// Foreign/retired/control storage, wrong role/scope/lane, noncanonical bytes,
    /// exhausted ordinary backing, original expiry or failed restriction closes
    /// the protocol. Callback unwind closes too; prior wire bytes cannot be erased.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn queue_constrained_retained_response(
        &mut self,
        storage: &mut crate::AttachmentStorageV1,
        encoded: &crate::RetainedBytesV1,
        deadline: u64,
        constraint: channel::TlsOutputConstraintV1,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            storage
                .with_bytes(encoded, |bytes| {
                    Ok((|| {
                        let response =
                            decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                                .map_err(|_| ProtocolErrorV1)?;
                        state.expect_attachment(response.attachment())?;
                        if response.record().lane() != ProtocolLaneV1::Data
                            || response.record().requires_reserved_control()
                            || state.output_retiring
                        {
                            return Err(ProtocolErrorV1);
                        }
                        if !state.application_ready() {
                            return Ok(ProtocolQueueResultV1::NotReady);
                        }
                        if state.clock.current_time()? >= deadline {
                            return Err(ProtocolErrorV1);
                        }
                        let backing = encoded
                            .charge_core_output_metadata(
                                // The transport enforces exact body capacity and
                                // retains the copy and charge through output drain.
                                bytes.len()
                                    + core::mem::size_of::<ChargedResponseConstraint>()
                                    + core::mem::size_of::<channel::TlsOutputConstraintV1>()
                                    + 512,
                            )
                            .map_err(|_| ProtocolErrorV1)?;
                        let mut charged = ChargedResponseConstraint {
                            constraint,
                            backing,
                        };
                        let constraint =
                            channel::TlsOutputConstraintV1::new(move || charged.check());
                        let queued = state
                            .transport
                            .queue_constrained_data_before(bytes, constraint, deadline)
                            .map_err(|_| ProtocolErrorV1)?;
                        match queued {
                            TlsQueueResultV1::Queued => {
                                state.responses_sent = true;
                                Ok(ProtocolQueueResultV1::Queued)
                            }
                            TlsQueueResultV1::Backpressure => {
                                Ok(ProtocolQueueResultV1::Backpressure)
                            }
                        }
                    })())
                })
                .map_err(|_| ProtocolErrorV1)?
        })
    }

    #[cfg(feature = "linux-core-session-evidence")]
    pub(crate) fn with_next_core_candidate<R>(
        &mut self,
        allow_command: bool,
        callback: impl for<'a> FnOnce(IncomingProtocolV1<'a>) -> R,
    ) -> Result<Option<R>, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state.progress()?;
            if !state.application_ready() {
                return Ok(None);
            }
            let mut callback = Some(callback);
            if let Some(value) = state.receive(TlsLaneV1::Control, &mut callback)? {
                return Ok(Some(value));
            }
            if allow_command {
                state.receive(TlsLaneV1::Data, &mut callback)
            } else {
                Ok(None)
            }
        })
    }

    #[cfg(feature = "linux-client-view-evidence")]
    pub(crate) fn with_next_control<R>(
        &mut self,
        callback: impl for<'a> FnOnce(IncomingProtocolV1<'a>) -> R,
    ) -> Result<Option<R>, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.progress()?;
            if !state.application_ready() {
                return Ok(None);
            }
            state.receive(TlsLaneV1::Control, &mut Some(callback))
        })
    }

    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn fresh_client_context(&mut self) -> Result<[u8; 16], ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.commands.check(1)?;
            state.controls.check(1)?;
            Ok(*state.attachment)
        })
    }

    // A timestamp query invokes no caller work and publishes no application
    // resource. Keep the original clock sample before one complete closing
    // state check; every clock/transport refusal or unwind still closes us.
    // Ordinary operations retain both brackets in the unchanged generic run.
    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn current_time(&mut self) -> Result<u64, ProtocolErrorV1> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(ProtocolErrorV1)?;
        let now = state.clock.current_time()?;
        state.check()?;
        operation.armed = false;
        Ok(now)
    }

    // Only the request owner supplies its earliest retained age. This adds a
    // refusal fence, not a new allowance or authorization. One unchanged full
    // progress turn stays between protocol pre/post checks; the final sample
    // also covers time spent in that postcheck. No input callback is exposed.
    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn progress_before_retained_deadline(
        &mut self,
        deadline: Option<u64>,
    ) -> Result<u64, ProtocolErrorV1> {
        self.run_before_retained_deadline(deadline, State::progress)
            .map(|(_, now)| now)
    }

    // Only the charged request owner can use these borrowed encodings. No new
    // public raw queue API; validate canonical syntax/role/scope/sequence again.
    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn queue_retained_command(
        &mut self,
        bytes: &[u8],
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            let value = decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                .map_err(|_| ProtocolErrorV1)?;
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.expect_attachment(value.attachment())?;
            state.commands.check(value.request_id())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            if state.clock.current_time()? >= deadline {
                return Err(ProtocolErrorV1);
            }
            let result = state.queue_before(TlsLaneV1::Data, bytes, false, deadline)?;
            if result == ProtocolQueueResultV1::Queued {
                state.commands.advance(value.request_id())?;
            }
            Ok(result)
        })
    }

    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn queue_retained_control(
        &mut self,
        bytes: &[u8],
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            let value = decode_canonical_control_v1(bytes, 1024).map_err(|_| ProtocolErrorV1)?;
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.expect_attachment(value.attachment())?;
            state.controls.check(value.control_number())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            if state.clock.current_time()? >= deadline {
                return Err(ProtocolErrorV1);
            }
            let result = state.queue_before(TlsLaneV1::Control, bytes, false, deadline)?;
            if result == ProtocolQueueResultV1::Queued {
                state.controls.advance(value.control_number())?;
            }
            Ok(result)
        })
    }

    /// Adopt fresh core-role TLS material and four exclusive nonblocking pipes.
    /// # Errors
    /// Invalid prerequisites consume/drop all supplied material/descriptors.
    /// The original five-second suite deadline starts before TLS construction.
    pub fn core(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, ProtocolErrorV1> {
        Self::new(material, attachment, pipes, ProtocolRoleV1::Core)
    }

    /// Adopt fresh GUI-role material; role declaration is not GUI admission.
    /// # Errors
    /// Same fail-closed prerequisites and immutable deadline as `core`.
    pub fn gui(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
    ) -> Result<Self, ProtocolErrorV1> {
        Self::new(material, attachment, pipes, ProtocolRoleV1::Gui)
    }

    fn new(
        material: TlsPeerMaterialV1,
        attachment: [u8; 16],
        pipes: LinuxPipeDescriptorsV1,
        role: ProtocolRoleV1,
    ) -> Result<Self, ProtocolErrorV1> {
        let clock = ProtocolClock::new()?;
        let transport = match role {
            ProtocolRoleV1::Core => LinuxPipeOwnerV1::core(material, attachment, pipes),
            ProtocolRoleV1::Gui => LinuxPipeOwnerV1::gui(material, attachment, pipes),
        }
        .map_err(|_| ProtocolErrorV1)?;
        let mut owner = Self {
            state: Some(State {
                transport,
                clock,
                attachment: Zeroizing::new(attachment),
                role,
                control_hello: HelloLane::default(),
                data_hello: HelloLane::default(),
                ready: false,
                output_retiring: false,
                commands: Sequence::default(),
                controls: Sequence::default(),
                #[cfg(feature = "linux-renderer-startup-evidence")]
                renderer: None,
                #[cfg(feature = "linux-core-session-evidence")]
                responses_sent: false,
            }),
            _thread: PhantomData,
        };
        owner.run(|_| Ok(()))?;
        Ok(owner)
    }

    /// Drive bounded encrypted transport/suite progress, control before data.
    /// # Errors
    /// Malformed/mismatched hello, elapsed original deadline or loss closes both lanes.
    pub fn poll_once(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(State::progress)
    }

    /// Wait on transport readiness and the original suite timer, at most one second.
    ///
    /// No background work or OS suspend wake is created. Every return rechecks
    /// deadlines; the outer event loop must keep driving and perform native cleanup.
    /// # Errors
    /// Any observed protocol, timer, transport or clock failure closes the owner.
    pub fn wait_once(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| {
            if state.progress()? {
                return Ok(true);
            }
            let progressed = state
                .transport
                .wait_once_with_wakeup(state.clock.wakeup())
                .map_err(|_| ProtocolErrorV1)?;
            state.check()?;
            Ok(state.progress()? || progressed)
        })
    }

    // The core must revalidate external profile ownership after waiting before
    // any transport progress. This does not expose raw pipes or a callback.
    #[cfg(feature = "linux-core-session-evidence")]
    pub(crate) fn wait_for_activity(&mut self) -> Result<(), ProtocolErrorV1> {
        // Normal `run` checks paired transport using an active-call fence that
        // may process buffered TLS framing. Keep that outside this wait-only
        // interval; the core must check its external owner before resuming it.
        let mut state = self.state.take().ok_or(ProtocolErrorV1)?;
        state.clock.check()?;
        state
            .transport
            .wait_for_activity_with_wakeup(state.clock.wakeup())
            .map_err(|_| ProtocolErrorV1)?;
        state.clock.check()?;
        self.state = Some(state);
        Ok(())
    }

    /// Query current application-protocol readiness, never native authorization.
    /// Explicit renderer-startup mode also requires its one-use setup exchange.
    /// # Errors
    /// Refuses expired/lost state rather than reporting cached readiness.
    pub fn is_ready(&mut self) -> Result<bool, ProtocolErrorV1> {
        self.run(|state| Ok(state.application_ready()))
    }

    /// Queue GUI command syntax with its exact next attachment-local number.
    ///
    /// NotReady/Backpressure performs no queue admission or number advance.
    /// Queued does not create a native request, resource reference or terminal record.
    /// # Errors
    /// Wrong role/scope/sequence, invalid encoding or transport loss closes the owner.
    pub fn queue_command_candidate(
        &mut self,
        value: &UntrustedRequestV1<'_>,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.expect_attachment(value.attachment())?;
            state.commands.check(value.request_id())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            let size = encoded_command_len_v1(value).map_err(|_| ProtocolErrorV1)?;
            let encoded = encode(size, |buffer| {
                encode_command_into_v1(value, buffer).map_err(|_| ProtocolErrorV1)
            })?;
            let result = state.queue(TlsLaneV1::Data, &encoded, false)?;
            if result == ProtocolQueueResultV1::Queued {
                state.commands.advance(value.request_id())?;
            }
            Ok(result)
        })
    }

    /// Queue GUI control syntax on its independent exact-next sequence.
    /// # Errors
    /// Wrong role/scope/sequence or transport failure closes. No control is executed here.
    pub fn queue_control_candidate(
        &mut self,
        value: &UntrustedControlRequestV1<'_>,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Gui)?;
            state.expect_attachment(value.attachment())?;
            state.controls.check(value.control_number())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            let size = encoded_control_len_v1(value).map_err(|_| ProtocolErrorV1)?;
            let encoded = encode(size, |buffer| {
                encode_control_into_v1(value, buffer).map_err(|_| ProtocolErrorV1)
            })?;
            let result = state.queue(TlsLaneV1::Control, &encoded, false)?;
            if result == ProtocolQueueResultV1::Queued {
                state.controls.advance(value.control_number())?;
            }
            Ok(result)
        })
    }

    /// Queue core response syntax on its fixed lane; only Invalidation uses reserve.
    ///
    /// The supplied status, token and payload remain caller assertions. This
    /// transport composition cannot issue them, verify effects or authorize a view.
    /// # Errors
    /// Wrong role/scope, malformed fields or lost reserve/transport closes the owner.
    pub fn queue_response_candidate(
        &mut self,
        value: &UntrustedResponseEnvelopeV1<'_>,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        self.run(|state| {
            state.expect_role(ProtocolRoleV1::Core)?;
            state.expect_attachment(value.attachment())?;
            if !state.application_ready() {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            let size = encoded_response_len_v1(value).map_err(|_| ProtocolErrorV1)?;
            let encoded = encode(size, |buffer| {
                encode_response_into_v1(value, buffer).map_err(|_| ProtocolErrorV1)
            })?;
            let queued = state.queue(
                tls_lane(value.record().lane()),
                &encoded,
                value.record().requires_reserved_control(),
            )?;
            #[cfg(feature = "linux-core-session-evidence")]
            if queued == ProtocolQueueResultV1::Queued {
                state.responses_sent = true;
            }
            Ok(queued)
        })
    }

    /// Consume at most one typed candidate, prioritizing control over data.
    ///
    /// Decoding, scope/lane/sequence checks and the callback borrow the transport's
    /// one owned record under its original receive age. Rechecks occur after
    /// parsing and before/after callback use. No payload/guard escapes by borrow;
    /// caller-created copies/effects and callback output are not erasable here.
    /// A response's semantics/correlation still require the future resource owner.
    /// # Errors
    /// Any parse, scope, lane, sequence, age or transport failure closes both lanes.
    /// Callback unwinding also closes; no callback or native effect is rolled back.
    pub fn with_next_incoming<R>(
        &mut self,
        callback: impl for<'a> FnOnce(IncomingProtocolV1<'a>) -> R,
    ) -> Result<Option<R>, ProtocolErrorV1> {
        self.run(|state| {
            state.progress()?;
            if !state.application_ready() {
                return Ok(None);
            }
            let mut callback = Some(callback);
            if let Some(value) = state.receive(TlsLaneV1::Control, &mut callback)? {
                return Ok(Some(value));
            }
            state.receive(TlsLaneV1::Data, &mut callback)
        })
    }

    /// Permanently drop this attachment and owned transport; no native ACK is implied.
    pub fn close(&mut self) {
        self.state = None;
    }

    /// Whether local teardown ran, not whether an undriven owner has newly expired.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_none()
    }

    fn run<R>(
        &mut self,
        work: impl FnOnce(&mut State) -> Result<R, ProtocolErrorV1>,
    ) -> Result<R, ProtocolErrorV1> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(ProtocolErrorV1)?;
        state.check()?;
        let result = work(state)?;
        state.check()?;
        operation.armed = false;
        Ok(result)
    }

    #[cfg(feature = "linux-request-client-evidence")]
    fn run_before_retained_deadline<R>(
        &mut self,
        deadline: Option<u64>,
        work: impl FnOnce(&mut State) -> Result<R, ProtocolErrorV1>,
    ) -> Result<(R, u64), ProtocolErrorV1> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(ProtocolErrorV1)?;
        state.check()?;
        let before = state.clock.current_time()?;
        if deadline.is_some_and(|limit| before >= limit) {
            return Err(ProtocolErrorV1);
        }
        let result = work(state)?;
        state.check()?;
        let after = state.clock.current_time()?;
        if deadline.is_some_and(|limit| after >= limit) {
            return Err(ProtocolErrorV1);
        }
        operation.armed = false;
        Ok((result, after))
    }
}

impl fmt::Debug for LinuxProtocolOwnerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxProtocolOwnerV1([redacted])")
    }
}

impl State {
    fn application_ready(&self) -> bool {
        #[cfg(feature = "linux-renderer-startup-evidence")]
        if self.renderer.is_some_and(|renderer| !renderer.accepted()) {
            return false;
        }
        self.ready
    }

    fn check(&mut self) -> Result<(), ProtocolErrorV1> {
        self.clock.check()?;
        if self.output_retiring {
            self.transport
                .check_output_retirement()
                .map_err(|_| ProtocolErrorV1)?;
            return self.clock.check();
        }
        let paired = self.transport.is_paired().map_err(|_| ProtocolErrorV1)?;
        if self.ready && !paired {
            return Err(ProtocolErrorV1);
        }
        self.clock.check()
    }

    fn expect_role(&self, role: ProtocolRoleV1) -> Result<(), ProtocolErrorV1> {
        if self.role != role {
            return Err(ProtocolErrorV1);
        }
        Ok(())
    }

    fn expect_attachment(&self, attachment: &[u8; 16]) -> Result<(), ProtocolErrorV1> {
        if attachment != &*self.attachment {
            return Err(ProtocolErrorV1);
        }
        Ok(())
    }

    fn queue(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
        reserved: bool,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        if self.output_retiring {
            return Err(ProtocolErrorV1);
        }
        let value = match (lane, reserved) {
            (TlsLaneV1::Control, true) => self.transport.queue_reserved_control(body),
            (TlsLaneV1::Control, false) => self.transport.queue_control(body),
            (TlsLaneV1::Data, false) => self.transport.queue_data(body),
            (TlsLaneV1::Data, true) => return Err(ProtocolErrorV1),
        }
        .map_err(|_| ProtocolErrorV1)?;
        Ok(match value {
            TlsQueueResultV1::Queued => ProtocolQueueResultV1::Queued,
            TlsQueueResultV1::Backpressure => ProtocolQueueResultV1::Backpressure,
        })
    }

    #[cfg(feature = "linux-request-client-evidence")]
    fn queue_before(
        &mut self,
        lane: TlsLaneV1,
        body: &[u8],
        reserved: bool,
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1, ProtocolErrorV1> {
        if self.output_retiring {
            return Err(ProtocolErrorV1);
        }
        let value = match (lane, reserved) {
            (TlsLaneV1::Control, true) => {
                self.transport.queue_reserved_control_before(body, deadline)
            }
            (TlsLaneV1::Control, false) => self.transport.queue_control_before(body, deadline),
            (TlsLaneV1::Data, false) => self.transport.queue_data_before(body, deadline),
            (TlsLaneV1::Data, true) => return Err(ProtocolErrorV1),
        }
        .map_err(|_| ProtocolErrorV1)?;
        Ok(match value {
            TlsQueueResultV1::Queued => ProtocolQueueResultV1::Queued,
            TlsQueueResultV1::Backpressure => ProtocolQueueResultV1::Backpressure,
        })
    }

    fn progress(&mut self) -> Result<bool, ProtocolErrorV1> {
        let mut progressed = self.transport.poll_once().map_err(|_| ProtocolErrorV1)?;
        if self.ready {
            #[cfg(feature = "linux-renderer-startup-evidence")]
            if self.renderer.is_some() {
                progressed |= self.progress_renderer_startup()?;
            }
            return Ok(progressed);
        }
        if !self.transport.is_paired().map_err(|_| ProtocolErrorV1)? {
            return Ok(progressed);
        }
        progressed |= self.hello(TlsLaneV1::Control)?;
        progressed |= self.hello(TlsLaneV1::Data)?;
        if self.control_hello.queued
            && self.control_hello.received
            && self.data_hello.queued
            && self.data_hello.received
            && self
                .transport
                .is_output_idle(TlsLaneV1::Control)
                .map_err(|_| ProtocolErrorV1)?
            && self
                .transport
                .is_output_idle(TlsLaneV1::Data)
                .map_err(|_| ProtocolErrorV1)?
        {
            #[cfg(feature = "linux-renderer-startup-evidence")]
            let retain_deadline = self.renderer.is_some();
            #[cfg(not(feature = "linux-renderer-startup-evidence"))]
            let retain_deadline = false;
            if !retain_deadline {
                self.clock.completed()?;
            }
            self.ready = true;
            progressed = true;
        }
        Ok(progressed)
    }

    fn hello(&mut self, lane: TlsLaneV1) -> Result<bool, ProtocolErrorV1> {
        self.clock.check()?;
        #[cfg(feature = "linux-renderer-startup-evidence")]
        let renderer = self.renderer.is_some();
        let entry = match lane {
            TlsLaneV1::Control => &mut self.control_hello,
            TlsLaneV1::Data => &mut self.data_hello,
        };
        let declared_lane = protocol_lane(lane);
        let mut progressed = false;
        if !entry.queued {
            let hello = UntrustedProtocolHelloV1::new(&self.attachment, self.role, declared_lane)
                .map_err(|_| ProtocolErrorV1)?;
            let mut bytes = Zeroizing::new([0; 128]);
            #[cfg(feature = "linux-renderer-startup-evidence")]
            let used = if renderer {
                renderer_startup::encode_hello(&hello, &mut *bytes)?
            } else {
                encode_protocol_hello_into_v1(&hello, &mut *bytes).map_err(|_| ProtocolErrorV1)?
            };
            #[cfg(not(feature = "linux-renderer-startup-evidence"))]
            let used =
                encode_protocol_hello_into_v1(&hello, &mut *bytes).map_err(|_| ProtocolErrorV1)?;
            let queued = match lane {
                TlsLaneV1::Control => self.transport.queue_control(&bytes[..used]),
                TlsLaneV1::Data => self.transport.queue_data(&bytes[..used]),
            }
            .map_err(|_| ProtocolErrorV1)?;
            if queued == TlsQueueResultV1::Queued {
                entry.queued = true;
                progressed = true;
            }
        }
        if !entry.received {
            let expected_role = match self.role {
                ProtocolRoleV1::Core => ProtocolRoleV1::Gui,
                ProtocolRoleV1::Gui => ProtocolRoleV1::Core,
            };
            let attachment = &*self.attachment;
            let received = self
                .transport
                .with_application(lane, |bytes, fence| {
                    #[cfg(feature = "linux-renderer-startup-evidence")]
                    if renderer {
                        renderer_startup::check_hello(
                            bytes,
                            attachment,
                            expected_role,
                            declared_lane,
                        )?;
                        return fence.check_current();
                    }
                    let hello = decode_canonical_protocol_hello_v1(bytes, 1024)
                        .map_err(|_| TlsChannelErrorV1)?;
                    if hello.attachment() != attachment
                        || hello.role() != expected_role
                        || hello.lane() != declared_lane
                    {
                        return Err(TlsChannelErrorV1);
                    }
                    fence.check_current()
                })
                .map_err(|_| ProtocolErrorV1)?;
            if received.is_some() {
                entry.received = true;
                progressed = true;
            }
        }
        self.clock.check()?;
        Ok(progressed)
    }

    fn receive<R>(
        &mut self,
        lane: TlsLaneV1,
        callback: &mut Option<impl for<'a> FnOnce(IncomingProtocolV1<'a>) -> R>,
    ) -> Result<Option<R>, ProtocolErrorV1> {
        let Self {
            transport,
            clock,
            attachment,
            role,
            commands,
            controls,
            ..
        } = self;
        transport
            .with_application(lane, |bytes, fence| {
                let incoming = match (*role, lane) {
                    (ProtocolRoleV1::Core, TlsLaneV1::Data) => {
                        let value =
                            decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                                .map_err(|_| TlsChannelErrorV1)?;
                        if value.attachment() != &**attachment {
                            return Err(TlsChannelErrorV1);
                        }
                        commands
                            .check(value.request_id())
                            .map_err(|_| TlsChannelErrorV1)?;
                        IncomingProtocolV1::Command(value)
                    }
                    (ProtocolRoleV1::Core, TlsLaneV1::Control) => {
                        let value = decode_canonical_control_v1(bytes, 1024)
                            .map_err(|_| TlsChannelErrorV1)?;
                        if value.attachment() != &**attachment {
                            return Err(TlsChannelErrorV1);
                        }
                        controls
                            .check(value.control_number())
                            .map_err(|_| TlsChannelErrorV1)?;
                        IncomingProtocolV1::Control(value)
                    }
                    (ProtocolRoleV1::Gui, _) => {
                        let value =
                            decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                                .map_err(|_| TlsChannelErrorV1)?;
                        if value.attachment() != &**attachment
                            || tls_lane(value.record().lane()) != lane
                        {
                            return Err(TlsChannelErrorV1);
                        }
                        IncomingProtocolV1::Response(value)
                    }
                };
                fence.check_current()?;
                clock.check().map_err(|_| TlsChannelErrorV1)?;
                match &incoming {
                    IncomingProtocolV1::Command(value) => commands.advance(value.request_id()),
                    IncomingProtocolV1::Control(value) => controls.advance(value.control_number()),
                    IncomingProtocolV1::Response(_) => Ok(()),
                }
                .map_err(|_| TlsChannelErrorV1)?;
                Ok(callback.take().ok_or(TlsChannelErrorV1)?(incoming))
            })
            .map_err(|_| ProtocolErrorV1)
    }
}

fn tls_lane(lane: ProtocolLaneV1) -> TlsLaneV1 {
    match lane {
        ProtocolLaneV1::Control => TlsLaneV1::Control,
        ProtocolLaneV1::Data => TlsLaneV1::Data,
    }
}
fn protocol_lane(lane: TlsLaneV1) -> ProtocolLaneV1 {
    match lane {
        TlsLaneV1::Control => ProtocolLaneV1::Control,
        TlsLaneV1::Data => ProtocolLaneV1::Data,
    }
}

fn encode(
    length: usize,
    encoder: impl FnOnce(&mut [u8]) -> Result<usize, ProtocolErrorV1>,
) -> Result<Zeroizing<Vec<u8>>, ProtocolErrorV1> {
    if length == 0 || length > 65_536 {
        return Err(ProtocolErrorV1);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    bytes
        .try_reserve_exact(length)
        .map_err(|_| ProtocolErrorV1)?;
    bytes.resize(length, 0);
    if encoder(&mut bytes)? != length {
        return Err(ProtocolErrorV1);
    }
    Ok(bytes)
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
