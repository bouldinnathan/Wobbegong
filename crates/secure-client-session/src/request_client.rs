//! Client-side correlation of peer claims; never core/native effect authority.
use crate::{
    AttachmentStorageV1, BufferClassV1, IncomingProtocolV1, LinuxProtocolOwnerV1,
    ProtocolQueueResultV1, RetainedBytesV1, StorageErrorV1, retained::MetadataCharge,
};
use contract::{
    command::{
        CommandDecodeLimitsV1, CommandKindV1, ReferenceKindV1, UntrustedReferenceV1,
        UntrustedRequestV1,
    },
    decode_canonical_command_v1, encode_command_into_v1, encode_control_into_v1,
    encoded_command_len_v1, encoded_control_len_v1,
    response::{
        CompletionV1, ControlDispositionV1, ControlKindV1, EffectDispositionV1, RefusalV1,
        UntrustedControlRequestV1, UntrustedControlV1, UntrustedResponseV1,
    },
};
use core::{fmt, mem};
use std::vec::Vec;
use zeroize::Zeroizing;

const REQUESTS: usize = 64;
const PENDING: usize = 8;
const RECEIPTS: usize = 3;
const WORK_NS: u64 = 30_000_000_000;
const CONTROL_NS: u64 = 5_000_000_000;

#[cfg(feature = "linux-client-view-evidence")]
#[path = "client_views.rs"]
pub(crate) mod views;

#[cfg(feature = "linux-client-view-evidence")]
#[path = "client_resources.rs"]
mod resources;

#[cfg(feature = "linux-client-view-evidence")]
#[path = "client_observations.rs"]
pub(crate) mod observations;

/// Closed refusal; no identifiers, payloads or backend/transport details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestClientErrorV1;
impl fmt::Display for RequestClientErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure-client request owner unavailable")
    }
}
impl core::error::Error for RequestClientErrorV1 {}
type Result<T> = core::result::Result<T, RequestClientErrorV1>;

/// Correlated peer statements, NOT verified native effects, admission or delivery.
/// No resource/terminal token or original user payload is exposed by these events.
#[allow(missing_docs)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PeerRequestEventV1 {
    #[cfg(feature = "linux-client-view-evidence")]
    View(views::PeerViewEventV1),
    #[cfg(feature = "linux-client-view-evidence")]
    Observation(observations::PeerObservationEventV1),
    Accepted {
        request_number: u64,
        command: CommandKindV1,
    },
    Rejected {
        request_number: u64,
        command: CommandKindV1,
        refusal: RefusalV1,
    },
    Terminal {
        request_number: u64,
        command: CommandKindV1,
        completion: CompletionV1,
        effect: EffectDispositionV1,
        refusal: Option<RefusalV1>,
    },
    RetirementReceipt {
        control_number: u64,
        disposition: ControlDispositionV1,
    },
    #[cfg(feature = "linux-client-view-evidence")]
    ResourceReleaseReceipt {
        control_number: u64,
        resource_kind: ReferenceKindV1,
        disposition: ControlDispositionV1,
    },
}
impl fmt::Debug for PeerRequestEventV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerRequestEventV1([redacted])")
    }
}

/// Local terminal-retirement queue result, never core cleanup or recipient ACK.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalRetirementV1 {
    /// Exact retained tokens were queued; request storage is now retired locally.
    Queued,
    /// No queue admission, number consumption or request retirement occurred.
    Backpressure,
    /// No terminal record exists for this request in this owner; nothing changed.
    NoTerminal,
}

/// Content-free bounded counts for this client attachment only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestClientCountsV1 {
    /// Sent requests and unacknowledged terminal records (at most 64).
    pub requests: usize,
    /// Sent/accepted requests awaiting a terminal/rejection (at most eight).
    pub pending: usize,
    /// Locally queued terminal/resource controls awaiting receipts (at most three).
    pub retirement_receipts: usize,
}

enum Phase {
    Sent,
    Accepted(Zeroizing<[u8; 16]>),
    Terminal {
        request: Zeroizing<[u8; 16]>,
        token: Zeroizing<[u8; 16]>,
        completion: CompletionV1,
        effect: EffectDispositionV1,
        refusal: Option<RefusalV1>,
    },
}
impl Phase {
    fn pending(&self) -> bool {
        !matches!(self, Self::Terminal { .. })
    }
    fn request_ref(&self) -> Option<&[u8; 16]> {
        match self {
            Self::Sent => None,
            Self::Accepted(value) | Self::Terminal { request: value, .. } => Some(value),
        }
    }
}
struct Request {
    number: u64,
    command: CommandKindV1,
    original: Option<RetainedBytesV1>,
    // Terminal retires the command bytes; correlation must survive that drop.
    #[cfg(feature = "linux-client-view-evidence")]
    delivery_operation: Option<Zeroizing<[u8; 16]>>,
    deadline: u64,
    phase: Phase,
}
struct Receipt {
    number: u64,
    deadline: u64,
    request: Zeroizing<[u8; 16]>,
    token: Zeroizing<[u8; 16]>,
}

// Only copied after bounded codec validation. Its scratch space is included in
// the typed-owner metadata reservation; tokens are erased on every drop path.
enum Candidate {
    Accepted {
        number: u64,
        command: CommandKindV1,
        request: Zeroizing<[u8; 16]>,
    },
    Rejected {
        number: u64,
        command: CommandKindV1,
        refusal: RefusalV1,
    },
    Terminal {
        number: u64,
        command: CommandKindV1,
        request: Zeroizing<[u8; 16]>,
        token: Zeroizing<[u8; 16]>,
        completion: CompletionV1,
        effect: EffectDispositionV1,
        refusal: Option<RefusalV1>,
        #[cfg(feature = "linux-client-view-evidence")]
        view: Option<Zeroizing<[u8; 16]>>,
    },
    #[cfg(feature = "linux-client-view-evidence")]
    View(RetainedBytesV1),
    Receipt {
        number: u64,
        disposition: ControlDispositionV1,
    },
    #[cfg(feature = "linux-client-view-evidence")]
    ResourceReceipt {
        number: u64,
        disposition: ControlDispositionV1,
    },
}
impl Candidate {
    fn read(
        incoming: IncomingProtocolV1<'_>,
        #[cfg(feature = "linux-client-view-evidence")] storage: &mut AttachmentStorageV1,
    ) -> Result<Self> {
        let IncomingProtocolV1::Response(envelope) = incoming else {
            return Err(RequestClientErrorV1);
        };
        Ok(match envelope.record() {
            UntrustedResponseV1::RequestAccepted {
                request_number,
                command,
                request,
            } => Self::Accepted {
                number: *request_number,
                command: *command,
                request: Zeroizing::new(*request.opaque()),
            },
            UntrustedResponseV1::RequestRejected {
                request_number,
                command,
                refusal,
            } => Self::Rejected {
                number: *request_number,
                command: *command,
                refusal: *refusal,
            },
            UntrustedResponseV1::TerminalNotice {
                request_number,
                command,
                request,
                terminal_token,
                completion,
                effect,
                refusal,
                view_token,
            } => {
                #[cfg(not(feature = "linux-client-view-evidence"))]
                if view_token.is_some() {
                    return Err(RequestClientErrorV1);
                }
                Self::Terminal {
                    number: *request_number,
                    command: *command,
                    request: Zeroizing::new(*request.opaque()),
                    token: Zeroizing::new(**terminal_token),
                    completion: *completion,
                    effect: *effect,
                    refusal: *refusal,
                    #[cfg(feature = "linux-client-view-evidence")]
                    view: view_token.map(|v| Zeroizing::new(*v)),
                }
            }
            UntrustedResponseV1::ControlReceipt {
                control_number,
                control: ControlKindV1::AcknowledgeTerminal,
                disposition,
            } => Self::Receipt {
                number: *control_number,
                disposition: *disposition,
            },
            #[cfg(feature = "linux-client-view-evidence")]
            UntrustedResponseV1::ControlReceipt {
                control_number,
                control: ControlKindV1::ReleaseResource,
                disposition,
            } => Self::ResourceReceipt {
                number: *control_number,
                disposition: *disposition,
            },
            // Views/observations/invalidation need their own joined owners. Never
            // silently discard them, expose a payload or fabricate their handling.
            _ => {
                #[cfg(feature = "linux-client-view-evidence")]
                {
                    Self::View(views::capture(storage, &envelope)?)
                }
                #[cfg(not(feature = "linux-client-view-evidence"))]
                {
                    return Err(RequestClientErrorV1);
                }
            }
        })
    }
}

struct State {
    protocol: LinuxProtocolOwnerV1,
    storage: AttachmentStorageV1,
    attachment: Zeroizing<[u8; 16]>,
    requests: Vec<Option<Request>>,
    receipts: [Option<Receipt>; RECEIPTS],
    #[cfg(feature = "linux-client-view-evidence")]
    resource_receipts: [Option<resources::ResourceReceipt>; RECEIPTS],
    next_request: Option<u64>,
    next_control: Option<u64>,
    #[cfg(feature = "linux-client-view-evidence")]
    views: views::Views,
    #[cfg(feature = "linux-client-view-evidence")]
    deferred_events: [Option<PeerRequestEventV1>; 4],
    #[cfg(feature = "linux-client-view-evidence")]
    deferred_view: Option<views::DeferredView>,
    #[cfg(feature = "linux-gui-peer-evidence")]
    gui_content_reserved: bool,
    #[cfg(feature = "linux-gui-peer-evidence")]
    gui_source_reserved: bool,
    // Fields drop in order; request table/bodies precede their metadata charge.
    _metadata: MetadataCharge,
}
impl State {
    fn control_receipts(&self) -> usize {
        let count = self.receipts.iter().flatten().count();
        #[cfg(feature = "linux-client-view-evidence")]
        let count = count + self.resource_receipts.iter().flatten().count();
        count
    }
    fn counts(&self) -> RequestClientCountsV1 {
        RequestClientCountsV1 {
            requests: self.requests.iter().flatten().count(),
            pending: self
                .requests
                .iter()
                .flatten()
                .filter(|r| r.phase.pending())
                .count(),
            retirement_receipts: self.control_receipts(),
        }
    }
    fn check(&mut self) -> Result<u64> {
        if self.storage.is_closed() {
            return Err(RequestClientErrorV1);
        }
        // These tables cannot change during protocol-only progress. Recompute
        // the minimum on every call, never cache a clock/ownership observation.
        // The protocol enforces this additional fence before progress and after
        // its final transport check, including when no application arrives.
        let deadline = self.retained_deadline();
        let now = self
            .protocol
            .progress_before_retained_deadline(deadline)
            .map_err(|_| RequestClientErrorV1)?;
        self.check_ages(now)?;
        #[cfg(feature = "linux-client-view-evidence")]
        self.views.check(now)?;
        Ok(now)
    }
    fn retained_deadline(&self) -> Option<u64> {
        let deadline = self
            .requests
            .iter()
            .flatten()
            .filter(|r| r.phase.pending())
            .map(|r| r.deadline)
            .chain(self.receipts.iter().flatten().map(|r| r.deadline))
            .min();
        #[cfg(feature = "linux-client-view-evidence")]
        let deadline = deadline
            .into_iter()
            .chain(self.views.observations.retained_deadline())
            .chain(self.resource_receipts.iter().flatten().map(|r| r.deadline))
            .chain(self.deferred_view.as_ref().map(|v| v.deadline))
            .min();
        deadline
    }
    fn check_ages(&self, now: u64) -> Result<()> {
        if self
            .retained_deadline()
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(RequestClientErrorV1);
        }
        Ok(())
    }
    fn find(&self, number: u64, command: CommandKindV1) -> Result<usize> {
        self.requests
            .iter()
            .position(|r| {
                r.as_ref()
                    .is_some_and(|r| r.number == number && r.command == command)
            })
            .ok_or(RequestClientErrorV1)
    }
    #[allow(
        clippy::too_many_lines,
        reason = "Keep the bounded closed request transitions together for review."
    )]
    fn apply(&mut self, candidate: Candidate) -> Result<Option<PeerRequestEventV1>> {
        Ok(Some(match candidate {
            Candidate::Accepted {
                number,
                command,
                request,
            } => {
                let index = self.find(number, command)?;
                if self
                    .requests
                    .iter()
                    .flatten()
                    .any(|r| r.phase.request_ref() == Some(&request))
                    || self.receipts.iter().flatten().any(|r| r.request == request)
                {
                    return Err(RequestClientErrorV1);
                }
                let target = self.requests[index].as_mut().ok_or(RequestClientErrorV1)?;
                if !matches!(target.phase, Phase::Sent) {
                    return Err(RequestClientErrorV1);
                }
                target.phase = Phase::Accepted(request);
                PeerRequestEventV1::Accepted {
                    request_number: number,
                    command,
                }
            }
            Candidate::Rejected {
                number,
                command,
                refusal,
            } => {
                let index = self.find(number, command)?;
                if !matches!(
                    self.requests[index]
                        .as_ref()
                        .ok_or(RequestClientErrorV1)?
                        .phase,
                    Phase::Sent
                ) {
                    return Err(RequestClientErrorV1);
                }
                self.requests[index] = None;
                PeerRequestEventV1::Rejected {
                    request_number: number,
                    command,
                    refusal,
                }
            }
            Candidate::Terminal {
                number,
                command,
                request,
                token,
                completion,
                effect,
                refusal,
                #[cfg(feature = "linux-client-view-evidence")]
                view,
            } => {
                let index = self.find(number, command)?;
                if self.requests.iter().flatten().any(
                    |r| matches!(&r.phase, Phase::Terminal { token: old, .. } if old == &token),
                ) || self.receipts.iter().flatten().any(|r| r.token == token)
                {
                    return Err(RequestClientErrorV1);
                }
                #[cfg(feature = "linux-client-view-evidence")]
                self.views.terminal(
                    number,
                    command,
                    view.as_deref(),
                    self.protocol
                        .current_time()
                        .map_err(|_| RequestClientErrorV1)?,
                )?;
                #[cfg(feature = "linux-client-view-evidence")]
                if view.is_some() {
                    self.views.bind_delivery_operation(
                        number,
                        self.requests[index]
                            .as_ref()
                            .ok_or(RequestClientErrorV1)?
                            .delivery_operation
                            .as_deref(),
                    )?;
                }
                let target = self.requests[index].as_mut().ok_or(RequestClientErrorV1)?;
                if !matches!(&target.phase, Phase::Accepted(old) if old == &request) {
                    return Err(RequestClientErrorV1);
                }
                target.phase = Phase::Terminal {
                    request,
                    token,
                    completion,
                    effect,
                    refusal,
                };
                target.original = None;
                PeerRequestEventV1::Terminal {
                    request_number: number,
                    command,
                    completion,
                    effect,
                    refusal,
                }
            }
            Candidate::Receipt {
                number,
                disposition,
            } => {
                let index = self
                    .receipts
                    .iter()
                    .position(|r| r.as_ref().is_some_and(|r| r.number == number))
                    .ok_or(RequestClientErrorV1)?;
                self.receipts[index] = None;
                PeerRequestEventV1::RetirementReceipt {
                    control_number: number,
                    disposition,
                }
            }
            #[cfg(feature = "linux-client-view-evidence")]
            Candidate::View(bytes) => return self.apply_view(bytes),
            #[cfg(feature = "linux-client-view-evidence")]
            Candidate::ResourceReceipt {
                number,
                disposition,
            } => self.apply_resource_receipt(number, disposition)?,
        }))
    }
}

/// Own one GUI-role encrypted session and its charged immutable sent requests.
///
/// This is client correlation, NOT core admission, resource issuance, native
/// permission or a renderer. Every reported outcome remains an unverified peer
/// claim. The additional client-view feature owns ordinary peer snapshots and
/// invalidation and lifecycle observations; without it those records close.
/// Delivery observations remain unsupported.
pub struct LinuxRequestClientV1 {
    state: Option<State>,
}

// Retain the nested protocol/pipe buffers in place for the exclusive operation.
// Any refusal or unwind closes the joined owner before it can be reused; the
// callback result is also dropped if the unchanged postcheck refuses it.
struct Operation<'a> {
    owner: &'a mut LinuxRequestClientV1,
    armed: bool,
}
impl Drop for Operation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.close();
        }
    }
}

impl LinuxRequestClientV1 {
    /// Adopt a fresh GUI-role protocol owner and pristine attachment storage.
    /// No protocol/storage reference can subsequently escape this owner.
    /// # Errors
    /// Wrong role, prior application sending, nonpristine storage, allocation or
    /// loss consumes both inputs. No caller-provided permission or token seed.
    pub fn new(
        mut protocol: LinuxProtocolOwnerV1,
        mut storage: AttachmentStorageV1,
    ) -> Result<Self> {
        let attachment = protocol
            .fresh_client_context()
            .map_err(|_| RequestClientErrorV1)?;
        let fixed = mem::size_of::<State>() + 2 * mem::size_of::<Candidate>() + 128;
        let expected = REQUESTS * mem::size_of::<Option<Request>>();
        let mut metadata = storage
            .reserve_client_metadata(fixed + expected)
            .map_err(|_| RequestClientErrorV1)?;
        let mut requests = Vec::new();
        requests
            .try_reserve_exact(REQUESTS)
            .map_err(|_| RequestClientErrorV1)?;
        metadata
            .increase(requests.capacity() * mem::size_of::<Option<Request>>() - expected)
            .map_err(|_| RequestClientErrorV1)?;
        requests.resize_with(REQUESTS, || None);
        let mut owner = Self {
            state: Some(State {
                protocol,
                storage,
                attachment: Zeroizing::new(attachment),
                requests,
                receipts: core::array::from_fn(|_| None),
                #[cfg(feature = "linux-client-view-evidence")]
                resource_receipts: core::array::from_fn(|_| None),
                next_request: Some(1),
                next_control: Some(1),
                #[cfg(feature = "linux-client-view-evidence")]
                views: views::Views::new(attachment)?,
                #[cfg(feature = "linux-client-view-evidence")]
                deferred_events: [None; 4],
                #[cfg(feature = "linux-client-view-evidence")]
                deferred_view: None,
                #[cfg(feature = "linux-gui-peer-evidence")]
                gui_content_reserved: false,
                #[cfg(feature = "linux-gui-peer-evidence")]
                gui_source_reserved: false,
                _metadata: metadata,
            }),
        };
        owner.run(|_| Ok(()))?;
        Ok(owner)
    }
    fn run<R>(&mut self, work: impl FnOnce(&mut State) -> Result<R>) -> Result<R> {
        let mut operation = Operation {
            owner: self,
            armed: true,
        };
        let state = operation.owner.state.as_mut().ok_or(RequestClientErrorV1)?;
        state.check()?;
        let result = work(state)?;
        state.check()?;
        operation.armed = false;
        Ok(result)
    }
    #[cfg(feature = "linux-gui-peer-evidence")]
    pub(crate) fn reserve_gui_content_backing(&mut self) -> Result<crate::GuiContentBackingV1> {
        self.run(|state| {
            if state.gui_content_reserved
                || !state
                    .protocol
                    .is_ready()
                    .map_err(|_| RequestClientErrorV1)?
            {
                return Err(RequestClientErrorV1);
            }
            let backing = crate::GuiContentBackingV1::reserve(&mut state.storage)
                .map_err(|_| RequestClientErrorV1)?;
            state.gui_content_reserved = true;
            Ok(backing)
        })
    }
    #[cfg(feature = "linux-gui-peer-evidence")]
    pub(crate) fn reserve_gui_source_metadata(&mut self) -> Result<MetadataCharge> {
        self.run(|state| {
            if state.gui_source_reserved
                || !state
                    .protocol
                    .is_ready()
                    .map_err(|_| RequestClientErrorV1)?
            {
                return Err(RequestClientErrorV1);
            }
            let memory = state
                .storage
                .reserve_gui_source_metadata()
                .map_err(|_| RequestClientErrorV1)?;
            state.gui_source_reserved = true;
            Ok(memory)
        })
    }
    /// Queue the exact next command after retaining its canonical immutable bytes.
    /// Eight pending/64 total requests and actual byte capacity are enforced.
    /// # Errors
    /// Wrong sequence/scope, codec or owner loss permanently closes both owners.
    /// NotReady/Backpressure consumes no number or request reservation.
    pub fn queue_command(
        &mut self,
        value: &UntrustedRequestV1<'_>,
    ) -> Result<ProtocolQueueResultV1> {
        self.run(|state| {
            if value.attachment() != &*state.attachment
                || state.next_request != Some(value.request_id())
            {
                return Err(RequestClientErrorV1);
            }
            if !state
                .protocol
                .is_ready()
                .map_err(|_| RequestClientErrorV1)?
            {
                return Ok(ProtocolQueueResultV1::NotReady);
            }
            let counts = state.counts();
            if counts.requests == REQUESTS || counts.pending == PENDING {
                return Ok(ProtocolQueueResultV1::Backpressure);
            }
            let deadline = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?
                .checked_add(WORK_NS)
                .ok_or(RequestClientErrorV1)?;
            let size = encoded_command_len_v1(value).map_err(|_| RequestClientErrorV1)?;
            let original = match state.storage.capture(BufferClassV1::Data, size, |bytes| {
                encode_command_into_v1(value, bytes)
                    .map(|_| ())
                    .map_err(|_| StorageErrorV1::Unavailable)
            }) {
                Ok(value) => value,
                Err(StorageErrorV1::Capacity) => return Ok(ProtocolQueueResultV1::Backpressure),
                Err(_) => return Err(RequestClientErrorV1),
            };
            let queued = state
                .storage
                .with_bytes(&original, |bytes| {
                    Ok(state.protocol.queue_retained_command(bytes, deadline))
                })
                .map_err(|_| RequestClientErrorV1)?
                .map_err(|_| RequestClientErrorV1)?;
            if queued == ProtocolQueueResultV1::Queued {
                let index = state
                    .requests
                    .iter()
                    .position(Option::is_none)
                    .ok_or(RequestClientErrorV1)?;
                state.requests[index] = Some(Request {
                    number: value.request_id(),
                    command: value.command().kind(),
                    original: Some(original),
                    #[cfg(feature = "linux-client-view-evidence")]
                    delivery_operation: match value.command() {
                        contract::command::UntrustedCommandV1::ObserveDelivery { operation } => {
                            Some(Zeroizing::new(*operation.opaque()))
                        }
                        _ => None,
                    },
                    deadline,
                    phase: Phase::Sent,
                });
                state.next_request = value.request_id().checked_add(1);
            }
            Ok(queued)
        })
    }
    /// Consume one correlated peer statement, then invoke the caller after the
    /// transport's final receive fence. Unknown/replayed/retargeted replies close.
    /// # Errors
    /// Unsupported families, invalid transitions, loss/deadline or unwind closes
    /// protocol AND storage. Caller effects/copies cannot be undone or erased.
    pub fn with_next_event<R>(
        &mut self,
        callback: impl FnOnce(PeerRequestEventV1) -> R,
    ) -> Result<Option<R>> {
        self.run(|state| {
            #[cfg(feature = "linux-client-view-evidence")]
            if let Some(event) = state.deferred_events[0].take() {
                state.deferred_events.rotate_left(1);
                return Ok(Some(callback(event)));
            }
            #[cfg(feature = "linux-client-view-evidence")]
            let candidate = state.next_view_candidate()?;
            #[cfg(not(feature = "linux-client-view-evidence"))]
            let candidate = state
                .protocol
                .with_next_incoming(|incoming| {
                    Candidate::read(
                        incoming,
                        #[cfg(feature = "linux-client-view-evidence")]
                        &mut state.storage,
                    )
                })
                .map_err(|_| RequestClientErrorV1)?
                .transpose()?;
            let Some(candidate) = candidate else {
                return Ok(None);
            };
            state.check()?;
            let event = state.apply(candidate)?;
            state.check()?;
            Ok(event.map(callback))
        })
    }
    /// Borrow the immutable original of a still-pending request only.
    /// # Errors
    /// Storage, codec, age or owner loss closes. Unknown/terminal returns None.
    pub fn with_original_request<R>(
        &mut self,
        number: u64,
        callback: impl for<'a> FnOnce(UntrustedRequestV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.run(|state| {
            let Some(original) = state
                .requests
                .iter()
                .flatten()
                .find(|r| r.number == number)
                .and_then(|r| r.original.as_ref())
            else {
                return Ok(None);
            };
            state
                .storage
                .with_bytes(original, |bytes| {
                    decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                        .map(|value| Some(callback(value)))
                        .map_err(|_| StorageErrorV1::Unavailable)
                })
                .map_err(|_| RequestClientErrorV1)
        })
    }
    /// Queue acknowledgment from this owner's exact retained terminal tokens.
    /// Call only after consuming/intentionally discarding the terminal event.
    /// Local retirement is not core cleanup, commit proof or recipient message ACK.
    /// # Errors
    /// Owner/deadline/sequence loss closes. Backpressure leaves the terminal intact.
    pub fn acknowledge_terminal(&mut self, number: u64) -> Result<TerminalRetirementV1> {
        self.run(|state| {
            let Some(index) = state.requests.iter().position(|r| {
                r.as_ref().is_some_and(|r| {
                    r.number == number && matches!(r.phase, Phase::Terminal { .. })
                })
            }) else {
                return Ok(TerminalRetirementV1::NoTerminal);
            };
            #[cfg(feature = "linux-client-view-evidence")]
            if !state.views.can_acknowledge(number)
                || state.views.prepared_control().is_some()
                || state.views.pending_controls() + state.control_receipts() >= RECEIPTS
            {
                return Ok(TerminalRetirementV1::Backpressure);
            }
            let Some(receipt_index) = state.receipts.iter().position(Option::is_none) else {
                return Ok(TerminalRetirementV1::Backpressure);
            };
            let control_number = state.next_control.ok_or(RequestClientErrorV1)?;
            let deadline = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?
                .checked_add(CONTROL_NS)
                .ok_or(RequestClientErrorV1)?;
            let target = state.requests[index].as_ref().ok_or(RequestClientErrorV1)?;
            let Phase::Terminal { request, token, .. } = &target.phase else {
                return Err(RequestClientErrorV1);
            };
            let request_ref = UntrustedReferenceV1::new(ReferenceKindV1::Request, request)
                .map_err(|_| RequestClientErrorV1)?;
            let control = UntrustedControlRequestV1::new(
                &state.attachment,
                control_number,
                UntrustedControlV1::AcknowledgeTerminal {
                    request: request_ref,
                    terminal_token: token,
                },
            )
            .map_err(|_| RequestClientErrorV1)?;
            let size = encoded_control_len_v1(&control).map_err(|_| RequestClientErrorV1)?;
            let encoded = match state
                .storage
                .capture(BufferClassV1::Control, size, |bytes| {
                    encode_control_into_v1(&control, bytes)
                        .map(|_| ())
                        .map_err(|_| StorageErrorV1::Unavailable)
                }) {
                Ok(value) => value,
                Err(StorageErrorV1::Capacity) => return Ok(TerminalRetirementV1::Backpressure),
                Err(_) => return Err(RequestClientErrorV1),
            };
            let queued = state
                .storage
                .with_bytes(&encoded, |bytes| {
                    Ok(state.protocol.queue_retained_control(bytes, deadline))
                })
                .map_err(|_| RequestClientErrorV1)?
                .map_err(|_| RequestClientErrorV1)?;
            if queued != ProtocolQueueResultV1::Queued {
                return Ok(TerminalRetirementV1::Backpressure);
            }
            state.receipts[receipt_index] = Some(Receipt {
                number: control_number,
                deadline,
                request: Zeroizing::new(**request),
                token: Zeroizing::new(**token),
            });
            state.next_control = control_number.checked_add(1);
            state.requests[index] = None;
            #[cfg(feature = "linux-client-view-evidence")]
            state.views.retire_request(number);
            Ok(TerminalRetirementV1::Queued)
        })
    }
    /// Drive bounded transport progress and check original request/control ages.
    /// # Errors
    /// Observed loss or deadline closes; never mapped to `NotApplied` or rollback.
    pub fn poll_once(&mut self) -> Result<bool> {
        self.run(|state| state.protocol.poll_once().map_err(|_| RequestClientErrorV1))
    }
    /// Wait at most one second, then recheck original ages. Cooperative only.
    /// # Errors
    /// Same fail-closed semantics as `poll_once`; no background worker is created.
    pub fn wait_once(&mut self) -> Result<bool> {
        self.run(|state| state.protocol.wait_once().map_err(|_| RequestClientErrorV1))
    }
    /// Return current local counts, not any native/global inventory.
    /// # Errors
    /// Lost/expired owners refuse rather than returning stale counts.
    pub fn counts(&mut self) -> Result<RequestClientCountsV1> {
        self.run(|state| Ok(state.counts()))
    }
    /// Retrieve retained immutable terminal metadata, still only a peer claim.
    /// # Errors
    /// Lost/expired owner refuses; unknown/pending/retired requests return None.
    pub fn terminal_claim(&mut self, number: u64) -> Result<Option<PeerRequestEventV1>> {
        self.run(|state| {
            let Some(target) = state.requests.iter().flatten().find(|r| r.number == number) else {
                return Ok(None);
            };
            let Phase::Terminal {
                completion,
                effect,
                refusal,
                ..
            } = target.phase
            else {
                return Ok(None);
            };
            Ok(Some(PeerRequestEventV1::Terminal {
                request_number: target.number,
                command: target.command,
                completion,
                effect,
                refusal,
            }))
        })
    }
    /// Drop all owned request bytes, tokens, protocol pipes and storage.
    pub fn close(&mut self) {
        self.state = None;
    }
    /// Whether local teardown ran; undriven expiry is not asynchronous cleanup.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state.is_none()
    }
}
impl fmt::Debug for LinuxRequestClientV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinuxRequestClientV1([redacted])")
    }
}

#[cfg(test)]
#[path = "request_client_tests.rs"]
mod tests;

#[cfg(test)]
mod invariants {
    use super::tests::{
        accepted, fixture, next_event, request, send_request, send_response, settle,
    };
    use super::*;
    use std::{
        cell::Cell,
        format,
        panic::{AssertUnwindSafe, catch_unwind},
        rc::Rc,
        thread,
        time::Duration,
    };

    struct Returned(Rc<Cell<usize>>);
    #[cfg(feature = "linux-gui-peer-evidence")]
    #[test]
    fn renderer_backing_is_once_only_even_after_drop_and_never_before_ready() {
        let (pool, peer, mut client) = fixture(true);
        let before = pool.test_usage().0;
        let backing = client.reserve_gui_content_backing().unwrap();
        assert_eq!(pool.test_usage().0, before + backing.limit());
        drop(backing);
        assert_eq!(pool.test_usage().0, before);
        assert!(client.reserve_gui_content_backing().is_err());
        assert!(client.is_closed());
        drop((client, peer));
        assert_eq!(pool.test_usage(), (0, 0));
        let (pool, peer, mut client) = fixture(false);
        assert!(client.reserve_gui_content_backing().is_err());
        assert!(client.is_closed());
        drop((client, peer));
        assert_eq!(pool.test_usage(), (0, 0));
    }
    impl Drop for Returned {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    fn finish_sent_one(peer: &mut LinuxProtocolOwnerV1, client: &mut LinuxRequestClientV1) {
        send_response(
            peer,
            client,
            &accepted(1, CommandKindV1::ListProfiles, &[1; 16]),
        );
        assert!(matches!(
            next_event(peer, client),
            PeerRequestEventV1::Accepted { .. }
        ));
        let response = contract::response::UntrustedResponseEnvelopeV1::new(
            &tests::ATTACHMENT,
            UntrustedResponseV1::TerminalNotice {
                request_number: 1,
                command: CommandKindV1::ListProfiles,
                request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &[1; 16]).unwrap(),
                terminal_token: &[129; 16],
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
                view_token: None,
            },
        )
        .unwrap();
        send_response(peer, client, &response);
        assert!(matches!(
            next_event(peer, client),
            PeerRequestEventV1::Terminal { .. }
        ));
    }

    #[test]
    fn actual_typed_table_and_original_payload_charges_retire_without_leaks() {
        let (pool, mut peer, mut client) = fixture(true);
        let baseline = pool.test_usage().0;
        assert!(baseline >= mem::size_of::<State>() + REQUESTS * mem::size_of::<Option<Request>>());
        let table_before = client
            .state
            .as_ref()
            .unwrap()
            .storage
            .test_table_capacity_bytes();
        send_request(&mut peer, &mut client, 1);
        let table_after = client
            .state
            .as_ref()
            .unwrap()
            .storage
            .test_table_capacity_bytes();
        let baseline = baseline + table_after - table_before;
        assert!(
            pool.test_usage().0
                >= baseline
                    + encoded_command_len_v1(&request(1)).unwrap()
                    + mem::size_of::<RetainedBytesV1>()
        );
        finish_sent_one(&mut peer, &mut client);
        assert_eq!(pool.test_usage().0, baseline);
        assert!(matches!(
            client.terminal_claim(1).unwrap(),
            Some(PeerRequestEventV1::Terminal {
                request_number: 1,
                ..
            })
        ));
        drop(client);
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn acceptance_does_not_restart_original_pending_deadline() {
        let (_pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let original = client.state.as_ref().unwrap().requests[0]
            .as_ref()
            .unwrap()
            .deadline;
        send_response(
            &mut peer,
            &mut client,
            &accepted(1, CommandKindV1::ListProfiles, &[1; 16]),
        );
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::Accepted { .. }
        ));
        assert_eq!(
            client.state.as_ref().unwrap().requests[0]
                .as_ref()
                .unwrap()
                .deadline,
            original
        );
        client.state.as_mut().unwrap().requests[0]
            .as_mut()
            .unwrap()
            .deadline = 0;
        assert_eq!(client.counts(), Err(RequestClientErrorV1));
        assert!(client.is_closed());
    }

    #[test]
    fn elapsed_shortened_pending_deadline_clears_without_a_peer_effect_claim() {
        let (pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let state = client.state.as_mut().unwrap();
        let now = state.protocol.current_time().unwrap();
        state.requests[0].as_mut().unwrap().deadline = now + 40_000_000;
        thread::sleep(Duration::from_millis(60));
        let called = Cell::new(false);
        assert!(client.with_next_event(|_| called.set(true)).is_err());
        assert!(!called.get());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn expired_retirement_receipt_is_not_a_success_or_retry_permission() {
        let (pool, mut peer, mut client) = fixture(true);
        settle(&mut peer, &mut client, 1);
        assert_eq!(
            client.acknowledge_terminal(1).unwrap(),
            TerminalRetirementV1::Queued
        );
        client.state.as_mut().unwrap().receipts[0]
            .as_mut()
            .unwrap()
            .deadline = 0;
        assert!(client.poll_once().is_err());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn refused_late_queue_cannot_admit_a_command_or_control() {
        for control in [false, true] {
            let (pool, _peer, mut client) = fixture(true);
            let result = if control {
                let request_ref =
                    UntrustedReferenceV1::new(ReferenceKindV1::Request, &[1; 16]).unwrap();
                let value = UntrustedControlRequestV1::new(
                    &tests::ATTACHMENT,
                    1,
                    UntrustedControlV1::AcknowledgeTerminal {
                        request: request_ref,
                        terminal_token: &[2; 16],
                    },
                )
                .unwrap();
                let mut bytes = Zeroizing::new([0u8; 128]);
                let used = encode_control_into_v1(&value, &mut *bytes).unwrap();
                client
                    .state
                    .as_mut()
                    .unwrap()
                    .protocol
                    .queue_retained_control(&bytes[..used], 0)
            } else {
                let mut bytes = Zeroizing::new([0u8; 128]);
                let used = encode_command_into_v1(&request(1), &mut *bytes).unwrap();
                client
                    .state
                    .as_mut()
                    .unwrap()
                    .protocol
                    .queue_retained_command(&bytes[..used], 0)
            };
            assert!(result.is_err());
            assert!(client.poll_once().is_err());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[test]
    fn pool_loss_during_original_callback_drops_result_and_all_request_storage() {
        let (mut pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let drops = Rc::new(Cell::new(0));
        let outcome = client.with_original_request(1, |_| {
            pool.close();
            Returned(Rc::clone(&drops))
        });
        assert!(outcome.is_err());
        assert_eq!(drops.get(), 1);
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn original_callback_unwind_erases_the_joined_owner() {
        let (pool, mut peer, mut client) = fixture(true);
        send_request(&mut peer, &mut client, 1);
        let result = catch_unwind(AssertUnwindSafe(|| {
            let _ = client.with_original_request(1, |_| {
                panic!("fixed original callback fault");
            });
        }));
        assert!(result.is_err());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn pending_retirement_keeps_reference_reserved_until_its_receipt() {
        let (pool, mut peer, mut client) = fixture(true);
        settle(&mut peer, &mut client, 1);
        assert_eq!(
            client.acknowledge_terminal(1).unwrap(),
            TerminalRetirementV1::Queued
        );
        // Consume the actual ACK before sending the next data command. This is
        // intentionally not a core cleanup proof or a received control receipt.
        for _ in 0..256 {
            client.poll_once().unwrap();
            if peer
                .with_next_incoming(|value| {
                    assert!(matches!(value, IncomingProtocolV1::Control(_)));
                })
                .unwrap()
                .is_some()
            {
                break;
            }
        }
        send_request(&mut peer, &mut client, 2);
        send_response(
            &mut peer,
            &mut client,
            &accepted(2, CommandKindV1::ListProfiles, &[1; 16]),
        );
        let called = Cell::new(false);
        for _ in 0..256 {
            peer.poll_once().unwrap();
            if client.with_next_event(|_| called.set(true)).is_err() {
                break;
            }
        }
        assert!(!called.get());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn exhausted_private_number_never_restarts_and_diagnostics_are_redacted() {
        macro_rules! absent {
            ($ty:ty, $bound:path) => {{
                trait Probe<A> {
                    fn check() {}
                }
                impl<T> Probe<()> for T {}
                impl<T: $bound> Probe<u8> for T {}
                let _ = <$ty as Probe<_>>::check;
            }};
        }
        absent!(LinuxRequestClientV1, Send);
        absent!(LinuxRequestClientV1, Sync);
        absent!(LinuxRequestClientV1, Clone);
        let (pool, _peer, mut client) = fixture(true);
        assert_eq!(format!("{client:#?}"), "LinuxRequestClientV1([redacted])");
        assert_eq!(
            format!("{RequestClientErrorV1}"),
            "secure-client request owner unavailable"
        );
        let event = PeerRequestEventV1::Accepted {
            request_number: 1,
            command: CommandKindV1::ListProfiles,
        };
        assert_eq!(format!("{event:#?}"), "PeerRequestEventV1([redacted])");
        client.state.as_mut().unwrap().next_request = None;
        assert!(client.queue_command(&request(1)).is_err());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn persistent_effect_dispositions_remain_exact_unverified_peer_claims() {
        for effect in [
            EffectDispositionV1::NotApplied,
            EffectDispositionV1::Committed,
            EffectDispositionV1::Indeterminate,
        ] {
            let (pool, mut peer, mut client) = fixture(true);
            let value = UntrustedRequestV1::new(
                &tests::ATTACHMENT,
                1,
                contract::command::UntrustedCommandV1::SendDm {
                    draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &[3; 16]).unwrap(),
                },
            )
            .unwrap();
            assert_eq!(
                client.queue_command(&value).unwrap(),
                ProtocolQueueResultV1::Queued
            );
            let mut received = false;
            for _ in 0..256 {
                client.poll_once().unwrap();
                if peer.with_next_incoming(|value| {
                    assert!(matches!(value, IncomingProtocolV1::Command(command) if command.command().kind() == CommandKindV1::SendDm));
                }).unwrap().is_some() { received = true; break; }
            }
            assert!(received);
            send_response(
                &mut peer,
                &mut client,
                &accepted(1, CommandKindV1::SendDm, &[1; 16]),
            );
            next_event(&mut peer, &mut client);
            let response = contract::response::UntrustedResponseEnvelopeV1::new(
                &tests::ATTACHMENT,
                UntrustedResponseV1::TerminalNotice {
                    request_number: 1,
                    command: CommandKindV1::SendDm,
                    request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &[1; 16]).unwrap(),
                    terminal_token: &[129; 16],
                    completion: CompletionV1::Refused,
                    effect,
                    refusal: Some(RefusalV1::Expired),
                    view_token: None,
                },
            )
            .unwrap();
            send_response(&mut peer, &mut client, &response);
            let event = next_event(&mut peer, &mut client);
            assert!(
                matches!(event, PeerRequestEventV1::Terminal { effect: actual, completion: CompletionV1::Refused,
                refusal: Some(RefusalV1::Expired), .. } if actual == effect)
            );
            assert_eq!(client.terminal_claim(1).unwrap(), Some(event));
            client.close();
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[test]
    fn pending_retirement_keeps_terminal_token_reserved_too() {
        let (_pool, mut peer, mut client) = fixture(true);
        settle(&mut peer, &mut client, 1);
        assert_eq!(
            client.acknowledge_terminal(1).unwrap(),
            TerminalRetirementV1::Queued
        );
        let mut received = false;
        for _ in 0..256 {
            client.poll_once().unwrap();
            if peer
                .with_next_incoming(|value| {
                    assert!(matches!(value, IncomingProtocolV1::Control(_)));
                })
                .unwrap()
                .is_some()
            {
                received = true;
                break;
            }
        }
        assert!(received);
        send_request(&mut peer, &mut client, 2);
        send_response(
            &mut peer,
            &mut client,
            &accepted(2, CommandKindV1::ListProfiles, &[2; 16]),
        );
        next_event(&mut peer, &mut client);
        let response = contract::response::UntrustedResponseEnvelopeV1::new(
            &tests::ATTACHMENT,
            UntrustedResponseV1::TerminalNotice {
                request_number: 2,
                command: CommandKindV1::ListProfiles,
                request: UntrustedReferenceV1::new(ReferenceKindV1::Request, &[2; 16]).unwrap(),
                terminal_token: &[129; 16],
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
                view_token: None,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &response);
        let called = Cell::new(false);
        for _ in 0..256 {
            peer.poll_once().unwrap();
            if client.with_next_event(|_| called.set(true)).is_err() {
                break;
            }
        }
        assert!(!called.get());
        assert!(client.is_closed());
    }
}
