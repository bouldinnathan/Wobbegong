//! Client ownership of ordinary peer snapshots, never native publication authority.
use super::{
    AttachmentStorageV1, BufferClassV1, CONTROL_NS, Candidate, CommandKindV1, ControlDispositionV1,
    ControlKindV1, LinuxRequestClientV1, PeerRequestEventV1, Phase, ProtocolQueueResultV1,
    RECEIPTS, RefusalV1, Request, RequestClientErrorV1, Result, RetainedBytesV1, State,
    StorageErrorV1, UntrustedControlRequestV1, UntrustedControlV1, UntrustedResponseV1, Zeroizing,
    encode_control_into_v1, encoded_control_len_v1, fmt, mem,
};
use age::{
    ClientViewAgeV1, LinuxViewAgeClockV1, PendingViewConsumeV1, UntrustedViewAgeBudgetV1,
    UntrustedViewScopeV1,
};
use contract::{
    decode_canonical_response_v1, encode_response_into_v1, encoded_response_len_v1,
    response::{
        LifecycleStateV1, ResponseDecodeLimitsV1, UntrustedResponseEnvelopeV1, UntrustedViewV1,
        ViewKindV1,
    },
};

const VIEWS: usize = 8;

#[derive(Clone, Copy)]
enum BorrowExpiry {
    Strict,
    #[cfg(feature = "linux-gui-peer-evidence")]
    RetireResult,
}
impl BorrowExpiry {
    fn current(self, clock: &mut LinuxViewAgeClockV1, age: &ClientViewAgeV1) -> Result<bool> {
        match self {
            Self::Strict => clock.check_current(age).map(|_| true),
            #[cfg(feature = "linux-gui-peer-evidence")]
            Self::RetireResult => clock
                .check_current_or_expired(age)
                .map(|value| value.is_some()),
        }
        .map_err(|_| RequestClientErrorV1)
    }
    fn unavailable<R>(self, views: &mut Views, index: usize) -> Result<Option<R>> {
        let retire = match self {
            Self::Strict => false,
            #[cfg(feature = "linux-gui-peer-evidence")]
            Self::RetireResult => true,
        };
        if !retire {
            return Err(RequestClientErrorV1);
        }
        views.entries[index]
            .as_mut()
            .ok_or(RequestClientErrorV1)?
            .phase = ViewPhase::Retired;
        Ok(None)
    }
}

pub(super) struct DeferredView {
    bytes: RetainedBytesV1,
    generation: u64,
    pub(super) deadline: u64,
}

/// Content-free peer-view lifecycle, not verified state or permission to render.
#[allow(missing_docs)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PeerViewEventV1 {
    Ready {
        request_number: u64,
        kind: ViewKindV1,
    },
    Available {
        request_number: u64,
        kind: ViewKindV1,
    },
    Unavailable {
        request_number: u64,
        refusal: RefusalV1,
    },
    Released {
        request_number: u64,
        disposition: ControlDispositionV1,
    },
    Invalidated {
        generation: u64,
        state: LifecycleStateV1,
        terminal: bool,
    },
}
impl fmt::Debug for PeerViewEventV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerViewEventV1([redacted])")
    }
}
/// Local view-control admission only; no core erasure or publication proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViewControlResultV1 {
    /// Exact retained view token queued once.
    Queued,
    /// No wire number consumed. A prepared consume retains its original age.
    Backpressure,
    /// No currently eligible view; no new consume or release queued.
    NoView,
}

pub(super) enum ViewPhase {
    Announced,
    Ready,
    Prepared {
        number: u64,
        pending: PendingViewConsumeV1,
        deadline: u64,
    },
    Consuming {
        number: u64,
        pending: PendingViewConsumeV1,
        deadline: u64,
    },
    // Retain only correlation after invalidation/expiry; late payloads are erased.
    Discarding {
        number: u64,
        deadline: u64,
    },
    Delivered {
        age: ClientViewAgeV1,
        bytes: RetainedBytesV1,
    },
    Releasing {
        number: u64,
        deadline: u64,
    },
    Retired,
}
impl ViewPhase {
    pub(super) fn control(&self) -> Option<(u64, u64)> {
        match self {
            Self::Prepared {
                number, deadline, ..
            }
            | Self::Consuming {
                number, deadline, ..
            }
            | Self::Discarding { number, deadline }
            | Self::Releasing { number, deadline } => Some((*number, *deadline)),
            _ => None,
        }
    }
}
pub(super) struct View {
    pub(super) number: u64,
    pub(super) command: CommandKindV1,
    pub(super) delivery_operation: Option<Zeroizing<[u8; 16]>>,
    pub(super) token: Zeroizing<[u8; 16]>,
    pub(super) generation: Option<u64>,
    pub(super) ready_seen: bool,
    pub(super) terminal_seen: bool,
    pub(super) observation: Option<u64>,
    // Snapshot once when installation consumption begins, including an initial
    // unqueued attempt; retries never acquire a newer cross-lane barrier.
    pub(super) consume_end_epoch: Option<u64>,
    // Local cap from first notice; never evidence of core capture time.
    pub(super) notice_deadline: u64,
    pub(super) phase: ViewPhase,
}
pub(super) struct Views {
    pub(super) clock: LinuxViewAgeClockV1,
    pub(super) attachment: Zeroizing<[u8; 16]>,
    pub(super) entries: [Option<View>; VIEWS],
    pub(super) generation: Option<u64>,
    pub(super) observations: super::observations::Observations,
}
impl View {
    pub(super) fn matches_payload(&self, payload: &UntrustedViewV1<'_>) -> bool {
        let expected = if self.observation.is_some() {
            if self.command == CommandKindV1::ObserveDelivery {
                ViewKindV1::DeliveryObservation
            } else {
                ViewKindV1::LifecycleObservation
            }
        } else {
            ViewKindV1::for_command(self.command)
        };
        payload.kind() == expected
            && match payload {
                UntrustedViewV1::DeliverySubscription { operation, .. }
                | UntrustedViewV1::DeliveryObservation { operation, .. } => {
                    self.delivery_operation.as_deref() == Some(operation.opaque())
                }
                _ => self.delivery_operation.is_none(),
            }
    }
}
impl Views {
    pub(super) fn new(attachment: [u8; 16]) -> Result<Self> {
        Ok(Self {
            clock: LinuxViewAgeClockV1::new(attachment).map_err(|_| RequestClientErrorV1)?,
            attachment: Zeroizing::new(attachment),
            entries: core::array::from_fn(|_| None),
            generation: None,
            observations: super::observations::Observations::new(),
        })
    }
    pub(super) fn index(&self, number: u64) -> Option<usize> {
        self.entries.iter().position(|v| {
            v.as_ref()
                .is_some_and(|v| v.number == number && v.observation.is_none())
        })
    }
    pub(super) fn control_index(&self, number: u64) -> Result<usize> {
        self.entries
            .iter()
            .position(|v| {
                v.as_ref()
                    .is_some_and(|v| v.phase.control().is_some_and(|c| c.0 == number))
            })
            .ok_or(RequestClientErrorV1)
    }
    fn reserve(
        &mut self,
        number: u64,
        command: CommandKindV1,
        token: &[u8; 16],
        now: u64,
    ) -> Result<usize> {
        if let Some(index) = self.index(number) {
            let old = self.entries[index].as_ref().ok_or(RequestClientErrorV1)?;
            if old.command != command || &*old.token != token {
                return Err(RequestClientErrorV1);
            }
            return Ok(index);
        }
        if self.entries.iter().flatten().any(|v| &*v.token == token) {
            return Err(RequestClientErrorV1);
        }
        let index = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(RequestClientErrorV1)?;
        self.entries[index] = Some(View {
            number,
            command,
            delivery_operation: None,
            token: Zeroizing::new(*token),
            generation: None,
            ready_seen: false,
            terminal_seen: false,
            observation: None,
            consume_end_epoch: None,
            notice_deadline: now.checked_add(CONTROL_NS).ok_or(RequestClientErrorV1)?,
            phase: ViewPhase::Announced,
        });
        Ok(index)
    }
    pub(super) fn bind_delivery_operation(
        &mut self,
        number: u64,
        operation: Option<&[u8; 16]>,
    ) -> Result<()> {
        let index = self.index(number).ok_or(RequestClientErrorV1)?;
        let view = self.entries[index].as_mut().ok_or(RequestClientErrorV1)?;
        if (view.command == CommandKindV1::ObserveDelivery) != operation.is_some()
            || view
                .delivery_operation
                .as_deref()
                .is_some_and(|old| Some(old) != operation)
        {
            return Err(RequestClientErrorV1);
        }
        view.delivery_operation = operation.copied().map(Zeroizing::new);
        Ok(())
    }
    pub(super) fn terminal(
        &mut self,
        number: u64,
        command: CommandKindV1,
        token: Option<&[u8; 16]>,
        now: u64,
    ) -> Result<()> {
        if let Some(token) = token {
            let index = self.reserve(number, command, token, now)?;
            self.entries[index]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .terminal_seen = true;
        } else if self.index(number).is_some() {
            return Err(RequestClientErrorV1);
        }
        Ok(())
    }
    pub(super) fn pending_controls(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|v| v.phase.control().is_some())
            .count()
            + self.observations.pending_controls()
    }
    pub(super) fn prepared_control(&self) -> Option<u64> {
        self.observations.prepared_control().or_else(|| {
            self.entries.iter().flatten().find_map(|v| match v.phase {
                ViewPhase::Prepared { number, .. } => Some(number),
                _ => None,
            })
        })
    }
    pub(super) fn can_acknowledge(&self, number: u64) -> bool {
        self.index(number).is_none_or(|i| {
            self.entries[i]
                .as_ref()
                .is_some_and(|v| v.ready_seen && v.phase.control().is_none())
        })
    }
    pub(super) fn retire_request(&mut self, number: u64) {
        if let Some(i) = self.index(number) {
            self.entries[i] = None;
        }
    }
    pub(super) fn check(&mut self, now: u64) -> Result<()> {
        self.observations.check(now)?;
        for view in self.entries.iter_mut().flatten() {
            if !view.ready_seen && now >= view.notice_deadline {
                return Err(RequestClientErrorV1);
            }
            if view.phase.control().is_some_and(|c| now >= c.1) {
                return Err(RequestClientErrorV1);
            }
            let expired = match &view.phase {
                ViewPhase::Delivered { age, .. } => self
                    .clock
                    .check_current_or_expired(age)
                    .map_err(|_| RequestClientErrorV1)?
                    .is_none(),
                ViewPhase::Announced | ViewPhase::Ready => now >= view.notice_deadline,
                _ => false,
            };
            if expired {
                if matches!(view.phase, ViewPhase::Announced) {
                    return Err(RequestClientErrorV1);
                }
                view.phase = ViewPhase::Retired;
            }
        }
        if self.clock.is_closed() {
            return Err(RequestClientErrorV1);
        }
        // Independent observation views have no terminal-request slot to await.
        // Their empty retirement metadata is bounded by the observation owner.
        for entry in &mut self.entries {
            if entry
                .as_ref()
                .is_some_and(|v| v.observation.is_some() && matches!(v.phase, ViewPhase::Retired))
            {
                *entry = None;
            }
        }
        Ok(())
    }
}

pub(super) fn capture(
    storage: &mut AttachmentStorageV1,
    response: &UntrustedResponseEnvelopeV1<'_>,
) -> Result<RetainedBytesV1> {
    let class = match response.record() {
        UntrustedResponseV1::ViewReady { .. }
        | UntrustedResponseV1::ViewDelivery { .. }
        | UntrustedResponseV1::ObservationUpdate { .. } => BufferClassV1::Data,
        UntrustedResponseV1::ViewUnavailable { .. }
        | UntrustedResponseV1::ObservationEnded { .. }
        | UntrustedResponseV1::ControlReceipt {
            control: ControlKindV1::ReleaseView | ControlKindV1::StopObservation,
            ..
        } => BufferClassV1::Control,
        UntrustedResponseV1::Invalidation { .. } => BufferClassV1::Invalidation,
        _ => return Err(RequestClientErrorV1),
    };
    let size = encoded_response_len_v1(response).map_err(|_| RequestClientErrorV1)?;
    storage
        .capture(class, size, |bytes| {
            encode_response_into_v1(response, bytes)
                .map(|_| ())
                .map_err(|_| StorageErrorV1::Unavailable)
        })
        .map_err(|_| RequestClientErrorV1)
}

impl State {
    // Control and data have no total order. Hold at most one newer ViewReady,
    // under the existing view's original notice deadline, until the matching
    // invalidation is observed. No snapshot, consume or callback is authorized.
    pub(super) fn next_view_candidate(&mut self) -> Result<Option<Candidate>> {
        if self.deferred_view.is_some() {
            if let Some(candidate) = self
                .protocol
                .with_next_control(|incoming| Candidate::read(incoming, &mut self.storage))
                .map_err(|_| RequestClientErrorV1)?
            {
                return candidate.map(Some);
            }
            let ended = {
                let value = self.deferred_view.as_ref().ok_or(RequestClientErrorV1)?;
                self.storage
                    .with_bytes(&value.bytes, |bytes| {
                        let response =
                            decode_canonical_response_v1(bytes, ResponseDecodeLimitsV1::default())
                                .map_err(|_| StorageErrorV1::Unavailable)?;
                        Ok(self.views.deferred_observation_ended(response.record()))
                    })
                    .map_err(|_| RequestClientErrorV1)?
            };
            if self
                .deferred_view
                .as_ref()
                .is_some_and(|v| self.views.generation.is_some_and(|g| g >= v.generation))
                || ended
            {
                let value = self.deferred_view.take().ok_or(RequestClientErrorV1)?;
                return Ok(Some(Candidate::View(value.bytes)));
            }
            return Ok(None);
        }
        let Some(candidate) = self
            .protocol
            .with_next_incoming(|incoming| Candidate::read(incoming, &mut self.storage))
            .map_err(|_| RequestClientErrorV1)?
            .transpose()?
        else {
            return Ok(None);
        };
        let Candidate::View(bytes) = candidate else {
            return Ok(Some(candidate));
        };
        let now = self
            .protocol
            .current_time()
            .map_err(|_| RequestClientErrorV1)?;
        let deferred = self
            .storage
            .with_bytes(&bytes, |encoded| {
                let response =
                    decode_canonical_response_v1(encoded, ResponseDecodeLimitsV1::default())
                        .map_err(|_| StorageErrorV1::Unavailable)?;
                self.views
                    .defer_response(response.record(), &self.requests, now)
                    .map_err(|_| StorageErrorV1::Unavailable)
            })
            .map_err(|_| RequestClientErrorV1)?;
        if let Some((generation, deadline)) = deferred {
            self.deferred_view = Some(DeferredView {
                bytes,
                generation,
                deadline,
            });
            Ok(None)
        } else {
            Ok(Some(Candidate::View(bytes)))
        }
    }

    // Before plaintext reuse, apply already observable control-lane responses.
    // Keep a fixed charged event queue so the application still sees their results.
    // Four records is a work bound, not permission to ignore further controls.
    pub(super) fn fence_view_controls(&mut self) -> Result<bool> {
        for _ in 0..4 {
            let Some(slot) = self.deferred_events.iter().position(Option::is_none) else {
                return Ok(false);
            };
            let Some(candidate) = self
                .protocol
                .with_next_control(|incoming| Candidate::read(incoming, &mut self.storage))
                .map_err(|_| RequestClientErrorV1)?
            else {
                return Ok(true);
            };
            self.check()?;
            let event = self.apply(candidate?)?;
            self.deferred_events[slot] = event;
            self.check()?;
        }
        Ok(false)
    }

    pub(super) fn apply_view(
        &mut self,
        bytes: RetainedBytesV1,
    ) -> Result<Option<PeerRequestEventV1>> {
        let now = self
            .protocol
            .current_time()
            .map_err(|_| RequestClientErrorV1)?;
        let mut retained = None;
        let delivery = self
            .storage
            .with_bytes(&bytes, |encoded| {
                let response =
                    decode_canonical_response_v1(encoded, ResponseDecodeLimitsV1::default())
                        .map_err(|_| StorageErrorV1::Unavailable)?;
                Ok(matches!(
                    response.record(),
                    UntrustedResponseV1::ViewDelivery { .. }
                ))
            })
            .map_err(|_| RequestClientErrorV1)?;
        let apply = |encoded: &[u8]| {
            let response = decode_canonical_response_v1(encoded, ResponseDecodeLimitsV1::default())
                .map_err(|_| StorageErrorV1::Unavailable)?;
            self.views
                .apply_response(response.record(), &self.requests, now, &mut retained)
                .map_err(|_| StorageErrorV1::Unavailable)
        };
        let event = if delivery {
            self.storage.with_bytes(&bytes, apply)
        } else {
            // Invalidation can retire OTHER buffers in this same table. Consume
            // its record before applying it, so no table borrow blocks erasure.
            self.storage.consume(&bytes, apply)
        }
        .map_err(|_| RequestClientErrorV1)?;
        if let Some((index, age)) = retained {
            self.views.entries[index]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .phase = ViewPhase::Delivered { age, bytes };
        }
        Ok(event)
    }
    pub(super) fn queue_view_control(
        &mut self,
        token: &[u8; 16],
        consume: bool,
        number: u64,
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1> {
        let control = if consume {
            UntrustedControlV1::ConsumeView { view_token: token }
        } else {
            UntrustedControlV1::ReleaseView { view_token: token }
        };
        self.queue_client_control(control, number, deadline)
    }
    pub(super) fn queue_client_control(
        &mut self,
        control: UntrustedControlV1<'_>,
        number: u64,
        deadline: u64,
    ) -> Result<ProtocolQueueResultV1> {
        let envelope = UntrustedControlRequestV1::new(&self.attachment, number, control)
            .map_err(|_| RequestClientErrorV1)?;
        let size = encoded_control_len_v1(&envelope).map_err(|_| RequestClientErrorV1)?;
        let encoded = match self.storage.capture(BufferClassV1::Control, size, |bytes| {
            encode_control_into_v1(&envelope, bytes)
                .map(|_| ())
                .map_err(|_| StorageErrorV1::Unavailable)
        }) {
            Ok(encoded) => encoded,
            Err(StorageErrorV1::Capacity) => return Ok(ProtocolQueueResultV1::Backpressure),
            Err(_) => return Err(RequestClientErrorV1),
        };
        self.storage
            .with_bytes(&encoded, |bytes| {
                Ok(self.protocol.queue_retained_control(bytes, deadline))
            })
            .map_err(|_| RequestClientErrorV1)?
            .map_err(|_| RequestClientErrorV1)
    }
}

impl Views {
    pub(super) fn defer_ready(
        &mut self,
        response: &UntrustedResponseV1<'_>,
        requests: &[Option<Request>],
        now: u64,
    ) -> Result<Option<(u64, u64)>> {
        let UntrustedResponseV1::ViewReady {
            request_number,
            command,
            view_token,
            projection_generation,
            view_kind,
            ..
        } = response
        else {
            return Ok(None);
        };
        if self
            .generation
            .is_none_or(|current| *projection_generation <= current)
        {
            return Ok(None);
        }
        if !requests.iter().flatten().any(|r| {
            r.number == *request_number && r.command == *command && !matches!(r.phase, Phase::Sent)
        }) {
            return Err(RequestClientErrorV1);
        }
        if matches!(
            view_kind,
            ViewKindV1::LifecycleObservation | ViewKindV1::DeliveryObservation
        ) || (requests
            .iter()
            .flatten()
            .any(|r| r.number == *request_number && matches!(r.phase, Phase::Terminal { .. }))
            && self.index(*request_number).is_none())
        {
            return Err(RequestClientErrorV1);
        }
        let i = self.reserve(*request_number, *command, view_token, now)?;
        let request = requests
            .iter()
            .flatten()
            .find(|r| r.number == *request_number)
            .ok_or(RequestClientErrorV1)?;
        self.bind_delivery_operation(*request_number, request.delivery_operation.as_deref())?;
        let view = self.entries[i].as_mut().ok_or(RequestClientErrorV1)?;
        if view.ready_seen || !matches!(view.phase, ViewPhase::Announced) {
            return Err(RequestClientErrorV1);
        }
        // Only a content-free future notice is retained; no view has been made
        // ready. Invalidation can preserve this exact future notice, never an
        // old delivered payload or pending consume.
        view.generation = Some(*projection_generation);
        Ok(Some((*projection_generation, view.notice_deadline)))
    }

    #[allow(
        clippy::too_many_lines,
        reason = "Keep the bounded closed response transitions together for review."
    )]
    pub(super) fn apply(
        &mut self,
        response: &UntrustedResponseV1<'_>,
        requests: &[Option<Request>],
        now: u64,
        retained: &mut Option<(usize, ClientViewAgeV1)>,
    ) -> Result<PeerViewEventV1> {
        Ok(match response {
            UntrustedResponseV1::ViewReady {
                request_number,
                command,
                view_token,
                view_kind,
                projection_generation,
            } => {
                if matches!(
                    view_kind,
                    ViewKindV1::LifecycleObservation | ViewKindV1::DeliveryObservation
                ) || !requests.iter().flatten().any(|r| {
                    r.number == *request_number
                        && r.command == *command
                        && !matches!(r.phase, Phase::Sent)
                }) {
                    return Err(RequestClientErrorV1);
                }
                if requests.iter().flatten().any(|r| {
                    r.number == *request_number && matches!(r.phase, Phase::Terminal { .. })
                }) && self.index(*request_number).is_none()
                {
                    return Err(RequestClientErrorV1);
                }
                let i = self.reserve(*request_number, *command, view_token, now)?;
                let request = requests
                    .iter()
                    .flatten()
                    .find(|r| r.number == *request_number)
                    .ok_or(RequestClientErrorV1)?;
                self.bind_delivery_operation(
                    *request_number,
                    request.delivery_operation.as_deref(),
                )?;
                let v = self.entries[i].as_mut().ok_or(RequestClientErrorV1)?;
                if v.ready_seen {
                    return Err(RequestClientErrorV1);
                }
                v.ready_seen = true;
                v.generation = Some(*projection_generation);
                let current = *self.generation.get_or_insert(*projection_generation);
                if *projection_generation > current {
                    return Err(RequestClientErrorV1);
                }
                if *projection_generation < current || matches!(v.phase, ViewPhase::Retired) {
                    v.phase = ViewPhase::Retired;
                    PeerViewEventV1::Unavailable {
                        request_number: v.number,
                        refusal: RefusalV1::Stale,
                    }
                } else {
                    v.phase = ViewPhase::Ready;
                    PeerViewEventV1::Ready {
                        request_number: v.number,
                        kind: *view_kind,
                    }
                }
            }
            UntrustedResponseV1::ViewDelivery {
                control_number,
                view_token,
                projection_generation,
                remaining_age_ms,
                payload,
            } => {
                let index = self.control_index(*control_number)?;
                let v = self.entries[index].as_mut().ok_or(RequestClientErrorV1)?;
                if &*v.token != *view_token
                    || v.generation != Some(*projection_generation)
                    || !v.matches_payload(payload)
                {
                    return Err(RequestClientErrorV1);
                }
                let phase = mem::replace(&mut v.phase, ViewPhase::Retired);
                match phase {
                    ViewPhase::Discarding { .. } => PeerViewEventV1::Unavailable {
                        request_number: v.number,
                        refusal: RefusalV1::Stale,
                    },
                    ViewPhase::Consuming { pending, .. } => {
                        let scope = UntrustedViewScopeV1::new(
                            *self.attachment,
                            *v.token,
                            *projection_generation,
                        )
                        .map_err(|_| RequestClientErrorV1)?;
                        let budget = UntrustedViewAgeBudgetV1::new(
                            &scope,
                            *control_number,
                            u64::from(*remaining_age_ms),
                        )
                        .map_err(|_| RequestClientErrorV1)?;
                        match self.clock.accept_consumption(pending, &budget) {
                            Ok(age) => {
                                *retained = Some((index, age));
                                PeerViewEventV1::Available {
                                    request_number: v.number,
                                    kind: payload.kind(),
                                }
                            }
                            Err(_) if !self.clock.is_closed() => PeerViewEventV1::Unavailable {
                                request_number: v.number,
                                refusal: RefusalV1::Expired,
                            },
                            Err(_) => return Err(RequestClientErrorV1),
                        }
                    }
                    _ => return Err(RequestClientErrorV1),
                }
            }
            UntrustedResponseV1::ViewUnavailable {
                control_number,
                refusal,
            } => {
                let index = self.control_index(*control_number)?;
                let v = self.entries[index].as_mut().ok_or(RequestClientErrorV1)?;
                if !matches!(
                    v.phase,
                    ViewPhase::Consuming { .. } | ViewPhase::Discarding { .. }
                ) {
                    return Err(RequestClientErrorV1);
                }
                v.phase = ViewPhase::Retired;
                PeerViewEventV1::Unavailable {
                    request_number: v.number,
                    refusal: *refusal,
                }
            }
            UntrustedResponseV1::ControlReceipt {
                control_number,
                control: ControlKindV1::ReleaseView,
                disposition,
            } => {
                let index = self.control_index(*control_number)?;
                let v = self.entries[index].as_mut().ok_or(RequestClientErrorV1)?;
                if !matches!(v.phase, ViewPhase::Releasing { .. }) {
                    return Err(RequestClientErrorV1);
                }
                v.phase = ViewPhase::Retired;
                PeerViewEventV1::Released {
                    request_number: v.number,
                    disposition: *disposition,
                }
            }
            UntrustedResponseV1::Invalidation {
                projection_generation,
                state,
                terminal,
            } => {
                if self.generation.is_some_and(|g| *projection_generation <= g)
                    || self.prepared_control().is_some()
                {
                    return Err(RequestClientErrorV1);
                }
                self.generation = Some(*projection_generation);
                self.clock.invalidate().map_err(|_| RequestClientErrorV1)?;
                for v in self.entries.iter_mut().flatten() {
                    if !v.ready_seen
                        && matches!(v.phase, ViewPhase::Announced)
                        && v.generation.is_none_or(|g| g >= *projection_generation)
                    {
                        // Terminal and Ready share the data lane, but an
                        // invalidation may arrive between them. An unclassified
                        // content-free notice keeps its original deadline; its
                        // eventual Ready generation decides current versus stale.
                        continue;
                    }
                    v.phase = match mem::replace(&mut v.phase, ViewPhase::Retired) {
                        ViewPhase::Consuming {
                            number, deadline, ..
                        }
                        | ViewPhase::Discarding { number, deadline } => {
                            ViewPhase::Discarding { number, deadline }
                        }
                        ViewPhase::Releasing { number, deadline } => {
                            ViewPhase::Releasing { number, deadline }
                        }
                        _ => ViewPhase::Retired,
                    };
                }
                // A terminal peer owner cannot retain a usable client attachment.
                if *terminal {
                    return Err(RequestClientErrorV1);
                }
                PeerViewEventV1::Invalidated {
                    generation: *projection_generation,
                    state: *state,
                    terminal: *terminal,
                }
            }
            _ => return Err(RequestClientErrorV1),
        })
    }
}

impl LinuxRequestClientV1 {
    /// Queue one consume for an announced terminal view. Tokens cannot be replaced.
    /// Backpressure preserves a prepared attempt's original start and exact number;
    /// retry this same method. Other controls wait behind that unqueued attempt.
    /// # Errors
    /// Owner/clock loss or original deadline expiry closes both storage and pipes.
    pub fn consume_view(&mut self, request_number: u64) -> Result<ViewControlResultV1> {
        self.run(|state| {
            let Some(i) = state.views.index(request_number) else {
                return Ok(ViewControlResultV1::NoView);
            };
            state.consume_view_index(i)
        })
    }
}

impl State {
    pub(super) fn consume_view_index(&mut self, i: usize) -> Result<ViewControlResultV1> {
        let state = self;
        let target = state.views.entries[i]
            .as_ref()
            .ok_or(RequestClientErrorV1)?;
        if !target.terminal_seen || !target.ready_seen {
            return Ok(ViewControlResultV1::NoView);
        }
        if matches!(target.phase, ViewPhase::Ready) {
            let installation = matches!(
                target.command,
                CommandKindV1::ObserveLifecycle | CommandKindV1::ObserveDelivery
            ) && target.observation.is_none();
            if installation && !state.views.can_install_observation() {
                return Ok(ViewControlResultV1::Backpressure);
            }
            if state.views.prepared_control().is_some()
                || state.views.pending_controls() + state.control_receipts() >= RECEIPTS
            {
                return Ok(ViewControlResultV1::Backpressure);
            }
            let number = state.next_control.ok_or(RequestClientErrorV1)?;
            let deadline = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?
                .checked_add(CONTROL_NS)
                .ok_or(RequestClientErrorV1)?;
            let scope = UntrustedViewScopeV1::new(
                *state.attachment,
                *target.token,
                target.generation.ok_or(RequestClientErrorV1)?,
            )
            .map_err(|_| RequestClientErrorV1)?;
            let pending = state
                .views
                .clock
                .begin_consume(&scope, number)
                .map_err(|_| RequestClientErrorV1)?;
            state.views.entries[i]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .phase = ViewPhase::Prepared {
                number,
                pending,
                deadline,
            };
            if installation {
                state.views.entries[i]
                    .as_mut()
                    .ok_or(RequestClientErrorV1)?
                    .consume_end_epoch = Some(state.views.observations.end_epoch);
            }
        }
        let target = state.views.entries[i]
            .as_ref()
            .ok_or(RequestClientErrorV1)?;
        let ViewPhase::Prepared {
            number, deadline, ..
        } = target.phase
        else {
            return Ok(ViewControlResultV1::NoView);
        };
        let token = Zeroizing::new(*target.token);
        if state.next_control != Some(number) {
            return Err(RequestClientErrorV1);
        }
        if state.queue_view_control(&token, true, number, deadline)?
            != ProtocolQueueResultV1::Queued
        {
            return Ok(ViewControlResultV1::Backpressure);
        }
        let target = state.views.entries[i]
            .as_mut()
            .ok_or(RequestClientErrorV1)?;
        let ViewPhase::Prepared { pending, .. } =
            mem::replace(&mut target.phase, ViewPhase::Retired)
        else {
            return Err(RequestClientErrorV1);
        };
        target.phase = ViewPhase::Consuming {
            number,
            pending,
            deadline,
        };
        state.next_control = number.checked_add(1);
        Ok(ViewControlResultV1::Queued)
    }
}

impl LinuxRequestClientV1 {
    /// Discard a ready/delivered view and queue its exact release once.
    /// An in-flight consume must settle before release or terminal acknowledgment.
    /// # Errors
    /// Loss closes. Backpressure queues nothing and preserves the current view.
    pub fn release_view(&mut self, request_number: u64) -> Result<ViewControlResultV1> {
        self.run(|state| {
            let Some(i) = state.views.index(request_number) else {
                return Ok(ViewControlResultV1::NoView);
            };
            let target = state.views.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?;
            if !target.ready_seen
                || !matches!(target.phase, ViewPhase::Ready | ViewPhase::Delivered { .. })
            {
                return Ok(ViewControlResultV1::NoView);
            }
            if state.views.prepared_control().is_some()
                || state.views.pending_controls() + state.control_receipts() >= RECEIPTS
            {
                return Ok(ViewControlResultV1::Backpressure);
            }
            let token = Zeroizing::new(*target.token);
            let number = state.next_control.ok_or(RequestClientErrorV1)?;
            let deadline = state
                .protocol
                .current_time()
                .map_err(|_| RequestClientErrorV1)?
                .checked_add(CONTROL_NS)
                .ok_or(RequestClientErrorV1)?;
            if state.queue_view_control(&token, false, number, deadline)?
                != ProtocolQueueResultV1::Queued
            {
                return Ok(ViewControlResultV1::Backpressure);
            }
            state.views.entries[i]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .phase = ViewPhase::Releasing { number, deadline };
            state.next_control = number.checked_add(1);
            Ok(ViewControlResultV1::Queued)
        })
    }

    /// Borrow a retained peer snapshot under its unchanged local age and owner.
    /// This is NOT native authorization, a renderer permit or factual verification.
    /// Caller-created copies/effects cannot be erased or undone by this owner.
    /// # Errors
    /// Lost owner refuses. Expired/discarded/unknown views return None.
    pub fn with_peer_view<R>(
        &mut self,
        request_number: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.with_view_expiry(request_number, callback, BorrowExpiry::Strict)
    }

    // The GUI stages callback returns before using them in toolkit setters.
    // Ordinary expiry drops that return and this view, preserving ACK metadata.
    // No caller policy switch is exposed; owner/clock loss and unwind stay fatal.
    #[cfg(feature = "linux-gui-peer-evidence")]
    pub(crate) fn with_expiring_peer_view<R>(
        &mut self,
        request_number: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.with_view_expiry(request_number, callback, BorrowExpiry::RetireResult)
    }

    fn with_view_expiry<R>(
        &mut self,
        request_number: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
        expiry: BorrowExpiry,
    ) -> Result<Option<R>> {
        self.run(|state| {
            if !state.fence_view_controls()? {
                return Ok(None);
            }
            let Some(i) = state.views.index(request_number) else {
                return Ok(None);
            };
            let target = state.views.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?;
            let ViewPhase::Delivered { age, bytes } = &target.phase else {
                return Ok(None);
            };
            if !expiry.current(&mut state.views.clock, age)? {
                return expiry.unavailable(&mut state.views, i);
            }
            let result = state
                .storage
                .with_bytes(bytes, |encoded| {
                    let envelope =
                        decode_canonical_response_v1(encoded, ResponseDecodeLimitsV1::default())
                            .map_err(|_| StorageErrorV1::Unavailable)?;
                    let UntrustedResponseV1::ViewDelivery { payload, .. } = envelope.record()
                    else {
                        return Err(StorageErrorV1::Unavailable);
                    };
                    if !expiry
                        .current(&mut state.views.clock, age)
                        .map_err(|_| StorageErrorV1::Unavailable)?
                    {
                        return Ok(None);
                    }
                    Ok(Some(callback(payload)))
                })
                .map_err(|_| RequestClientErrorV1)?;
            if !expiry.current(&mut state.views.clock, age)? || result.is_none() {
                return expiry.unavailable(&mut state.views, i);
            }
            if !state.fence_view_controls()?
                || !matches!(
                    state.views.entries[i]
                        .as_ref()
                        .ok_or(RequestClientErrorV1)?
                        .phase,
                    ViewPhase::Delivered { .. }
                )
            {
                return expiry.unavailable(&mut state.views, i);
            }
            Ok(result)
        })
    }

    /// Clear every local view on navigation or local lifecycle notification.
    /// No core generation or native observation is manufactured. Requests survive.
    /// # Errors
    /// Loss or a prepared-but-unqueued consume closes; no timer origin is reset.
    pub fn discard_peer_views(&mut self) -> Result<()> {
        self.run(|state| {
            if state.views.prepared_control().is_some() {
                return Err(RequestClientErrorV1);
            }
            state
                .views
                .clock
                .invalidate()
                .map_err(|_| RequestClientErrorV1)?;
            for v in state.views.entries.iter_mut().flatten() {
                v.phase = match mem::replace(&mut v.phase, ViewPhase::Retired) {
                    ViewPhase::Consuming {
                        number, deadline, ..
                    }
                    | ViewPhase::Discarding { number, deadline } => {
                        ViewPhase::Discarding { number, deadline }
                    }
                    ViewPhase::Releasing { number, deadline } => {
                        ViewPhase::Releasing { number, deadline }
                    }
                    _ => ViewPhase::Retired,
                };
            }
            Ok(())
        })
    }
}

#[cfg(test)]
#[path = "client_view_tests.rs"]
mod tests;

#[cfg(test)]
mod invariants {
    use super::super::tests::{ATTACHMENT, fixture, next_event, send_response};
    use super::*;
    use crate::{LinuxProtocolOwnerV1, StoragePoolV1};
    use contract::response::ProfileEntriesV1;
    use std::{cell::Cell, rc::Rc, thread, time::Duration, vec::Vec};

    const TOKEN: [u8; 16] = [0x73; 16];

    // Private state fixture only; this does not issue a core resource or request.
    fn ready() -> (StoragePoolV1, LinuxProtocolOwnerV1, LinuxRequestClientV1) {
        let (pool, peer, mut client) = fixture(true);
        let state = client.state.as_mut().unwrap();
        let now = state.protocol.current_time().unwrap();
        let i = state
            .views
            .reserve(1, CommandKindV1::ListProfiles, &TOKEN, now)
            .unwrap();
        let v = state.views.entries[i].as_mut().unwrap();
        v.terminal_seen = true;
        v.ready_seen = true;
        v.generation = Some(1);
        v.phase = ViewPhase::Ready;
        state.views.generation = Some(1);
        (pool, peer, client)
    }
    fn delivery(budget: u16) -> UntrustedResponseEnvelopeV1<'static> {
        UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewDelivery {
                control_number: 1,
                view_token: &TOKEN,
                projection_generation: 1,
                remaining_age_ms: budget,
                payload: UntrustedViewV1::ProfileList {
                    entries: ProfileEntriesV1::new(&[]).unwrap(),
                },
            },
        )
        .unwrap()
    }
    fn delivered(budget: u16) -> (StoragePoolV1, LinuxProtocolOwnerV1, LinuxRequestClientV1) {
        let (pool, mut peer, mut client) = ready();
        assert_eq!(client.consume_view(1).unwrap(), ViewControlResultV1::Queued);
        send_response(&mut peer, &mut client, &delivery(budget));
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Available { .. })
        ));
        (pool, peer, client)
    }

    #[test]
    fn prepared_backpressure_keeps_exact_control_and_original_age() {
        let (_pool, mut peer, mut client) = ready();
        let mut held = Vec::new();
        for _ in 0..3 {
            held.push(
                client
                    .state
                    .as_mut()
                    .unwrap()
                    .storage
                    .copy_from(BufferClassV1::Control, &[0x31; 1536])
                    .unwrap(),
            );
        }
        assert_eq!(
            client.consume_view(1).unwrap(),
            ViewControlResultV1::Backpressure
        );
        let before = client.state.as_ref().unwrap().views.entries[0]
            .as_ref()
            .unwrap()
            .phase
            .control()
            .unwrap();
        assert_eq!(client.state.as_ref().unwrap().next_control, Some(1));
        thread::sleep(Duration::from_millis(20));
        assert_eq!(
            client.consume_view(1).unwrap(),
            ViewControlResultV1::Backpressure
        );
        assert_eq!(
            client.state.as_ref().unwrap().views.entries[0]
                .as_ref()
                .unwrap()
                .phase
                .control(),
            Some(before)
        );
        drop(held);
        assert_eq!(client.consume_view(1).unwrap(), ViewControlResultV1::Queued);
        assert_eq!(
            client.state.as_ref().unwrap().views.entries[0]
                .as_ref()
                .unwrap()
                .phase
                .control(),
            Some(before)
        );
        send_response(&mut peer, &mut client, &delivery(1));
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
                refusal: RefusalV1::Expired,
                ..
            })
        ));
        assert!(
            client
                .with_peer_view(1, |_| panic!("expired view callback"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn expired_snapshot_erases_payload_but_keeps_retirement_metadata() {
        let (pool, _peer, mut client) = delivered(100);
        let used = pool.test_usage().0;
        thread::sleep(Duration::from_millis(120));
        assert!(
            client
                .with_peer_view(1, |_| panic!("expired callback"))
                .unwrap()
                .is_none()
        );
        assert!(pool.test_usage().0 < used);
        assert!(client.state.as_ref().unwrap().views.can_acknowledge(1));
        assert!(client.state.as_ref().unwrap().views.entries[0].is_some());
        drop(client);
        assert_eq!(pool.test_usage(), (0, 0));
    }

    struct Returned(Rc<Cell<usize>>);
    impl Drop for Returned {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }

    #[test]
    fn callback_crossing_original_view_deadline_drops_return_and_whole_owner() {
        let (pool, _peer, mut client) = delivered(100);
        let dropped = Rc::new(Cell::new(0));
        assert!(
            client
                .with_peer_view(1, |_| {
                    thread::sleep(Duration::from_millis(120));
                    Returned(Rc::clone(&dropped))
                })
                .is_err()
        );
        assert_eq!(dropped.get(), 1);
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn observed_clock_loss_cannot_be_misclassified_as_expired_snapshot() {
        let (pool, _peer, mut client) = delivered(5000);
        client.state.as_mut().unwrap().views.clock.close();
        assert!(
            client
                .with_peer_view(1, |_| panic!("closed clock callback"))
                .is_err()
        );
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[cfg(feature = "linux-gui-peer-evidence")]
    #[test]
    fn gui_expiry_drops_callback_return_and_preserves_only_retirement_metadata() {
        let (pool, _peer, mut client) = delivered(100);
        let used = pool.test_usage().0;
        let dropped = Rc::new(Cell::new(0));
        let control = client.state.as_ref().unwrap().next_control;
        let result = client
            .with_expiring_peer_view(1, |_| {
                thread::sleep(Duration::from_millis(120));
                Returned(Rc::clone(&dropped))
            })
            .unwrap();
        assert!(result.is_none());
        assert_eq!(dropped.get(), 1);
        assert!(!client.is_closed());
        let state = client.state.as_ref().unwrap();
        assert_eq!(state.next_control, control);
        assert!(state.views.can_acknowledge(1));
        assert!(matches!(
            state.views.entries[0].as_ref().unwrap().phase,
            ViewPhase::Retired
        ));
        assert!(pool.test_usage().0 < used);
        assert!(
            client
                .with_expiring_peer_view(1, |_| panic!("expired GUI view reused"))
                .unwrap()
                .is_none()
        );
        drop(client);
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[cfg(feature = "linux-gui-peer-evidence")]
    #[test]
    fn gui_expiry_mode_never_hides_owner_clock_or_binding_loss() {
        for fault in 0..3 {
            let (mut pool, _peer, mut client) = delivered(5000);
            match fault {
                0 => client.state.as_mut().unwrap().views.clock.close(),
                1 => client
                    .state
                    .as_mut()
                    .unwrap()
                    .views
                    .clock
                    .invalidate()
                    .unwrap(),
                _ => pool.close(),
            }
            assert!(
                client
                    .with_expiring_peer_view(1, |_| panic!("lost GUI view used"))
                    .is_err()
            );
            assert!(client.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }

    #[cfg(feature = "linux-gui-peer-evidence")]
    #[test]
    fn gui_callback_owner_loss_and_unwind_still_close_the_whole_owner() {
        let (mut pool, _peer, mut client) = delivered(5000);
        let dropped = Rc::new(Cell::new(0));
        assert!(
            client
                .with_expiring_peer_view(1, |_| {
                    pool.close();
                    Returned(Rc::clone(&dropped))
                })
                .is_err()
        );
        assert_eq!(dropped.get(), 1);
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));

        let (pool, _peer, mut client) = delivered(5000);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = client.with_expiring_peer_view(1, |_| panic!("fixed GUI callback unwind"));
            }))
            .is_err()
        );
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn bounded_deferred_events_prevent_callback_until_application_drains_them() {
        let (_pool, mut peer, mut client) = delivered(5000);
        let event = PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
            generation: 1,
            state: LifecycleStateV1::Locked,
            terminal: false,
        });
        client
            .state
            .as_mut()
            .unwrap()
            .deferred_events
            .fill(Some(event));
        assert!(
            client
                .with_peer_view(1, |_| panic!("undrained callback"))
                .unwrap()
                .is_none()
        );
        for _ in 0..4 {
            assert_eq!(next_event(&mut peer, &mut client), event);
        }
        assert_eq!(client.with_peer_view(1, |_| 1).unwrap(), Some(1));
    }

    #[test]
    fn original_notice_deadline_does_not_restart_on_terminal_or_checks() {
        let (_pool, _peer, mut client) = ready();
        let state = client.state.as_mut().unwrap();
        let original = state.views.entries[0].as_ref().unwrap().notice_deadline;
        let now = state.protocol.current_time().unwrap();
        state
            .views
            .terminal(1, CommandKindV1::ListProfiles, Some(&TOKEN), now)
            .unwrap();
        state.views.check(now).unwrap();
        assert_eq!(
            state.views.entries[0].as_ref().unwrap().notice_deadline,
            original
        );
        state.views.entries[0].as_mut().unwrap().phase = ViewPhase::Announced;
        assert!(state.views.check(original).is_err());
        state.views.entries[0].as_mut().unwrap().ready_seen = false;
        state.views.entries[0].as_mut().unwrap().phase = ViewPhase::Retired;
        assert!(state.views.check(original).is_err());
    }

    #[test]
    fn discarded_missing_ready_still_expires_and_drops_entire_owner() {
        let (pool, _peer, mut client) = ready();
        let view = client.state.as_mut().unwrap().views.entries[0]
            .as_mut()
            .unwrap();
        view.ready_seen = false;
        view.phase = ViewPhase::Announced;
        let deadline = view.notice_deadline;
        client.discard_peer_views().unwrap();
        let view = client.state.as_mut().unwrap().views.entries[0]
            .as_mut()
            .unwrap();
        assert!(matches!(view.phase, ViewPhase::Retired));
        assert_eq!(view.notice_deadline, deadline);
        view.notice_deadline = 0; // Private expiry injection, not actual OS suspend.
        assert!(client.counts().is_err());
        assert!(client.is_closed());
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    fn three_consume_controls_backpressure_fourth_without_number_consumption() {
        let (_pool, mut peer, mut client) = ready();
        for number in 2..=4 {
            let state = client.state.as_mut().unwrap();
            let now = state.protocol.current_time().unwrap();
            let i = state
                .views
                .reserve(
                    number,
                    CommandKindV1::ListProfiles,
                    &[u8::try_from(number).unwrap(); 16],
                    now,
                )
                .unwrap();
            let view = state.views.entries[i].as_mut().unwrap();
            view.ready_seen = true;
            view.terminal_seen = true;
            view.generation = Some(1);
            view.phase = ViewPhase::Ready;
        }
        for number in 1..=3 {
            assert_eq!(
                client.consume_view(number).unwrap(),
                ViewControlResultV1::Queued
            );
        }
        assert_eq!(
            client.consume_view(4).unwrap(),
            ViewControlResultV1::Backpressure
        );
        assert_eq!(client.state.as_ref().unwrap().next_control, Some(4));
        let response = UntrustedResponseEnvelopeV1::new(
            &ATTACHMENT,
            UntrustedResponseV1::ViewUnavailable {
                control_number: 1,
                refusal: RefusalV1::Unavailable,
            },
        )
        .unwrap();
        send_response(&mut peer, &mut client, &response);
        assert!(matches!(
            next_event(&mut peer, &mut client),
            PeerRequestEventV1::View(PeerViewEventV1::Unavailable {
                request_number: 1,
                ..
            })
        ));
        assert_eq!(client.consume_view(4).unwrap(), ViewControlResultV1::Queued);
        assert_eq!(client.state.as_ref().unwrap().next_control, Some(5));
    }

    #[test]
    fn exact_delivery_scope_kind_and_queued_attempt_required_before_callback() {
        for case in 0..4 {
            let (pool, mut peer, mut client) = ready();
            if case != 0 {
                assert_eq!(client.consume_view(1).unwrap(), ViewControlResultV1::Queued);
            }
            let payload = if case == 1 {
                UntrustedViewV1::Lifecycle {
                    state: LifecycleStateV1::Unlocked,
                }
            } else {
                UntrustedViewV1::ProfileList {
                    entries: ProfileEntriesV1::new(&[]).unwrap(),
                }
            };
            let response = UntrustedResponseEnvelopeV1::new(
                &ATTACHMENT,
                UntrustedResponseV1::ViewDelivery {
                    control_number: if case == 2 { 2 } else { 1 },
                    view_token: &TOKEN,
                    projection_generation: if case == 3 { 2 } else { 1 },
                    remaining_age_ms: 5000,
                    payload,
                },
            )
            .unwrap();
            send_response(&mut peer, &mut client, &response);
            for _ in 0..1024 {
                peer.poll_once().unwrap();
                match client.with_next_event(|_| panic!("uncorrelated delivery event")) {
                    Err(_) => break,
                    Ok(None) => thread::yield_now(),
                    Ok(Some(())) => unreachable!(),
                }
            }
            assert!(client.is_closed());
            assert_eq!(pool.test_usage(), (0, 0));
        }
    }
}
