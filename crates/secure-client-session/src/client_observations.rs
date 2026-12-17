//! Bounded observation correlation. Every state is an unverified peer claim.
use super::{
    CONTROL_NS, CommandKindV1, ControlDispositionV1, ControlKindV1, LinuxRequestClientV1,
    PeerRequestEventV1, ProtocolQueueResultV1, RECEIPTS, RefusalV1, Request, RequestClientErrorV1,
    Result, StorageErrorV1, UntrustedControlV1, UntrustedResponseV1, Zeroizing, fmt, mem,
    views::{PeerViewEventV1, View, ViewControlResultV1, ViewPhase, Views},
};
use age::ClientViewAgeV1;
use contract::{
    decode_canonical_response_v1,
    response::{
        DeliveryStateV1, LifecycleStateV1, ObservationEndReasonV1, ResponseDecodeLimitsV1,
        UntrustedViewV1, ViewKindV1,
    },
};

const OBSERVATIONS: usize = 2;

/// Content-free correlated observation claims, never native state authority.
#[allow(missing_docs)]
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum PeerObservationEventV1 {
    Installed {
        installation_request_number: u64,
        state: LifecycleStateV1,
    },
    DeliveryInstalled {
        installation_request_number: u64,
        delivery: DeliveryStateV1,
    },
    Ready {
        installation_request_number: u64,
        sequence: u64,
    },
    Available {
        installation_request_number: u64,
        sequence: u64,
    },
    Unavailable {
        installation_request_number: u64,
        sequence: u64,
        refusal: RefusalV1,
    },
    Ended {
        installation_request_number: u64,
        sequence: u64,
        reason: ObservationEndReasonV1,
    },
    StopReceipt {
        installation_request_number: u64,
        disposition: ControlDispositionV1,
    },
}
impl fmt::Debug for PeerObservationEventV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerObservationEventV1([redacted])")
    }
}

struct Stop {
    number: u64,
    deadline: u64,
    queued: bool,
}
struct Observation {
    installation: u64,
    delivery_operation: Option<Zeroizing<[u8; 16]>>,
    token: Zeroizing<[u8; 16]>,
    sequence: u64,
    stop_deadline: Option<u64>,
    stop: Option<Stop>,
}
struct EarlyEnd {
    token: Zeroizing<[u8; 16]>,
    sequence: u64,
    reason: ObservationEndReasonV1,
    deadline: u64,
    end_epoch: u64,
}
struct Tombstone {
    installation: u64,
    kind: ViewKindV1,
    token: Zeroizing<[u8; 16]>,
    sequence: Option<u64>,
    observed_sequence: u64,
    deadline: u64,
    end_epoch: u64,
}
impl Observation {
    fn kind(&self) -> ViewKindV1 {
        if self.delivery_operation.is_some() {
            ViewKindV1::DeliveryObservation
        } else {
            ViewKindV1::LifecycleObservation
        }
    }
}
#[derive(Clone, Copy)]
enum InitialState {
    Lifecycle(LifecycleStateV1),
    Delivery(DeliveryStateV1),
}
struct StopReceipt {
    installation: u64,
    number: u64,
    deadline: u64,
}
pub(super) struct Observations {
    entries: [Option<Observation>; OBSERVATIONS],
    early: [Option<EarlyEnd>; OBSERVATIONS],
    ended: [Option<Tombstone>; OBSERVATIONS],
    stop_receipts: [Option<StopReceipt>; RECEIPTS],
    pub(super) end_epoch: u64,
}
impl Observations {
    pub(super) fn new() -> Self {
        Self {
            entries: core::array::from_fn(|_| None),
            early: core::array::from_fn(|_| None),
            ended: core::array::from_fn(|_| None),
            stop_receipts: core::array::from_fn(|_| None),
            end_epoch: 0,
        }
    }
    fn index(&self, installation: u64) -> Option<usize> {
        self.entries
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| v.installation == installation))
    }
    fn token_index(&self, token: &[u8; 16]) -> Option<usize> {
        self.entries
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| &*v.token == token))
    }
    pub(super) fn pending_controls(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|v| v.stop.is_some())
            .count()
            + self.stop_receipts.iter().flatten().count()
    }
    pub(super) fn prepared_control(&self) -> Option<u64> {
        self.entries
            .iter()
            .flatten()
            .find_map(|v| v.stop.as_ref().filter(|s| !s.queued).map(|s| s.number))
    }
    pub(super) fn retained_deadline(&self) -> Option<u64> {
        self.entries
            .iter()
            .flatten()
            .filter_map(|v| v.stop_deadline)
            .chain(self.early.iter().flatten().map(|v| v.deadline))
            .chain(self.stop_receipts.iter().flatten().map(|v| v.deadline))
            .min()
    }
    pub(super) fn check_ages(&self, now: u64) -> Result<()> {
        if self
            .retained_deadline()
            .is_some_and(|deadline| now >= deadline)
        {
            return Err(RequestClientErrorV1);
        }
        Ok(())
    }
    pub(super) fn check(&mut self, now: u64) -> Result<()> {
        self.check_ages(now)?;
        for entry in &mut self.ended {
            if entry.as_ref().is_some_and(|v| now >= v.deadline) {
                *entry = None;
            }
        }
        Ok(())
    }
    fn advance_end_epoch(&mut self) -> Result<u64> {
        self.end_epoch = self.end_epoch.checked_add(1).ok_or(RequestClientErrorV1)?;
        Ok(self.end_epoch)
    }
    fn tombstone(
        &mut self,
        value: Observation,
        sequence: Option<u64>,
        end_epoch: u64,
        now: u64,
    ) -> Result<()> {
        let slot = self
            .ended
            .iter_mut()
            .find(|v| v.is_none())
            .ok_or(RequestClientErrorV1)?;
        let deadline = now.checked_add(CONTROL_NS).ok_or(RequestClientErrorV1)?;
        let deadline = value
            .stop_deadline
            .map_or(deadline, |original| original.min(deadline));
        *slot = Some(Tombstone {
            installation: value.installation,
            kind: value.kind(),
            token: value.token,
            sequence,
            observed_sequence: value.sequence,
            deadline,
            end_epoch,
        });
        Ok(())
    }
}

impl Views {
    fn pending_installs(&self) -> impl Iterator<Item = &View> {
        self.entries.iter().flatten().filter(|v| {
            matches!(
                v.command,
                CommandKindV1::ObserveLifecycle | CommandKindV1::ObserveDelivery
            ) && v.observation.is_none()
                && matches!(
                    v.phase,
                    ViewPhase::Prepared { .. }
                        | ViewPhase::Consuming { .. }
                        | ViewPhase::Discarding { .. }
                )
        })
    }
    pub(super) fn can_install_observation(&self) -> bool {
        self.observations.entries.iter().flatten().count()
            + self.pending_installs().count()
            + self
                .observations
                .ended
                .iter()
                .flatten()
                .filter(|v| v.sequence.is_none())
                .count()
            < OBSERVATIONS
    }
    fn observation_view(&self, installation: u64) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, v)| {
                v.as_ref()
                    .filter(|v| v.number == installation)
                    .and_then(|v| v.observation.map(|sequence| (i, sequence)))
            })
            .max_by_key(|(_, sequence)| *sequence)
            .map(|(i, _)| i)
    }
    fn clear_observation_views(&mut self, installation: u64) {
        self.clear_observation_views_except(installation, None);
    }
    fn clear_observation_views_except(&mut self, installation: u64, keep: Option<usize>) {
        for (i, entry) in self.entries.iter_mut().enumerate() {
            if keep == Some(i) {
                continue;
            }
            let Some(view) = entry else {
                continue;
            };
            if view.number != installation {
                continue;
            }
            view.phase = match mem::replace(&mut view.phase, ViewPhase::Retired) {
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
            if view.observation.is_some() && matches!(view.phase, ViewPhase::Retired) {
                *entry = None;
            }
        }
    }
    // Every lifecycle notification invalidates older snapshots, including an
    // unchanged state. Preserve only bounded in-flight correlation, not bytes.
    fn observation_invalidation(&mut self, keep: Option<usize>) -> Result<()> {
        if self
            .entries
            .iter()
            .flatten()
            .any(|v| matches!(v.phase, ViewPhase::Prepared { .. }))
        {
            return Err(RequestClientErrorV1);
        }
        self.clock.invalidate().map_err(|_| RequestClientErrorV1)?;
        for (i, entry) in self.entries.iter_mut().enumerate() {
            if keep == Some(i) {
                continue;
            }
            let Some(view) = entry else {
                continue;
            };
            view.phase = match mem::replace(&mut view.phase, ViewPhase::Retired) {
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
            if view.observation.is_some() && matches!(view.phase, ViewPhase::Retired) {
                *entry = None;
            }
        }
        Ok(())
    }
    fn update_owner(
        &mut self,
        token: &[u8; 16],
        sequence: u64,
        kind: ViewKindV1,
    ) -> Result<Option<usize>> {
        if !matches!(
            kind,
            ViewKindV1::LifecycleObservation | ViewKindV1::DeliveryObservation
        ) || sequence == u64::MAX
        {
            return Err(RequestClientErrorV1);
        }
        if let Some(ended) = self
            .observations
            .ended
            .iter_mut()
            .flatten()
            .find(|v| &*v.token == token)
        {
            return if ended.kind == kind && ended.sequence.is_none_or(|end| sequence < end) {
                ended.observed_sequence = ended.observed_sequence.max(sequence);
                Ok(None)
            } else {
                Err(RequestClientErrorV1)
            };
        }
        let i = self
            .observations
            .token_index(token)
            .ok_or(RequestClientErrorV1)?;
        let owner = self.observations.entries[i]
            .as_ref()
            .ok_or(RequestClientErrorV1)?;
        if owner.kind() != kind || sequence <= owner.sequence {
            return Err(RequestClientErrorV1);
        }
        Ok(Some(i))
    }
    fn reserve_update(
        &mut self,
        installation: u64,
        sequence: u64,
        token: &[u8; 16],
        generation: u64,
        now: u64,
    ) -> Result<usize> {
        if let Some(i) = self.entries.iter().position(|v| {
            v.as_ref()
                .is_some_and(|v| v.number == installation && v.observation == Some(sequence))
        }) {
            let v = self.entries[i].as_ref().ok_or(RequestClientErrorV1)?;
            if &*v.token != token || v.generation != Some(generation) || v.ready_seen {
                return Err(RequestClientErrorV1);
            }
            return Ok(i);
        }
        if self.entries.iter().flatten().any(|v| &*v.token == token) {
            return Err(RequestClientErrorV1);
        }
        let i = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(RequestClientErrorV1)?;
        let owner = self
            .observations
            .index(installation)
            .ok_or(RequestClientErrorV1)?;
        let operation = self.observations.entries[owner]
            .as_ref()
            .ok_or(RequestClientErrorV1)?
            .delivery_operation
            .clone();
        self.entries[i] = Some(View {
            number: installation,
            command: if operation.is_some() {
                CommandKindV1::ObserveDelivery
            } else {
                CommandKindV1::ObserveLifecycle
            },
            delivery_operation: operation,
            token: Zeroizing::new(*token),
            generation: Some(generation),
            ready_seen: false,
            terminal_seen: true,
            observation: Some(sequence),
            consume_end_epoch: None,
            notice_deadline: now.checked_add(CONTROL_NS).ok_or(RequestClientErrorV1)?,
            phase: ViewPhase::Announced,
        });
        Ok(i)
    }
    pub(super) fn deferred_observation_ended(&self, record: &UntrustedResponseV1<'_>) -> bool {
        matches!(record, UntrustedResponseV1::ObservationUpdate { subscription_token, .. }
            if self.observations.ended.iter().flatten().any(|v| &*v.token == *subscription_token))
    }
    pub(super) fn defer_response(
        &mut self,
        record: &UntrustedResponseV1<'_>,
        requests: &[Option<Request>],
        now: u64,
    ) -> Result<Option<(u64, u64)>> {
        let UntrustedResponseV1::ObservationUpdate {
            subscription_token,
            sequence,
            view_token,
            view_kind,
            projection_generation,
        } = record
        else {
            return self.defer_ready(record, requests, now);
        };
        let Some(owner) = self.update_owner(subscription_token, *sequence, *view_kind)? else {
            return Ok(None);
        };
        if self.generation.is_none_or(|g| *projection_generation <= g)
            || self.observations.entries[owner]
                .as_ref()
                .ok_or(RequestClientErrorV1)?
                .stop_deadline
                .is_some()
        {
            return Ok(None);
        }
        let installation = self.observations.entries[owner]
            .as_ref()
            .ok_or(RequestClientErrorV1)?
            .installation;
        let i = self.reserve_update(
            installation,
            *sequence,
            view_token,
            *projection_generation,
            now,
        )?;
        let deadline = self.entries[i]
            .as_ref()
            .ok_or(RequestClientErrorV1)?
            .notice_deadline;
        Ok(Some((*projection_generation, deadline)))
    }
    fn apply_update(
        &mut self,
        record: &UntrustedResponseV1<'_>,
        now: u64,
    ) -> Result<Option<PeerRequestEventV1>> {
        let UntrustedResponseV1::ObservationUpdate {
            subscription_token,
            sequence,
            view_token,
            view_kind,
            projection_generation,
        } = record
        else {
            return Err(RequestClientErrorV1);
        };
        let Some(owner) = self.update_owner(subscription_token, *sequence, *view_kind)? else {
            return Ok(None);
        };
        let active = self.observations.entries[owner]
            .as_mut()
            .ok_or(RequestClientErrorV1)?;
        let installation = active.installation;
        active.sequence = *sequence;
        if active.stop_deadline.is_some() {
            self.clear_observation_views(installation);
            return Ok(None);
        }
        let current = *self.generation.get_or_insert(*projection_generation);
        if *projection_generation > current {
            return Err(RequestClientErrorV1);
        }
        if *projection_generation < current {
            self.clear_observation_views(installation);
            return Ok(Some(PeerRequestEventV1::Observation(
                PeerObservationEventV1::Unavailable {
                    installation_request_number: installation,
                    sequence: *sequence,
                    refusal: RefusalV1::Stale,
                },
            )));
        }
        if self.entries.iter().flatten().any(|v| {
            &*v.token == *view_token
                && !(v.number == installation && v.observation == Some(*sequence) && !v.ready_seen)
        }) {
            return Err(RequestClientErrorV1);
        }
        let reserved = self.entries.iter().position(|v| {
            v.as_ref()
                .is_some_and(|v| v.number == installation && v.observation == Some(*sequence))
        });
        if *view_kind == ViewKindV1::LifecycleObservation {
            self.observation_invalidation(reserved)?;
        } else {
            // Delivery coalesces its own stream; it is not a lifecycle invalidation
            // and cannot renew or invalidate unrelated snapshots/consume clocks.
            if self
                .entries
                .iter()
                .flatten()
                .any(|v| v.number == installation && matches!(v.phase, ViewPhase::Prepared { .. }))
            {
                return Err(RequestClientErrorV1);
            }
            self.clear_observation_views_except(installation, reserved);
        }
        let i = self.reserve_update(
            installation,
            *sequence,
            view_token,
            *projection_generation,
            now,
        )?;
        let v = self.entries[i].as_mut().ok_or(RequestClientErrorV1)?;
        v.ready_seen = true;
        v.phase = ViewPhase::Ready;
        Ok(Some(PeerRequestEventV1::Observation(
            PeerObservationEventV1::Ready {
                installation_request_number: installation,
                sequence: *sequence,
            },
        )))
    }
    fn apply_end(
        &mut self,
        token: &[u8; 16],
        sequence: u64,
        reason: ObservationEndReasonV1,
        now: u64,
    ) -> Result<Option<PeerRequestEventV1>> {
        if sequence <= 1
            || (reason == ObservationEndReasonV1::SequenceExhausted && sequence != u64::MAX)
        {
            return Err(RequestClientErrorV1);
        }
        if let Some(i) = self
            .observations
            .ended
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| &*v.token == token))
        {
            let retired = self.observations.ended[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?;
            if retired.sequence.is_some() || sequence <= retired.observed_sequence {
                return Err(RequestClientErrorV1);
            }
            let end_epoch = self.observations.advance_end_epoch()?;
            let target = self.observations.ended[i]
                .as_mut()
                .ok_or(RequestClientErrorV1)?;
            target.sequence = Some(sequence);
            target.end_epoch = end_epoch;
            return Ok(Some(PeerRequestEventV1::Observation(
                PeerObservationEventV1::Ended {
                    installation_request_number: target.installation,
                    sequence,
                    reason,
                },
            )));
        }
        if self
            .observations
            .early
            .iter()
            .flatten()
            .any(|v| &*v.token == token)
        {
            return Err(RequestClientErrorV1);
        }
        if let Some(i) = self.observations.token_index(token) {
            let mut owner = self.observations.entries[i]
                .take()
                .ok_or(RequestClientErrorV1)?;
            if sequence <= owner.sequence {
                return Err(RequestClientErrorV1);
            }
            let installation = owner.installation;
            // Only the matching Stopped end settles a queued stop directly.
            // Other reasons can precede an independently queued refusal on the
            // control lane, whose correlation cannot be reclaimed by a data barrier.
            if reason != ObservationEndReasonV1::Stopped
                && let Some(stop) = owner.stop.take().filter(|s| s.queued)
            {
                let slot = self
                    .observations
                    .stop_receipts
                    .iter_mut()
                    .find(|v| v.is_none())
                    .ok_or(RequestClientErrorV1)?;
                *slot = Some(StopReceipt {
                    installation,
                    number: stop.number,
                    deadline: stop.deadline,
                });
            }
            self.clear_observation_views(installation);
            let end_epoch = self.observations.advance_end_epoch()?;
            self.observations
                .tombstone(owner, Some(sequence), end_epoch, now)?;
            return Ok(Some(PeerRequestEventV1::Observation(
                PeerObservationEventV1::Ended {
                    installation_request_number: installation,
                    sequence,
                    reason,
                },
            )));
        }
        self.quarantine_early_end(token, sequence, reason)?;
        Ok(None)
    }
    fn quarantine_early_end(
        &mut self,
        token: &[u8; 16],
        sequence: u64,
        reason: ObservationEndReasonV1,
    ) -> Result<()> {
        // No arbitrary unknown-token queue: only an actual sent install consume
        // can justify an end overtaking its data-lane delivery.
        let pending = self
            .pending_installs()
            .filter(|v| {
                matches!(
                    v.phase,
                    ViewPhase::Consuming { .. } | ViewPhase::Discarding { .. }
                )
            })
            .count();
        if self.observations.early.iter().flatten().count() >= pending {
            return Err(RequestClientErrorV1);
        }
        let deadline = self
            .pending_installs()
            .filter(|v| {
                matches!(
                    v.phase,
                    ViewPhase::Consuming { .. } | ViewPhase::Discarding { .. }
                )
            })
            .filter_map(|v| v.phase.control().map(|v| v.1))
            .min()
            .ok_or(RequestClientErrorV1)?;
        let end_epoch = self.observations.advance_end_epoch()?;
        let slot = self
            .observations
            .early
            .iter_mut()
            .find(|v| v.is_none())
            .ok_or(RequestClientErrorV1)?;
        *slot = Some(EarlyEnd {
            token: Zeroizing::new(*token),
            sequence,
            reason,
            deadline,
            end_epoch,
        });
        Ok(())
    }
    fn install(
        &mut self,
        index: usize,
        token: &[u8; 16],
        state: InitialState,
        now: u64,
        retained: &mut Option<(usize, ClientViewAgeV1)>,
    ) -> Result<Option<PeerRequestEventV1>> {
        let installation = self.entries[index]
            .as_ref()
            .ok_or(RequestClientErrorV1)?
            .number;
        if matches!(
            state,
            InitialState::Lifecycle(LifecycleStateV1::Unavailable | LifecycleStateV1::Fenced)
        ) || self.observations.token_index(token).is_some()
            || self.observations.index(installation).is_some()
            || self
                .observations
                .ended
                .iter()
                .flatten()
                .any(|v| &*v.token == token)
        {
            return Err(RequestClientErrorV1);
        }
        let consume_epoch = self.entries[index]
            .as_ref()
            .ok_or(RequestClientErrorV1)?
            .consume_end_epoch
            .ok_or(RequestClientErrorV1)?;
        // End -> subsequently begun ConsumeView -> validated installation
        // delivery is a FIFO Data-lane barrier. It cannot retire independent
        // control correlation or a missing-target record whose real end is not
        // yet known. Check token collisions above, before reclaiming anything.
        for entry in &mut self.observations.ended {
            if entry
                .as_ref()
                .is_some_and(|v| v.sequence.is_some() && v.end_epoch <= consume_epoch)
            {
                *entry = None;
            }
        }
        let owner = Observation {
            installation,
            delivery_operation: self.entries[index]
                .as_ref()
                .ok_or(RequestClientErrorV1)?
                .delivery_operation
                .clone(),
            token: Zeroizing::new(*token),
            sequence: 1,
            stop_deadline: None,
            stop: None,
        };
        if let Some(i) = self
            .observations
            .early
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| &*v.token == token))
        {
            let end = self.observations.early[i]
                .take()
                .ok_or(RequestClientErrorV1)?;
            *retained = None;
            self.entries[index]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .phase = ViewPhase::Retired;
            self.observations
                .tombstone(owner, Some(end.sequence), end.end_epoch, now)?;
            let retired = self
                .observations
                .ended
                .iter_mut()
                .flatten()
                .find(|v| v.installation == installation)
                .ok_or(RequestClientErrorV1)?;
            retired.deadline = retired.deadline.min(end.deadline);
            return Ok(Some(PeerRequestEventV1::Observation(
                PeerObservationEventV1::Ended {
                    installation_request_number: installation,
                    sequence: end.sequence,
                    reason: end.reason,
                },
            )));
        }
        let slot = self
            .observations
            .entries
            .iter_mut()
            .find(|v| v.is_none())
            .ok_or(RequestClientErrorV1)?;
        *slot = Some(owner);
        Ok(Some(PeerRequestEventV1::Observation(match state {
            InitialState::Lifecycle(state) => PeerObservationEventV1::Installed {
                installation_request_number: installation,
                state,
            },
            InitialState::Delivery(delivery) => PeerObservationEventV1::DeliveryInstalled {
                installation_request_number: installation,
                delivery,
            },
        })))
    }
    fn stop_receipt(
        &mut self,
        number: u64,
        disposition: ControlDispositionV1,
        now: u64,
    ) -> Result<Option<PeerRequestEventV1>> {
        if disposition != ControlDispositionV1::NoCurrentTarget {
            return Err(RequestClientErrorV1);
        }
        if let Some(i) = self.observations.entries.iter().position(|v| {
            v.as_ref().is_some_and(|v| {
                v.stop
                    .as_ref()
                    .is_some_and(|s| s.queued && s.number == number)
            })
        }) {
            let owner = self.observations.entries[i]
                .take()
                .ok_or(RequestClientErrorV1)?;
            let installation = owner.installation;
            self.clear_observation_views(installation);
            let end_epoch = self.observations.advance_end_epoch()?;
            self.observations.tombstone(owner, None, end_epoch, now)?;
            return Ok(Some(PeerRequestEventV1::Observation(
                PeerObservationEventV1::StopReceipt {
                    installation_request_number: installation,
                    disposition,
                },
            )));
        }
        let i = self
            .observations
            .stop_receipts
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| v.number == number))
            .ok_or(RequestClientErrorV1)?;
        let target = self.observations.stop_receipts[i]
            .take()
            .ok_or(RequestClientErrorV1)?;
        Ok(Some(PeerRequestEventV1::Observation(
            PeerObservationEventV1::StopReceipt {
                installation_request_number: target.installation,
                disposition,
            },
        )))
    }
    pub(super) fn apply_response(
        &mut self,
        response: &UntrustedResponseV1<'_>,
        requests: &[Option<Request>],
        now: u64,
        retained: &mut Option<(usize, ClientViewAgeV1)>,
    ) -> Result<Option<PeerRequestEventV1>> {
        match response {
            UntrustedResponseV1::ObservationUpdate { .. } => {
                return self.apply_update(response, now);
            }
            UntrustedResponseV1::ObservationEnded {
                subscription_token,
                sequence,
                reason,
            } => return self.apply_end(subscription_token, *sequence, *reason, now),
            UntrustedResponseV1::ControlReceipt {
                control_number,
                control: ControlKindV1::StopObservation,
                disposition,
            } => return self.stop_receipt(*control_number, *disposition, now),
            _ => {}
        }
        let control = match response {
            UntrustedResponseV1::ViewDelivery { control_number, .. }
            | UntrustedResponseV1::ViewUnavailable { control_number, .. } => {
                Some(self.control_index(*control_number)?)
            }
            _ => None,
        };
        let observation = control.and_then(|i| {
            self.entries[i]
                .as_ref()
                .and_then(|v| v.observation.map(|s| (v.number, s)))
        });
        let result = self.apply(response, requests, now, retained)?;
        if let Some((installation, sequence)) = observation {
            // A superseded or ended stream can still have one exact consume
            // response in flight. Settle it and erase bytes, never resurrect an
            // older view or publish another stream event after its end.
            let current = self
                .observations
                .index(installation)
                .and_then(|i| self.observations.entries[i].as_ref());
            if current.is_none_or(|v| v.stop_deadline.is_some() || v.sequence != sequence) {
                *retained = None;
                return Ok(None);
            }
            return Ok(Some(PeerRequestEventV1::Observation(match result {
                PeerViewEventV1::Available { .. } => PeerObservationEventV1::Available {
                    installation_request_number: installation,
                    sequence,
                },
                PeerViewEventV1::Unavailable { refusal, .. } => {
                    PeerObservationEventV1::Unavailable {
                        installation_request_number: installation,
                        sequence,
                        refusal,
                    }
                }
                _ => return Err(RequestClientErrorV1),
            })));
        }
        let installation = match response {
            UntrustedResponseV1::ViewDelivery {
                payload:
                    UntrustedViewV1::LifecycleSubscription {
                        subscription_token,
                        state,
                    },
                ..
            } => Some((*subscription_token, InitialState::Lifecycle(*state))),
            UntrustedResponseV1::ViewDelivery {
                payload:
                    UntrustedViewV1::DeliverySubscription {
                        subscription_token,
                        delivery,
                        ..
                    },
                ..
            } => Some((*subscription_token, InitialState::Delivery(*delivery))),
            _ => None,
        };
        if let Some((subscription_token, initial)) = installation {
            if !matches!(result, PeerViewEventV1::Available { .. }) {
                return Err(RequestClientErrorV1);
            }
            return self.install(
                control.ok_or(RequestClientErrorV1)?,
                subscription_token,
                initial,
                now,
                retained,
            );
        }
        Ok(Some(PeerRequestEventV1::View(result)))
    }
}

impl LinuxRequestClientV1 {
    /// Consume the latest announced update of this exact installation.
    /// Tokens remain private; backpressure preserves the original consume age.
    /// # Errors
    /// Scope, control, clock or owner uncertainty closes the client.
    pub fn consume_observation(
        &mut self,
        installation_request_number: u64,
    ) -> Result<ViewControlResultV1> {
        self.run(|state| {
            let Some(i) = state.views.observations.index(installation_request_number) else {
                return Ok(ViewControlResultV1::NoView);
            };
            if state.views.observations.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?
                .stop_deadline
                .is_some()
            {
                return Ok(ViewControlResultV1::NoView);
            }
            let Some(i) = state.views.observation_view(installation_request_number) else {
                return Ok(ViewControlResultV1::NoView);
            };
            state.consume_view_index(i)
        })
    }

    /// Borrow a current content-free peer observation snapshot. This is not native
    /// authorization; copies made by the caller cannot be retracted.
    /// # Errors
    /// Observed invalidation, age/owner loss or unwind fences publication.
    pub fn with_observation<R>(
        &mut self,
        installation_request_number: u64,
        callback: impl for<'a> FnOnce(&UntrustedViewV1<'a>) -> R,
    ) -> Result<Option<R>> {
        self.run(|state| {
            if !state.fence_view_controls()? {
                return Ok(None);
            }
            let Some(owner) = state.views.observations.index(installation_request_number) else {
                return Ok(None);
            };
            if state.views.observations.entries[owner]
                .as_ref()
                .ok_or(RequestClientErrorV1)?
                .stop_deadline
                .is_some()
            {
                return Ok(None);
            }
            let Some(i) = state.views.observation_view(installation_request_number) else {
                return Ok(None);
            };
            let view = state.views.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?;
            let sequence = view.observation.ok_or(RequestClientErrorV1)?;
            let ViewPhase::Delivered { age, bytes } = &view.phase else {
                return Ok(None);
            };
            state
                .views
                .clock
                .check_current(age)
                .map_err(|_| RequestClientErrorV1)?;
            let result = state
                .storage
                .with_bytes(bytes, |encoded| {
                    let response =
                        decode_canonical_response_v1(encoded, ResponseDecodeLimitsV1::default())
                            .map_err(|_| StorageErrorV1::Unavailable)?;
                    let UntrustedResponseV1::ViewDelivery { payload, .. } = response.record()
                    else {
                        return Err(StorageErrorV1::Unavailable);
                    };
                    if !view.matches_payload(payload) {
                        return Err(StorageErrorV1::Unavailable);
                    }
                    state
                        .views
                        .clock
                        .check_current(age)
                        .map_err(|_| StorageErrorV1::Unavailable)?;
                    Ok(callback(payload))
                })
                .map_err(|_| RequestClientErrorV1)?;
            state
                .views
                .clock
                .check_current(age)
                .map_err(|_| RequestClientErrorV1)?;
            if !state.fence_view_controls()?
                || state
                    .views
                    .observations
                    .index(installation_request_number)
                    .is_none()
                || !state.views.entries[i].as_ref().is_some_and(|v| {
                    v.observation == Some(sequence)
                        && matches!(v.phase, ViewPhase::Delivered { .. })
                })
            {
                return Err(RequestClientErrorV1);
            }
            Ok(Some(result))
        })
    }

    /// Stop this exact retained observation without accepting caller tokens.
    /// Local plaintext is retired before queueing; backpressure retains the same
    /// bounded attempt. A queued control is not an end or cleanup acknowledgment.
    /// # Errors
    /// Loss, expired original stop deadline or counter exhaustion closes.
    pub fn stop_observation(
        &mut self,
        installation_request_number: u64,
    ) -> Result<ViewControlResultV1> {
        self.run(|state| {
            let Some(i) = state.views.observations.index(installation_request_number) else {
                return Ok(ViewControlResultV1::NoView);
            };
            if state.views.observations.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?
                .stop
                .is_none()
            {
                let now = state
                    .protocol
                    .current_time()
                    .map_err(|_| RequestClientErrorV1)?;
                let owner = state.views.observations.entries[i]
                    .as_mut()
                    .ok_or(RequestClientErrorV1)?;
                if owner.stop_deadline.is_none() {
                    owner.stop_deadline =
                        Some(now.checked_add(CONTROL_NS).ok_or(RequestClientErrorV1)?);
                }
                state
                    .views
                    .clear_observation_views(installation_request_number);
                if state.views.prepared_control().is_some()
                    || state.views.pending_controls() + state.control_receipts() >= RECEIPTS
                {
                    return Ok(ViewControlResultV1::Backpressure);
                }
                let number = state.next_control.ok_or(RequestClientErrorV1)?;
                let deadline = state.views.observations.entries[i]
                    .as_ref()
                    .ok_or(RequestClientErrorV1)?
                    .stop_deadline
                    .ok_or(RequestClientErrorV1)?;
                state.views.observations.entries[i]
                    .as_mut()
                    .ok_or(RequestClientErrorV1)?
                    .stop = Some(Stop {
                    number,
                    deadline,
                    queued: false,
                });
            }
            let owner = state.views.observations.entries[i]
                .as_ref()
                .ok_or(RequestClientErrorV1)?;
            let stop = owner.stop.as_ref().ok_or(RequestClientErrorV1)?;
            if stop.queued {
                return Ok(ViewControlResultV1::NoView);
            }
            let number = stop.number;
            let deadline = stop.deadline;
            let token = Zeroizing::new(*owner.token);
            if state.next_control != Some(number) {
                return Err(RequestClientErrorV1);
            }
            let queued = state.queue_client_control(
                UntrustedControlV1::StopObservation {
                    subscription_token: &token,
                },
                number,
                deadline,
            )?;
            if queued != ProtocolQueueResultV1::Queued {
                return Ok(ViewControlResultV1::Backpressure);
            }
            state.views.observations.entries[i]
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .stop
                .as_mut()
                .ok_or(RequestClientErrorV1)?
                .queued = true;
            state.next_control = number.checked_add(1);
            Ok(ViewControlResultV1::Queued)
        })
    }
}

#[cfg(test)]
#[path = "client_observation_tests.rs"]
mod tests;
