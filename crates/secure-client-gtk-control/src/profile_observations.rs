//! One retained lifecycle subscription; claims never authorize private actions.
use contract::response::{LifecycleStateV1, ObservationEndReasonV1, UntrustedViewV1};
use session::{LinuxGuiPeerV1, PeerObservationEventV1, ViewControlResultV1};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Empty,
    Installing,
    Idle,
    Consume,
    Available,
    Read,
    Fresh,
    Stop,
    End,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Change {
    None,
    Unavailable,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Snapshot {
    Locked,
    Unlocked,
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Observation {
    number: u64,
    sequence: u64,
    phase: Phase,
}

impl Observation {
    pub(super) fn new() -> Self {
        Self {
            number: 0,
            sequence: 0,
            phase: Phase::Empty,
        }
    }
    pub(super) fn empty(&self) -> bool {
        self.phase == Phase::Empty
    }
    pub(super) fn live(&self) -> bool {
        matches!(
            self.phase,
            Phase::Idle | Phase::Consume | Phase::Available | Phase::Read | Phase::Fresh
        )
    }
    pub(super) fn arm(&mut self, number: u64) -> Result<(), ()> {
        if !self.empty() || number == 0 {
            return Err(());
        }
        *self = Self {
            number,
            sequence: 0,
            phase: Phase::Installing,
        };
        Ok(())
    }
    pub(super) fn installed(&mut self, number: u64, state: LifecycleStateV1) -> Result<(), ()> {
        if self.phase != Phase::Installing
            || self.number != number
            || !matches!(state, LifecycleStateV1::Locked | LifecycleStateV1::Unlocked)
        {
            return Err(());
        }
        self.sequence = 1;
        self.phase = Phase::Idle;
        Ok(())
    }
    pub(super) fn stop(&mut self) -> Result<(), ()> {
        if !self.live() {
            return Err(());
        }
        self.phase = Phase::Stop;
        Ok(())
    }
    pub(super) fn invalidate(&mut self) -> Result<(), ()> {
        if !self.live() && !matches!(self.phase, Phase::Stop | Phase::End) {
            return Err(());
        }
        if matches!(self.phase, Phase::Consume | Phase::Read | Phase::Fresh) {
            self.phase = Phase::Idle;
        }
        Ok(())
    }
    // The actual client has already checked token/control correlation. This
    // owner still binds every event to its one installation and sequence floor.
    // Refusal does not partially mutate local bookkeeping.
    pub(super) fn event(&mut self, event: PeerObservationEventV1) -> Result<Change, ()> {
        let mut next = *self;
        let result = next.apply(event)?;
        *self = next;
        Ok(result)
    }
    fn apply(&mut self, event: PeerObservationEventV1) -> Result<Change, ()> {
        let (PeerObservationEventV1::Ready {
            installation_request_number: number,
            sequence,
        }
        | PeerObservationEventV1::Available {
            installation_request_number: number,
            sequence,
        }
        | PeerObservationEventV1::Unavailable {
            installation_request_number: number,
            sequence,
            ..
        }
        | PeerObservationEventV1::Ended {
            installation_request_number: number,
            sequence,
            ..
        }) = event
        else {
            // Installation belongs to the foreground request. A missing-target
            // Stop receipt is NOT End and cannot admit a later profile action.
            return Err(());
        };
        if self.empty() || self.phase == Phase::Installing || number != self.number || sequence <= 1
        {
            return Err(());
        }
        if let PeerObservationEventV1::Ended { reason, .. } = event {
            if !matches!(self.phase, Phase::Stop | Phase::End)
                || sequence <= self.sequence
                || reason != ObservationEndReasonV1::Stopped
            {
                return Err(());
            }
            *self = Self::new();
            return Ok(Change::Ended);
        }
        if sequence == u64::MAX {
            return Err(());
        }
        if matches!(self.phase, Phase::Stop | Phase::End) {
            // A previously queued, client-correlated update may still be
            // delivered. It never restarts consumption or completes Stop.
            self.sequence = self.sequence.max(sequence);
            return Ok(Change::None);
        }
        match event {
            PeerObservationEventV1::Ready { .. } => {
                if sequence <= self.sequence {
                    return Err(());
                }
                self.sequence = sequence;
                self.phase = Phase::Consume;
                Ok(Change::Unavailable)
            }
            PeerObservationEventV1::Available { .. } if sequence < self.sequence => {
                // A newer Ready superseded this already-correlated consumption.
                Ok(Change::None)
            }
            PeerObservationEventV1::Available { .. }
                if sequence == self.sequence && self.phase == Phase::Available =>
            {
                self.phase = Phase::Read;
                Ok(Change::None)
            }
            PeerObservationEventV1::Unavailable { .. } => {
                if sequence < self.sequence {
                    return Ok(Change::None);
                }
                self.sequence = sequence;
                self.phase = Phase::Idle;
                Ok(Change::Unavailable)
            }
            _ => Err(()),
        }
    }
    fn consumed(&mut self, result: ViewControlResultV1) -> Result<(), ()> {
        if self.phase != Phase::Consume {
            return Err(());
        }
        match result {
            ViewControlResultV1::Queued => self.phase = Phase::Available,
            ViewControlResultV1::Backpressure => (),
            ViewControlResultV1::NoView => self.phase = Phase::Idle,
        }
        Ok(())
    }
    fn stopped(&mut self, result: ViewControlResultV1) -> Result<(), ()> {
        if self.phase != Phase::Stop {
            return Err(());
        }
        match result {
            ViewControlResultV1::Queued => self.phase = Phase::End,
            ViewControlResultV1::Backpressure => (),
            ViewControlResultV1::NoView => return Err(()),
        }
        Ok(())
    }
    fn read(&mut self, result: Option<Result<Snapshot, ()>>) -> Result<Option<Snapshot>, ()> {
        if !matches!(self.phase, Phase::Read | Phase::Fresh) {
            return Err(());
        }
        let snapshot = match result {
            Some(Ok(snapshot @ (Snapshot::Locked | Snapshot::Unlocked))) => snapshot,
            None => Snapshot::Unavailable,
            _ => return Err(()),
        };
        self.phase = if snapshot == Snapshot::Unavailable {
            Phase::Idle
        } else {
            Phase::Fresh
        };
        Ok(Some(snapshot))
    }
    fn fixed_view(view: &UntrustedViewV1<'_>) -> Result<Snapshot, ()> {
        match view {
            UntrustedViewV1::LifecycleObservation {
                state: LifecycleStateV1::Locked,
                terminal: false,
            } => Ok(Snapshot::Locked),
            UntrustedViewV1::LifecycleObservation {
                state: LifecycleStateV1::Unlocked,
                terminal: false,
            } => Ok(Snapshot::Unlocked),
            _ => Err(()),
        }
    }
    /// At most one queued control. Every operation keeps the peer's fresh checks.
    /// A previously delivered projection is reborrowed each tick; expiry clears
    /// its fixed label instead of preserving a cached state as fresh evidence.
    pub(super) fn controls(&mut self, peer: &mut LinuxGuiPeerV1) -> Result<Option<Snapshot>, ()> {
        match self.phase {
            Phase::Consume => {
                self.consumed(peer.consume_observation(self.number).map_err(|_| ())?)?;
            }
            Phase::Stop => self.stopped(peer.stop_observation(self.number).map_err(|_| ())?)?,
            Phase::Read | Phase::Fresh => {
                return self.read(
                    peer.with_observation(self.number, Self::fixed_view)
                        .map_err(|_| ())?,
                );
            }
            _ => (),
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "profile_observation_tests.rs"]
mod tests;
