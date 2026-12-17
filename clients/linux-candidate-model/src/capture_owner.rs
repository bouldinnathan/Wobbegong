//! Framework-independent correlation for native capture adapters.
//! This owns correlation and cleanup state, not portal authority or a transport.
//! C must be the exact core-issued call/window context, freshly rechecked by the
//! adapter for every event. Never turn a UI boolean into a context or selection.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

const SELECTION_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Token {
    owner: u64,
    generation: u64,
}
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PortalToken([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Idle,
    Connecting,
    Creating,
    Selecting,
    Starting,
    Active,
    Closing,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Connected,
    SessionCreated,
    SourcesSelected,
    Started(u32),
    #[cfg(test)]
    Cancelled,
    #[cfg(test)]
    Revoked,
    #[cfg(test)]
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Busy,
    Stale,
    ContextLost,
    Expired,
    TimeRegression,
    Unexpected,
    Closing,
    Exhausted,
}

pub struct Owner<C> {
    instance_id: u64,
    last_seen: Option<Instant>,
    generation: u64,
    phase: Phase,
    context: Option<C>,
    deadline: Option<Instant>,
}

fn allocate_owner_id(counter: &AtomicU64) -> Result<u64, Error> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let next = current.checked_add(1).ok_or(Error::Exhausted)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
}

impl<C: Copy + Eq> Owner<C> {
    /// Creates a distinct capture owner.
    ///
    /// # Errors
    /// Returns `Exhausted` when the process-wide identifier cannot advance.
    pub fn new() -> Result<Self, Error> {
        let owner = allocate_owner_id(&NEXT_OWNER)?;
        Ok(Self {
            instance_id: owner,
            last_seen: None,
            generation: 0,
            phase: Phase::Idle,
            context: None,
            deadline: None,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Starts selection with the original context and deadline.
    ///
    /// # Errors
    /// Returns `Busy` until prior transport cleanup completes, or `Exhausted`
    /// if the generation or deadline cannot be represented.
    pub fn begin(&mut self, context: C, now: Instant) -> Result<Token, Error> {
        if self.phase == Phase::Exhausted {
            return Err(Error::Exhausted);
        }
        if self.phase != Phase::Idle {
            return Err(Error::Busy);
        }
        let (Some(next), Some(deadline)) = (
            self.generation.checked_add(1),
            now.checked_add(SELECTION_TIMEOUT),
        ) else {
            self.phase = Phase::Exhausted;
            return Err(Error::Exhausted);
        };
        self.generation = next;
        self.context = Some(context);
        self.last_seen = Some(now);
        self.deadline = Some(deadline);
        self.phase = Phase::Connecting;
        Ok(Token {
            owner: self.instance_id,
            generation: next,
        })
    }

    fn exact(&self, token: Token) -> Result<(), Error> {
        if token.owner != self.instance_id
            || token.generation != self.generation
            || matches!(self.phase, Phase::Idle | Phase::Exhausted)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    // A failed check never frees the slot: the adapter must close its private
    // connection/session and observe terminal cleanup, including pending Create.
    /// Rechecks the original context and clock without releasing the slot.
    ///
    /// # Errors
    /// Refuses foreign/stale tokens, closing work, lost context, regressing
    /// clocks and expired selection. Active capture still requires live context.
    pub fn check(&mut self, token: Token, current: Option<C>, now: Instant) -> Result<(), Error> {
        self.exact(token)?;
        if self.phase == Phase::Closing {
            return Err(Error::Closing);
        }
        if self.last_seen.is_none_or(|last| now < last) {
            self.phase = Phase::Closing;
            return Err(Error::TimeRegression);
        }
        self.last_seen = Some(now);
        if current.is_none() || self.context != current {
            self.phase = Phase::Closing;
            return Err(Error::ContextLost);
        }
        if self.phase != Phase::Active && self.deadline.is_none_or(|deadline| now >= deadline) {
            self.phase = Phase::Closing;
            return Err(Error::Expired);
        }
        Ok(())
    }

    // Transport validates D-Bus sender/path/signature and bounded stream metadata
    // before producing an event. A state transition alone cannot certify those.
    /// Advances one validated transport stage after rechecking its context.
    ///
    /// # Errors
    /// Propagates lifetime refusal; unexpected stages or stream counts retire
    /// the attempt with `Unexpected` until transport cleanup is witnessed.
    pub fn event(
        &mut self,
        token: Token,
        current: Option<C>,
        now: Instant,
        event: Event,
    ) -> Result<Phase, Error> {
        self.check(token, current, now)?;
        self.phase = match (self.phase, event) {
            #[cfg(test)]
            (_, Event::Cancelled | Event::Revoked | Event::Failed) => Phase::Closing,
            (Phase::Connecting, Event::Connected) => Phase::Creating,
            (Phase::Creating, Event::SessionCreated) => Phase::Selecting,
            (Phase::Selecting, Event::SourcesSelected) => Phase::Starting,
            (Phase::Starting, Event::Started(1)) => Phase::Active,
            _ => {
                self.phase = Phase::Closing;
                return Err(Error::Unexpected);
            }
        };
        Ok(self.phase)
    }

    /// Retires an attempt while retaining its cleanup slot.
    ///
    /// # Errors
    /// Returns `Stale` for a token from another owner or generation.
    pub fn cancel(&mut self, token: Token) -> Result<(), Error> {
        self.exact(token)?;
        self.phase = Phase::Closing;
        Ok(())
    }

    // Invoke only after the owned native connection/session has actually closed.
    // Cancellation requested, future dropped, or UI hidden is not this witness.
    /// Releases a retired slot after actual native transport cleanup.
    ///
    /// # Errors
    /// Returns `Stale` for an invalid token or `Unexpected` before retirement.
    pub fn transport_closed(&mut self, token: Token) -> Result<(), Error> {
        self.exact(token)?;
        if self.phase != Phase::Closing {
            return Err(Error::Unexpected);
        }
        self.context = None;
        self.last_seen = None;
        self.deadline = None;
        self.phase = Phase::Idle;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const EVENTS: [Event; 4] = [
        Event::Connected,
        Event::SessionCreated,
        Event::SourcesSelected,
        Event::Started(1),
    ];

    #[test]
    fn cancellation_in_every_stage_waits_for_actual_transport_cleanup() {
        for stage in 0..=4 {
            let now = Instant::now();
            let mut owner = Owner::new().unwrap();
            let token = owner.begin(7, now).unwrap();
            for event in &EVENTS[..stage] {
                owner.event(token, Some(7), now, *event).unwrap();
            }
            owner.cancel(token).unwrap();
            owner.cancel(token).unwrap();
            assert_eq!(owner.phase(), Phase::Closing);
            assert_eq!(owner.begin(8, now), Err(Error::Busy));
            assert_eq!(
                owner.event(token, Some(7), now, Event::Started(1)),
                Err(Error::Closing)
            );
            owner.transport_closed(token).unwrap();
            assert_eq!(owner.phase(), Phase::Idle);
            assert_ne!(owner.begin(8, now).unwrap(), token);
        }
    }

    #[test]
    fn original_deadline_is_never_refreshed_by_progress() {
        let start = Instant::now();
        let mut owner = Owner::new().unwrap();
        let token = owner.begin(7, start).unwrap();
        for (seconds, event) in [
            (20, Event::Connected),
            (40, Event::SessionCreated),
            (59, Event::SourcesSelected),
        ] {
            owner
                .event(token, Some(7), start + Duration::from_secs(seconds), event)
                .unwrap();
        }
        assert_eq!(
            owner.event(token, Some(7), start + SELECTION_TIMEOUT, Event::Started(1)),
            Err(Error::Expired)
        );
        assert_eq!(owner.phase(), Phase::Closing);
        assert_eq!(owner.begin(7, start), Err(Error::Busy));
    }

    #[test]
    fn original_context_loss_retires_pending_and_selected_sessions() {
        for stage in 0..=4 {
            for current in [None, Some(8)] {
                let now = Instant::now();
                let mut owner = Owner::new().unwrap();
                let token = owner.begin(7, now).unwrap();
                for event in &EVENTS[..stage] {
                    owner.event(token, Some(7), now, *event).unwrap();
                }
                assert_eq!(owner.check(token, current, now), Err(Error::ContextLost));
                assert_eq!(owner.check(token, Some(7), now), Err(Error::Closing));
                owner.transport_closed(token).unwrap();
            }
        }
    }

    #[test]
    fn old_callbacks_cannot_mutate_a_replacement_owner() {
        let now = Instant::now();
        let mut owner = Owner::new().unwrap();
        let old = owner.begin(7, now).unwrap();
        owner.cancel(old).unwrap();
        owner.transport_closed(old).unwrap();
        let current = owner.begin(7, now).unwrap();
        assert_ne!(old, current);
        for event in EVENTS {
            assert_eq!(owner.event(old, Some(7), now, event), Err(Error::Stale));
        }
        assert_eq!(owner.cancel(old), Err(Error::Stale));
        assert_eq!(owner.transport_closed(old), Err(Error::Stale));
        assert_eq!(owner.phase(), Phase::Connecting);
        owner
            .event(current, Some(7), now, Event::Connected)
            .unwrap();
    }

    #[test]
    fn unexpected_or_duplicate_success_and_wrong_stream_count_fail_closed() {
        for stage in 0..=4 {
            for event in [
                Event::Started(0),
                Event::Started(2),
                Event::Started(u32::MAX),
            ] {
                let now = Instant::now();
                let mut owner = Owner::new().unwrap();
                let token = owner.begin(7, now).unwrap();
                for event in &EVENTS[..stage] {
                    owner.event(token, Some(7), now, *event).unwrap();
                }
                assert_eq!(
                    owner.event(token, Some(7), now, event),
                    Err(Error::Unexpected)
                );
                assert_eq!(owner.phase(), Phase::Closing);
            }
        }
        let now = Instant::now();
        let mut owner = Owner::new().unwrap();
        let token = owner.begin(7, now).unwrap();
        owner.event(token, Some(7), now, Event::Connected).unwrap();
        assert_eq!(
            owner.event(token, Some(7), now, Event::Connected),
            Err(Error::Unexpected)
        );
    }

    #[test]
    fn selected_session_keeps_context_binding_and_accepts_native_revocation() {
        for terminal in [Event::Cancelled, Event::Revoked, Event::Failed] {
            let now = Instant::now();
            let mut owner = Owner::new().unwrap();
            let token = owner.begin(7, now).unwrap();
            for event in EVENTS {
                owner.event(token, Some(7), now, event).unwrap();
            }
            assert_eq!(owner.phase(), Phase::Active);
            assert_eq!(owner.transport_closed(token), Err(Error::Unexpected));
            // The selection deadline ends with selection, not an arbitrary lease renewal.
            owner
                .check(token, Some(7), now + Duration::from_secs(600))
                .unwrap();
            assert_eq!(
                owner.event(token, Some(7), now + Duration::from_secs(600), terminal),
                Ok(Phase::Closing)
            );
            assert_eq!(owner.begin(7, now), Err(Error::Busy));
            owner.transport_closed(token).unwrap();
            assert_eq!(owner.context, None);
        }
    }

    #[test]
    fn exhausted_ids_cannot_wrap_or_reopen() {
        let mut owner = Owner::new().unwrap();
        owner.generation = u64::MAX;
        assert_eq!(owner.begin(7, Instant::now()), Err(Error::Exhausted));
        assert_eq!(owner.phase(), Phase::Exhausted);
        assert_eq!(owner.begin(7, Instant::now()), Err(Error::Exhausted));
        assert!(owner.context.is_none() && owner.deadline.is_none());
    }
    #[test]
    fn foreign_owner_token_with_equal_context_cannot_mutate_selection() {
        let now = Instant::now();
        let mut first = Owner::new().unwrap();
        let mut second = Owner::new().unwrap();
        let foreign = first.begin(7, now).unwrap();
        let current = second.begin(7, now).unwrap();
        assert_eq!(foreign.generation, current.generation);
        assert_ne!(foreign, current);
        assert_eq!(
            second.event(foreign, Some(7), now, Event::Connected),
            Err(Error::Stale)
        );
        assert_eq!(second.cancel(foreign), Err(Error::Stale));
        assert_eq!(second.transport_closed(foreign), Err(Error::Stale));
        assert_eq!(second.phase(), Phase::Connecting);
    }

    #[test]
    fn regressing_clock_requires_cleanup_without_accepting_response() {
        let now = Instant::now();
        let mut owner = Owner::new().unwrap();
        let token = owner.begin(7, now).unwrap();
        owner
            .event(
                token,
                Some(7),
                now + Duration::from_secs(10),
                Event::Connected,
            )
            .unwrap();
        assert_eq!(
            owner.event(
                token,
                Some(7),
                now + Duration::from_secs(9),
                Event::SessionCreated
            ),
            Err(Error::TimeRegression)
        );
        assert_eq!(owner.phase(), Phase::Closing);
        assert_eq!(owner.begin(7, now), Err(Error::Busy));
    }
}

#[cfg(test)]
mod atomic_allocation_compatibility_tests {
    use super::{AtomicU64, Ordering, allocate_owner_id as allocate};
    use std::sync::{Barrier, Mutex};

    #[test]
    fn zero_and_final_identifier_follow_the_original_policy() {
        let zero = AtomicU64::new(0);
        assert_eq!(allocate(&zero).unwrap(), 0);
        assert_eq!(zero.load(Ordering::Relaxed), 1);
        let end = AtomicU64::new(u64::MAX);
        for _ in 0..4 {
            assert!(allocate(&end).is_err());
            assert_eq!(end.load(Ordering::Relaxed), u64::MAX);
        }
    }

    #[test]
    fn concurrent_allocations_are_unique_and_cover_the_exact_sequence() {
        let counter = AtomicU64::new(1);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..128 {
                        let value = allocate(counter).unwrap();
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (1..=1024).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), 1025);
    }

    #[test]
    fn contended_exhaustion_never_reopens_or_duplicates_the_counter() {
        let initial = u64::MAX - 8;
        let counter = AtomicU64::new(initial);
        let values = Mutex::new(Vec::new());
        let barrier = Barrier::new(16);
        std::thread::scope(|scope| {
            for _ in 0..16 {
                let (counter, values, barrier) = (&counter, &values, &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    if let Ok(value) = allocate(counter) {
                        values.lock().unwrap().push(value);
                    }
                });
            }
        });
        let mut values = values.into_inner().unwrap();
        values.sort_unstable();
        assert_eq!(values, (initial..u64::MAX).collect::<Vec<_>>());
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        for _ in 0..4 {
            assert!(allocate(&counter).is_err());
            assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        }
    }
}
