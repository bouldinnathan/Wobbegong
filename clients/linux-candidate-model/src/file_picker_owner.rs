//! Private native picker correlation. This does not authorize file access.
//! The adapter must supply freshly core-checked session/room context, cancel
//! its native request when `check` refuses, and acknowledge terminal cleanup
//! before replacing it. No path, URI, file contents or GTK type crosses here.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);
const TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    owner: u64,
    sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Busy,
    Stale,
    Cancelled,
    ContextLost,
    Expired,
    TimeRegression,
    Exhausted,
}

struct Pending<C> {
    ticket: Ticket,
    context: C,
    deadline: Instant,
    last: Instant,
    refusal: Option<Error>,
}

pub struct Owner<C> {
    id: u64,
    sequence: u64,
    pending: Option<Pending<C>>,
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
    /// Allocates a distinct operation owner.
    ///
    /// # Errors
    /// Returns `Exhausted` if the owner identifier cannot advance.
    pub fn new() -> Result<Self, Error> {
        let id = allocate_owner_id(&NEXT_OWNER)?;
        Ok(Self {
            id,
            sequence: 0,
            pending: None,
        })
    }

    /// Begins one bounded operation for the supplied current context.
    ///
    /// # Errors
    /// Returns `Busy` until prior cleanup is acknowledged, or `Exhausted` if
    /// the sequence or deadline cannot be represented.
    pub fn begin(&mut self, context: C, now: Instant) -> Result<Ticket, Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        let sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        let deadline = now.checked_add(TIMEOUT).ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            owner: self.id,
            sequence,
        };
        self.sequence = sequence;
        self.pending = Some(Pending {
            ticket,
            context,
            deadline,
            last: now,
            refusal: None,
        });
        Ok(ticket)
    }

    fn exact(&mut self, ticket: Ticket) -> Result<&mut Pending<C>, Error> {
        self.pending
            .as_mut()
            .filter(|p| p.ticket == ticket)
            .ok_or(Error::Stale)
    }

    /// Checks exact ticket, original context and monotonic deadline.
    ///
    /// # Errors
    /// Returns `Stale` for another ticket. Cancellation, context loss, expiry
    /// and clock regression refuse this ticket permanently until terminal cleanup.
    pub fn check(&mut self, ticket: Ticket, current: Option<C>, now: Instant) -> Result<(), Error> {
        let pending = self.exact(ticket)?;
        if let Some(error) = pending.refusal {
            return Err(error);
        }
        let error = if current != Some(pending.context) {
            Some(Error::ContextLost)
        } else if now < pending.last {
            Some(Error::TimeRegression)
        } else if now >= pending.deadline {
            Some(Error::Expired)
        } else {
            None
        };
        pending.last = now;
        pending.refusal = error;
        error.map_or(Ok(()), Err)
    }

    /// Marks the exact operation cancelled without releasing its cleanup slot.
    ///
    /// # Errors
    /// Returns `Stale` if the ticket does not identify the pending operation.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Error> {
        let pending = self.exact(ticket)?;
        pending.refusal.get_or_insert(Error::Cancelled);
        Ok(())
    }

    /// Call only after the adapter has observed native terminal completion.
    /// Late/foreign completions cannot clear a newer pending request.
    /// Acknowledges native terminal cleanup and releases the exact pending slot.
    ///
    /// # Errors
    /// Returns `Stale` for a foreign, old or already retired ticket.
    pub fn terminal(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.exact(ticket)?;
        self.pending = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_waits_for_cleanup_and_old_completion_cannot_clear_new_request() {
        let mut owner = Owner::new().unwrap();
        let now = Instant::now();
        let first = owner.begin(7, now).unwrap();
        owner.cancel(first).unwrap();
        assert!(matches!(owner.begin(7, now), Err(Error::Busy)));
        assert_eq!(owner.check(first, Some(7), now), Err(Error::Cancelled));
        owner.terminal(first).unwrap();
        let second = owner.begin(7, now).unwrap();
        assert_eq!(owner.terminal(first), Err(Error::Stale));
        assert_eq!(owner.cancel(first), Err(Error::Stale));
        assert_eq!(owner.check(second, Some(7), now), Ok(()));
        owner.terminal(second).unwrap();
    }

    #[test]
    fn foreign_ticket_cannot_cancel_or_complete_another_owner() {
        let now = Instant::now();
        let mut a = Owner::new().unwrap();
        let mut b = Owner::new().unwrap();
        let a_ticket = a.begin(1, now).unwrap();
        let b_ticket = b.begin(1, now).unwrap();
        assert_eq!(b.cancel(a_ticket), Err(Error::Stale));
        assert_eq!(b.terminal(a_ticket), Err(Error::Stale));
        assert_eq!(b.check(a_ticket, Some(1), now), Err(Error::Stale));
        assert_eq!(b.check(b_ticket, Some(1), now), Ok(()));
    }

    #[test]
    fn loss_and_clock_refusals_are_sticky_until_native_cleanup() {
        let now = Instant::now();
        for (context, time, error) in [
            (None, now, Error::ContextLost),
            (Some(2), now, Error::ContextLost),
            (Some(1), now + TIMEOUT, Error::Expired),
            (
                Some(1),
                now.checked_sub(Duration::from_nanos(1)).unwrap(),
                Error::TimeRegression,
            ),
        ] {
            let mut owner = Owner::new().unwrap();
            let ticket = owner.begin(1, now).unwrap();
            assert_eq!(owner.check(ticket, context, time), Err(error));
            assert_eq!(owner.check(ticket, Some(1), now), Err(error));
            owner.cancel(ticket).unwrap();
            assert_eq!(owner.check(ticket, Some(1), now), Err(error));
            assert!(matches!(owner.begin(1, now), Err(Error::Busy)));
            owner.terminal(ticket).unwrap();
        }
    }

    #[test]
    fn polling_never_renews_deadline_and_regression_uses_last_observation() {
        let now = Instant::now();
        let mut owner = Owner::new().unwrap();
        let ticket = owner.begin(1, now).unwrap();
        for second in 0..60 {
            assert_eq!(
                owner.check(ticket, Some(1), now + Duration::from_secs(second)),
                Ok(())
            );
        }
        assert_eq!(
            owner.check(ticket, Some(1), now + TIMEOUT),
            Err(Error::Expired)
        );
        owner.terminal(ticket).unwrap();
        let ticket = owner.begin(1, now).unwrap();
        assert_eq!(
            owner.check(ticket, Some(1), now + Duration::from_secs(2)),
            Ok(())
        );
        assert_eq!(
            owner.check(ticket, Some(1), now + Duration::from_secs(1)),
            Err(Error::TimeRegression)
        );
    }

    #[test]
    fn exhausted_sequence_never_wraps() {
        let mut owner = Owner::new().unwrap();
        owner.sequence = u64::MAX;
        assert!(matches!(
            owner.begin(1, Instant::now()),
            Err(Error::Exhausted)
        ));
        assert!(owner.pending.is_none());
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
