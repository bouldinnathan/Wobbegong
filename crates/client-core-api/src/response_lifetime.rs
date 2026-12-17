//! Bounded synthetic request-view ownership evidence for Step 09.
//!
//! This nondefault module is not part of logical API 1.0 or any stdio wire
//! version. It models delayed response acceptance, not authorization, IPC,
//! rendering, memory erasure, or integration with native lifecycle events.
//! Owners hold only existing fixed synthetic request snapshots. No arbitrary
//! payload, key, identity, path, callback, task or transport can enter here.

use super::{
    ApiError, ClientCoreApi, RequestId, RequestSnapshot, RequestStatusView, SessionHandle,
};
use std::collections::BTreeMap;
use std::fmt::{Debug, Display, Formatter};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum outstanding snapshots retained by one response owner.
pub const MAX_PENDING_REQUEST_VIEWS_V1: usize = 8;
/// Maximum capture-to-consumption lifetime in caller-supplied synthetic time.
pub const MAX_REQUEST_VIEW_LIFETIME_MS_V1: u64 = 5_000;

static NEXT_OWNER: AtomicU64 = AtomicU64::new(1);

/// Fixed rejection categories containing no snapshot or caller text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestViewErrorV1 {
    /// The owner has been closed and cannot be revived.
    Closed,
    /// Eight snapshots are already retained; nothing was captured.
    Capacity,
    /// The lease or core belongs to a different owner/instance.
    ForeignOwner,
    /// The lease was invalidated, released or already consumed.
    StaleLease,
    /// The underlying request changed after capture.
    StateChanged,
    /// The response lifetime or a still-pending request deadline expired.
    Expired,
    /// Synthetic time predates capture or the core's last request observation.
    TimeRegression,
    /// A clock or owner counter could not advance without wrapping.
    Exhausted,
    /// Existing core scope/lock/request validation rejected access.
    Core(ApiError),
}

impl Display for RequestViewErrorV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Closed => "request view: closed",
            Self::Capacity => "request view: capacity",
            Self::ForeignOwner => "request view: foreign owner",
            Self::StaleLease => "request view: stale lease",
            Self::StateChanged => "request view: changed",
            Self::Expired => "request view: expired",
            Self::TimeRegression => "request view: time regression",
            Self::Exhausted => "request view: exhausted",
            Self::Core(_) => "request view: core rejected",
        })
    }
}

impl std::error::Error for RequestViewErrorV1 {}

/// Opaque, non-cloneable one-use response reference; contains no view data.
///
/// Dropping a lease does not notify its owner: call `release` or `invalidate`
/// to reclaim the slot, or drop the owner. This cannot grow the bounded table.
pub struct RequestViewLeaseV1 {
    owner: u64,
    generation: u64,
    sequence: u64,
}

impl Debug for RequestViewLeaseV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequestViewLeaseV1([redacted])")
    }
}

struct CapturedView {
    snapshot: RequestSnapshot,
    issued_ms: u64,
    expires_ms: u64,
}

/// One synthetic shell incarnation's bounded delayed response table.
///
/// Call `invalidate` on **every** lifecycle notification, navigation/projection
/// replacement or local timeout/parse failure, even for repeated unlocked
/// states. Call `close` on disconnect. No such event wiring is implemented here.
/// Consuming a view rechecks the core and removes its table entry before return.
/// An accepted owned snapshot can immediately become stale; this model cannot
/// clear copies already retained/rendered by a consumer. It grants no authority.
pub struct RequestViewOwnerV1 {
    id: u64,
    instance: u64,
    session: SessionHandle,
    generation: u64,
    next_sequence: u64,
    closed: bool,
    pending: BTreeMap<u64, CapturedView>,
}

impl Debug for RequestViewOwnerV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RequestViewOwnerV1([redacted])")
    }
}

fn allocate_owner(counter: &AtomicU64) -> Result<u64, RequestViewErrorV1> {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        if current == 0 {
            return Err(RequestViewErrorV1::Exhausted);
        }
        let next = current
            .checked_add(1)
            .ok_or(RequestViewErrorV1::Exhausted)?;
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(previous) => return Ok(previous),
            Err(observed) => current = observed,
        }
    }
}

impl ClientCoreApi {
    /// Creates a separate response owner for one current synthetic session.
    ///
    /// May be created while locked; capture/consume still require unlocked core
    /// validation. Does not subscribe, unlock, retain the core, or start work.
    ///
    /// # Errors
    /// Rejects invalid/stale sessions and exhausted process-local owner IDs.
    pub fn request_view_owner_v1(
        &self,
        session: SessionHandle,
    ) -> Result<RequestViewOwnerV1, RequestViewErrorV1> {
        self.session_profile(session)
            .map_err(RequestViewErrorV1::Core)?;
        Ok(RequestViewOwnerV1 {
            id: allocate_owner(&NEXT_OWNER)?,
            instance: self.instance,
            session,
            generation: 1,
            next_sequence: 1,
            closed: false,
            pending: BTreeMap::new(),
        })
    }
}

impl RequestViewOwnerV1 {
    /// Captures the current synthetic request snapshot behind a one-use lease.
    ///
    /// At most eight are retained, with no task, callback or outbound queue.
    /// Time is an explicit deterministic fixture input, not a trusted clock.
    /// A pending snapshot expires at the earlier of five seconds or its request
    /// deadline. Terminal snapshots get five seconds even after that deadline,
    /// allowing a deadline-failure result to be inspected without rerunning it.
    ///
    /// # Errors
    /// Rejects closed/foreign owners, full tables, invalid core state, regressing
    /// time, expired pending requests and counter/clock overflow without capture.
    pub fn capture(
        &mut self,
        core: &ClientCoreApi,
        request: RequestId,
        now_ms: u64,
    ) -> Result<RequestViewLeaseV1, RequestViewErrorV1> {
        self.check_core(core)?;
        if self.pending.len() >= MAX_PENDING_REQUEST_VIEWS_V1 {
            return Err(RequestViewErrorV1::Capacity);
        }
        let snapshot = self.current_snapshot(core, request, now_ms)?;
        let mut expires_ms = now_ms
            .checked_add(MAX_REQUEST_VIEW_LIFETIME_MS_V1)
            .ok_or(RequestViewErrorV1::Exhausted)?;
        if matches!(snapshot.status, RequestStatusView::Pending { .. }) {
            expires_ms = expires_ms.min(snapshot.deadline_ms);
        }
        let sequence = self.next_sequence;
        let Some(next_sequence) = sequence.checked_add(1) else {
            self.close();
            return Err(RequestViewErrorV1::Exhausted);
        };
        self.pending.insert(
            sequence,
            CapturedView {
                snapshot,
                issued_ms: now_ms,
                expires_ms,
            },
        );
        self.next_sequence = next_sequence;
        Ok(RequestViewLeaseV1 {
            owner: self.id,
            generation: self.generation,
            sequence,
        })
    }

    /// Rechecks a captured view at its final synthetic acceptance point.
    ///
    /// A matching lease is removed even if expired or rejected by the core.
    /// Foreign/stale leases never remove another entry. Core state is read-only;
    /// this does not advance, retry or reinstall a terminal request result.
    /// Multiple separately captured snapshots are idempotent reads, not duplicate
    /// terminal transitions. Return implies only validity at this method call.
    ///
    /// # Errors
    /// Rejects closed/foreign/stale ownership, expiry/regressing time, changed
    /// requests, lock/unlock cycles, closed/reused sessions and foreign cores.
    pub fn consume(
        &mut self,
        core: &ClientCoreApi,
        lease: RequestViewLeaseV1,
        now_ms: u64,
    ) -> Result<RequestSnapshot, RequestViewErrorV1> {
        self.check_core(core)?;
        let captured = self.take(lease)?;
        if now_ms < captured.issued_ms {
            return Err(RequestViewErrorV1::TimeRegression);
        }
        if now_ms >= captured.expires_ms {
            return Err(RequestViewErrorV1::Expired);
        }
        let current = self.current_snapshot(core, captured.snapshot.id, now_ms)?;
        if current != captured.snapshot {
            return Err(RequestViewErrorV1::StateChanged);
        }
        Ok(current)
    }

    /// Discards one matching lease without accessing the core or returning data.
    ///
    /// # Errors
    /// Rejects closed, foreign, invalidated, released or consumed leases.
    pub fn release(&mut self, lease: RequestViewLeaseV1) -> Result<(), RequestViewErrorV1> {
        self.take(lease).map(|_| ())
    }

    /// Clears all captured views and advances the local invalidation generation.
    ///
    /// Same-state invalidations are never optimized away. Existing returned
    /// snapshots must separately be cleared by the consumer. No native state,
    /// request authorization, operation or subscription is changed here.
    ///
    /// # Errors
    /// Rejects closed owners; exhaustion clears/closes rather than wrapping.
    pub fn invalidate(&mut self) -> Result<(), RequestViewErrorV1> {
        if self.closed {
            return Err(RequestViewErrorV1::Closed);
        }
        self.pending.clear();
        let Some(next) = self.generation.checked_add(1) else {
            self.close();
            return Err(RequestViewErrorV1::Exhausted);
        };
        self.generation = next;
        Ok(())
    }

    /// Permanently closes this owner and releases all captured synthetic views.
    /// Dropping the owner also releases its table; neither affects core state.
    pub fn close(&mut self) {
        self.closed = true;
        self.pending.clear();
    }

    fn check_core(&self, core: &ClientCoreApi) -> Result<(), RequestViewErrorV1> {
        if self.closed {
            return Err(RequestViewErrorV1::Closed);
        }
        if core.instance != self.instance {
            return Err(RequestViewErrorV1::ForeignOwner);
        }
        Ok(())
    }

    // Taking ownership deliberately consumes the public non-Clone reference,
    // including on refusal. Passing by reference would permit accidental reuse.
    #[allow(clippy::needless_pass_by_value)]
    fn take(&mut self, lease: RequestViewLeaseV1) -> Result<CapturedView, RequestViewErrorV1> {
        if self.closed {
            return Err(RequestViewErrorV1::Closed);
        }
        if lease.owner != self.id {
            return Err(RequestViewErrorV1::ForeignOwner);
        }
        if lease.generation != self.generation {
            return Err(RequestViewErrorV1::StaleLease);
        }
        self.pending
            .remove(&lease.sequence)
            .ok_or(RequestViewErrorV1::StaleLease)
    }

    fn current_snapshot(
        &self,
        core: &ClientCoreApi,
        request: RequestId,
        now_ms: u64,
    ) -> Result<RequestSnapshot, RequestViewErrorV1> {
        let (index, sequence, _) = core
            .request_location(self.session, request)
            .map_err(RequestViewErrorV1::Core)?;
        let state = core.sessions[index]
            .state
            .as_ref()
            .ok_or(RequestViewErrorV1::StaleLease)?;
        let record = state
            .requests
            .get(&sequence)
            .ok_or(RequestViewErrorV1::StaleLease)?;
        if now_ms < record.last_observed_ms {
            return Err(RequestViewErrorV1::TimeRegression);
        }
        if record.terminal.is_none() && now_ms >= record.deadline_ms {
            return Err(RequestViewErrorV1::Expired);
        }
        Ok(record.snapshot())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AsyncOperation, CLIENT_CORE_API_VERSION, RequestSpec, SyntheticUnlockApproval};

    fn fixture() -> (ClientCoreApi, RequestViewOwnerV1, RequestId) {
        let mut core = ClientCoreApi::new().unwrap();
        let negotiated = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
        let profile = core.create_synthetic_profile(negotiated).unwrap().handle;
        let session = core.open_session(negotiated, profile).unwrap();
        core.simulate_second_device_approval(profile).unwrap();
        core.unlock_profile(profile, SyntheticUnlockApproval::ApprovedSecondDevice)
            .unwrap();
        let request = core
            .start_request(
                session,
                RequestSpec::successful(AsyncOperation::Timeline),
                0,
                10_000,
            )
            .unwrap()
            .id;
        let owner = core.request_view_owner_v1(session).unwrap();
        (core, owner, request)
    }

    // Internal adversarial reconstruction only: public leases have no constructor
    // or Clone/Copy implementation. Test the table independently of Rust moves.
    fn replay(lease: &RequestViewLeaseV1) -> RequestViewLeaseV1 {
        RequestViewLeaseV1 {
            owner: lease.owner,
            generation: lease.generation,
            sequence: lease.sequence,
        }
    }

    #[test]
    fn reconstructed_duplicate_is_rejected_without_consuming_another_lease() {
        let (core, mut owner, request) = fixture();
        let first = owner.capture(&core, request, 0).unwrap();
        let duplicate = replay(&first);
        let second = owner.capture(&core, request, 0).unwrap();
        owner.consume(&core, first, 1).unwrap();
        assert_eq!(
            owner.consume(&core, duplicate, 1),
            Err(RequestViewErrorV1::StaleLease)
        );
        owner.consume(&core, second, 1).unwrap();
        assert!(owner.pending.is_empty());
    }

    #[test]
    fn foreign_owner_and_core_do_not_consume_matching_sequence() {
        let (core, mut owner, request) = fixture();
        let mut other = core.request_view_owner_v1(owner.session).unwrap();
        let first = owner.capture(&core, request, 0).unwrap();
        let second = other.capture(&core, request, 0).unwrap();
        assert_eq!(first.sequence, second.sequence);
        assert_eq!(
            other.consume(&core, replay(&first), 1),
            Err(RequestViewErrorV1::ForeignOwner)
        );
        let foreign_core = ClientCoreApi::new().unwrap();
        assert_eq!(
            owner.consume(&foreign_core, replay(&first), 1),
            Err(RequestViewErrorV1::ForeignOwner)
        );
        owner.consume(&core, first, 1).unwrap();
        other.consume(&core, second, 1).unwrap();
    }

    #[test]
    fn generation_exhaustion_clears_and_permanently_closes() {
        let (core, mut owner, request) = fixture();
        let lease = owner.capture(&core, request, 0).unwrap();
        owner.generation = u64::MAX;
        assert_eq!(owner.invalidate(), Err(RequestViewErrorV1::Exhausted));
        assert!(owner.pending.is_empty());
        assert_eq!(
            owner.consume(&core, lease, 1),
            Err(RequestViewErrorV1::Closed)
        );
        assert_eq!(
            owner.capture(&core, request, 1).unwrap_err(),
            RequestViewErrorV1::Closed
        );
    }

    #[test]
    fn lease_sequence_exhaustion_clears_and_permanently_closes() {
        let (core, mut owner, request) = fixture();
        owner.capture(&core, request, 0).unwrap();
        owner.next_sequence = u64::MAX;
        assert_eq!(
            owner.capture(&core, request, 1).unwrap_err(),
            RequestViewErrorV1::Exhausted
        );
        assert!(owner.pending.is_empty());
        assert_eq!(owner.invalidate(), Err(RequestViewErrorV1::Closed));
    }

    #[test]
    fn owner_counter_reserves_exhaustion_and_never_reuses_an_id() {
        let counter = AtomicU64::new(u64::MAX - 1);
        assert_eq!(allocate_owner(&counter), Ok(u64::MAX - 1));
        for _ in 0..3 {
            assert_eq!(allocate_owner(&counter), Err(RequestViewErrorV1::Exhausted));
            assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
        }
        assert_eq!(
            allocate_owner(&AtomicU64::new(0)),
            Err(RequestViewErrorV1::Exhausted)
        );
    }

    #[test]
    fn clock_overflow_retains_no_view_and_does_not_mutate_core() {
        let (mut core, mut owner, request) = fixture();
        core.cancel_request(owner.session, request, 1).unwrap();
        let before = core.request_snapshot(owner.session, request).unwrap();
        assert_eq!(
            owner.capture(&core, request, u64::MAX).unwrap_err(),
            RequestViewErrorV1::Exhausted
        );
        assert!(owner.pending.is_empty());
        assert_eq!(
            core.request_snapshot(owner.session, request).unwrap(),
            before
        );
        let lease = owner.capture(&core, request, 2).unwrap();
        owner.consume(&core, lease, 3).unwrap();
    }
}

#[cfg(test)]
mod atomic_allocation_compatibility_tests {
    use super::{AtomicU64, Ordering, allocate_owner as allocate};
    use std::sync::{Barrier, Mutex};

    #[test]
    fn zero_and_final_identifier_follow_the_original_policy() {
        let zero = AtomicU64::new(0);
        assert!(allocate(&zero).is_err());
        assert_eq!(zero.load(Ordering::Relaxed), 0);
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
