use std::collections::{BTreeMap, BTreeSet};

use crate::model::{
    CapacityViolation, DelegationId, InstallationLimits, LedgerSnapshot, MAX_RECONCILIATION_BATCH,
    MAX_RETAINED_RESERVATIONS, ObservedAllocation, Reservation, ReservationId, ReservationRequest,
    ReservationStatus, TimeWindow,
};
use crate::quantity::{ResourceKind, ResourceVector};
use crate::store::LedgerError;

const MAX_LABEL_BYTES: usize = 512;
const RECOVERY_PREFIX: &str = "recovery/";

#[derive(Clone, Copy, Debug, Default)]
struct CapacityEvents {
    existing_starts: ResourceVector,
    existing_ends: ResourceVector,
    requested_starts: ResourceVector,
    requested_ends: ResourceVector,
}

/// The authoritative in-memory state loaded from the crash-safe journal.
///
/// Mutations are intentionally exposed through [`crate::LedgerStore`], which
/// persists and syncs the successor generation before returning it to callers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstallationResourceLedger {
    pub(crate) generation: u64,
    pub(crate) next_reservation_id: u64,
    pub(crate) limits: InstallationLimits,
    pub(crate) reconciliation_required: bool,
    pub(crate) clean_shutdown: bool,
    pub(crate) reservations: BTreeMap<ReservationId, Reservation>,
}

impl InstallationResourceLedger {
    /// Creates an empty installation ledger with validated capacity limits.
    ///
    /// Admission starts closed. Even a brand-new installation may already have
    /// live host consumers, so callers must durably apply one authoritative
    /// reconciliation before reserving or delegating capacity.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::HeadroomExceedsCapacity`] when protected
    /// headroom is larger than physical capacity in any resource dimension.
    pub fn new(limits: InstallationLimits) -> Result<Self, LedgerError> {
        validate_limits(limits)?;
        Ok(Self {
            generation: 0,
            next_reservation_id: 1,
            limits,
            reconciliation_required: true,
            clean_shutdown: false,
            reservations: BTreeMap::new(),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> LedgerSnapshot {
        LedgerSnapshot {
            generation: self.generation,
            limits: self.limits,
            reconciliation_required: self.reconciliation_required,
            reservations: self.reservations.clone(),
        }
    }

    /// Returns the minimum unreserved vector over the requested half-open
    /// window after preserving configured headroom.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::InvalidWindow`] for an empty or reversed window,
    /// or an arithmetic error if the loaded state violates its capacity
    /// invariants.
    pub fn available(&self, window: TimeWindow) -> Result<ResourceVector, LedgerError> {
        validate_window(window)?;
        let base = self
            .limits
            .capacity
            .checked_sub(self.limits.protected_headroom)
            .map_err(LedgerError::ArithmeticOverflow)?;
        let mut available = base;
        for tick in self.breakpoints(window) {
            if tick >= window.end {
                continue;
            }
            let used = self.usage_at(tick)?;
            let at_tick = base
                .checked_sub(used)
                .map_err(LedgerError::ArithmeticOverflow)?;
            available = available.component_min(at_tick);
        }
        Ok(available)
    }

    /// Performs the bounded/idempotency portion of reservation admission before
    /// [`crate::LedgerStore`] clones the complete retained state.
    pub(crate) fn preflight_reserve(
        &self,
        request: &ReservationRequest,
    ) -> Result<Option<Reservation>, LedgerError> {
        validate_request(request)?;

        if let Some(existing) = self.by_idempotency_key(&request.idempotency_key) {
            if reservation_matches(existing, request) {
                return Ok(Some(existing.clone()));
            }
            return Err(LedgerError::IdempotencyConflict(
                request.idempotency_key.clone(),
            ));
        }

        self.ensure_record_room(1)?;
        Ok(None)
    }

    pub(crate) fn reserve_unpersisted(
        &mut self,
        request: ReservationRequest,
    ) -> Result<Reservation, LedgerError> {
        if let Some(existing) = self.preflight_reserve(&request)? {
            return Ok(existing);
        }

        if self.reconciliation_required {
            return Err(LedgerError::ReconciliationRequired);
        }
        self.require_generation(request.expected_generation)?;
        self.check_capacity(request.window, request.resources)?;

        let new_generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;
        let id = ReservationId(self.next_reservation_id);
        self.next_reservation_id = self
            .next_reservation_id
            .checked_add(1)
            .ok_or(LedgerError::ReservationIdExhausted)?;
        let reservation = Reservation {
            id,
            idempotency_key: request.idempotency_key,
            owner: request.owner,
            class: request.class,
            window: request.window,
            resources: request.resources,
            status: ReservationStatus::Active,
            delegation_id: None,
            delegation_claim_generation: None,
            created_generation: new_generation,
            terminal_generation: None,
        };
        self.reservations.insert(id, reservation.clone());
        self.generation = new_generation;
        Ok(reservation)
    }

    pub(crate) fn release_unpersisted(
        &mut self,
        id: ReservationId,
        expected_generation: u64,
    ) -> Result<Reservation, LedgerError> {
        let Some(existing) = self.reservations.get(&id) else {
            return Err(LedgerError::ReservationNotFound(id));
        };
        if existing.status == ReservationStatus::Released {
            return Ok(existing.clone());
        }
        if existing.status == ReservationStatus::Delegated {
            return Err(LedgerError::ReservationDelegated(id));
        }
        self.require_generation(expected_generation)?;
        let new_generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;
        let reservation = self
            .reservations
            .get_mut(&id)
            .expect("reservation checked above");
        reservation.status = ReservationStatus::Released;
        reservation.terminal_generation = Some(new_generation);
        let result = reservation.clone();
        self.generation = new_generation;
        Ok(result)
    }

    pub(crate) fn delegate_unpersisted(
        &mut self,
        id: ReservationId,
        expected_generation: u64,
        delegation_id: DelegationId,
    ) -> Result<Reservation, LedgerError> {
        let Some(existing) = self.reservations.get(&id) else {
            return Err(LedgerError::ReservationNotFound(id));
        };
        match existing.status {
            ReservationStatus::Delegated if existing.delegation_id == Some(delegation_id) => {
                return Ok(existing.clone());
            }
            ReservationStatus::Delegated => return Err(LedgerError::DelegationConflict(id)),
            ReservationStatus::Released => return Err(LedgerError::ReservationNotActive(id)),
            ReservationStatus::Active => {}
        }
        if self.reconciliation_required {
            return Err(LedgerError::ReconciliationRequired);
        }
        self.require_generation(expected_generation)?;
        let new_generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;
        let reservation = self
            .reservations
            .get_mut(&id)
            .expect("reservation checked above");
        reservation.status = ReservationStatus::Delegated;
        reservation.delegation_id = Some(delegation_id);
        reservation.delegation_claim_generation = Some(expected_generation);
        let result = reservation.clone();
        self.generation = new_generation;
        Ok(result)
    }

    pub(crate) fn reconcile_unpersisted(
        &mut self,
        expected_generation: u64,
        observed_untracked: Vec<ObservedAllocation>,
    ) -> Result<Vec<Reservation>, LedgerError> {
        self.preflight_reconciliation(expected_generation, &observed_untracked)?;
        let new_generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;

        let mut recovered = Vec::with_capacity(observed_untracked.len());
        for observed in observed_untracked {
            let idempotency_key = format!("{RECOVERY_PREFIX}{}", observed.recovery_key);
            if let Some(existing) = self.by_idempotency_key(&idempotency_key) {
                // The preflight pass established exact equivalence.
                recovered.push(existing.clone());
                continue;
            }

            let id = ReservationId(self.next_reservation_id);
            self.next_reservation_id = self
                .next_reservation_id
                .checked_add(1)
                .ok_or(LedgerError::ReservationIdExhausted)?;
            let reservation = Reservation {
                id,
                idempotency_key,
                owner: observed.owner,
                class: observed.class,
                window: observed.window,
                resources: observed.resources,
                status: ReservationStatus::Active,
                delegation_id: None,
                delegation_claim_generation: None,
                created_generation: new_generation,
                terminal_generation: None,
            };
            self.reservations.insert(id, reservation.clone());
            recovered.push(reservation);
        }

        self.reconciliation_required = false;
        self.clean_shutdown = false;
        self.generation = new_generation;
        Ok(recovered)
    }

    /// Bounds and validates a complete reconciliation before any full-ledger
    /// clone or mutation. Exact duplicate observations consume one retained
    /// record and are returned once per input occurrence.
    pub(crate) fn preflight_reconciliation(
        &self,
        expected_generation: u64,
        observed_untracked: &[ObservedAllocation],
    ) -> Result<(), LedgerError> {
        if observed_untracked.len() > MAX_RECONCILIATION_BATCH {
            return Err(LedgerError::ReconciliationBatchTooLarge {
                actual: observed_untracked.len(),
                maximum: MAX_RECONCILIATION_BATCH,
            });
        }
        self.require_generation(expected_generation)?;

        let existing_by_key: BTreeMap<&str, &Reservation> = self
            .reservations
            .values()
            .map(|reservation| (reservation.idempotency_key.as_str(), reservation))
            .collect();
        let mut staged_by_key = BTreeMap::<String, &ObservedAllocation>::new();
        let mut additions = Vec::new();

        for observed in observed_untracked {
            validate_observed(observed)?;
            let idempotency_key = format!("{RECOVERY_PREFIX}{}", observed.recovery_key);
            validate_label("recovery idempotency key", &idempotency_key)?;

            if let Some(existing) = existing_by_key.get(idempotency_key.as_str()) {
                if reservation_matches_observed(existing, observed) {
                    continue;
                }
                return Err(LedgerError::IdempotencyConflict(idempotency_key));
            }
            if let Some(previous) = staged_by_key.get(&idempotency_key) {
                if observations_match(previous, observed) {
                    continue;
                }
                return Err(LedgerError::IdempotencyConflict(idempotency_key));
            }

            staged_by_key.insert(idempotency_key, observed);
            additions.push(observed);
        }

        self.ensure_record_room(additions.len())?;
        let additional_ids =
            u64::try_from(additions.len()).map_err(|_| LedgerError::ReservationIdExhausted)?;
        self.next_reservation_id
            .checked_add(additional_ids)
            .ok_or(LedgerError::ReservationIdExhausted)?;
        self.check_reconciliation_capacity(&additions)
    }

    pub(crate) fn begin_session_unpersisted(&mut self) -> Result<(), LedgerError> {
        // A clean application stop does not prove that files, devices, sockets,
        // clocks, or other host consumers stayed unchanged while the ledger was
        // offline. Every restart therefore closes admission until observation.
        self.reconciliation_required = true;
        self.clean_shutdown = false;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;
        Ok(())
    }

    pub(crate) fn mark_clean_unpersisted(&mut self) -> Result<(), LedgerError> {
        self.clean_shutdown = true;
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(LedgerError::GenerationExhausted)?;
        Ok(())
    }

    pub(crate) fn validate_loaded(&self) -> Result<(), LedgerError> {
        validate_limits(self.limits)?;
        if self.reservations.len() > MAX_RETAINED_RESERVATIONS {
            return Err(LedgerError::CorruptJournal(
                "reservation count exceeds the retained-record limit".into(),
            ));
        }
        let mut keys = BTreeSet::new();
        let mut maximum_id = 0_u64;
        let mut points = BTreeSet::new();
        for reservation in self.reservations.values() {
            validate_window(reservation.window)?;
            validate_label("idempotency key", &reservation.idempotency_key)?;
            validate_label("owner", &reservation.owner)?;
            if reservation.resources.is_zero() {
                return Err(LedgerError::EmptyReservation);
            }
            if !keys.insert(reservation.idempotency_key.as_str()) {
                return Err(LedgerError::CorruptJournal(
                    "duplicate idempotency key".into(),
                ));
            }
            if reservation.status != ReservationStatus::Released
                && reservation.terminal_generation.is_some()
            {
                return Err(LedgerError::CorruptJournal(
                    "active reservation has a terminal generation".into(),
                ));
            }
            if reservation.status == ReservationStatus::Released
                && reservation.terminal_generation.is_none()
            {
                return Err(LedgerError::CorruptJournal(
                    "released reservation lacks a terminal generation".into(),
                ));
            }
            if reservation.status != ReservationStatus::Delegated
                && (reservation.delegation_id.is_some()
                    || reservation.delegation_claim_generation.is_some())
            {
                return Err(LedgerError::CorruptJournal(
                    "non-delegated reservation has a delegation identity".into(),
                ));
            }
            if reservation.status == ReservationStatus::Delegated
                && (reservation.delegation_id.is_none()
                    || reservation.delegation_claim_generation.is_none())
            {
                return Err(LedgerError::CorruptJournal(
                    "delegated reservation lacks a delegation identity".into(),
                ));
            }
            if reservation
                .delegation_claim_generation
                .is_some_and(|generation| {
                    generation < reservation.created_generation || generation >= self.generation
                })
            {
                return Err(LedgerError::CorruptJournal(
                    "reservation has an invalid delegation claim generation".into(),
                ));
            }
            if reservation.id.0 == 0
                || reservation.created_generation == 0
                || reservation.created_generation > self.generation
            {
                return Err(LedgerError::CorruptJournal(
                    "reservation has an invalid ID or creation generation".into(),
                ));
            }
            if reservation.terminal_generation.is_some_and(|terminal| {
                terminal <= reservation.created_generation || terminal > self.generation
            }) {
                return Err(LedgerError::CorruptJournal(
                    "reservation has an invalid terminal generation".into(),
                ));
            }
            maximum_id = maximum_id.max(reservation.id.0);
            if reservation.status != ReservationStatus::Released {
                points.insert(reservation.window.start);
            }
        }
        if self.next_reservation_id <= maximum_id {
            return Err(LedgerError::CorruptJournal(
                "next reservation ID is not monotonic".into(),
            ));
        }
        for tick in points {
            let used = self.usage_at(tick)?;
            for kind in ResourceKind::ALL {
                let total = used
                    .get(kind)
                    .checked_add(self.limits.protected_headroom.get(kind));
                if total.is_none_or(|value| value > self.limits.capacity.get(kind)) {
                    return Err(LedgerError::CorruptJournal(format!(
                        "persisted reservations exceed {kind} at tick {tick}"
                    )));
                }
            }
        }
        Ok(())
    }

    fn require_generation(&self, expected: u64) -> Result<(), LedgerError> {
        if expected == self.generation {
            Ok(())
        } else {
            Err(LedgerError::StaleGeneration {
                expected,
                actual: self.generation,
            })
        }
    }

    fn ensure_record_room(&self, additional: usize) -> Result<(), LedgerError> {
        let proposed = self.reservations.len().checked_add(additional).ok_or(
            LedgerError::ReservationRecordLimitReached {
                maximum: MAX_RETAINED_RESERVATIONS,
            },
        )?;
        if proposed > MAX_RETAINED_RESERVATIONS {
            return Err(LedgerError::ReservationRecordLimitReached {
                maximum: MAX_RETAINED_RESERVATIONS,
            });
        }
        Ok(())
    }

    fn check_reconciliation_capacity(
        &self,
        additions: &[&ObservedAllocation],
    ) -> Result<(), LedgerError> {
        let mut events = BTreeMap::<u64, CapacityEvents>::new();
        for reservation in self
            .reservations
            .values()
            .filter(|reservation| reservation.status != ReservationStatus::Released)
        {
            add_capacity_events(
                &mut events,
                reservation.window,
                reservation.resources,
                false,
            )?;
        }
        for observed in additions {
            add_capacity_events(&mut events, observed.window, observed.resources, true)?;
        }

        let mut existing = ResourceVector::ZERO;
        let mut requested = ResourceVector::ZERO;
        for (tick, event) in events {
            existing = existing
                .checked_sub(event.existing_ends)
                .map_err(LedgerError::ArithmeticOverflow)?
                .checked_add(event.existing_starts)
                .map_err(LedgerError::ArithmeticOverflow)?;
            requested = requested
                .checked_sub(event.requested_ends)
                .map_err(LedgerError::ArithmeticOverflow)?
                .checked_add(event.requested_starts)
                .map_err(LedgerError::ArithmeticOverflow)?;
            for kind in ResourceKind::ALL {
                let already_reserved = existing.get(kind);
                let requested_value = requested.get(kind);
                let protected_headroom = self.limits.protected_headroom.get(kind);
                let capacity = self.limits.capacity.get(kind);
                let total = already_reserved
                    .checked_add(requested_value)
                    .and_then(|value| value.checked_add(protected_headroom));
                if total.is_none_or(|value| value > capacity) {
                    return Err(LedgerError::CapacityExceeded(CapacityViolation {
                        resource: kind,
                        tick,
                        capacity,
                        protected_headroom,
                        already_reserved,
                        requested: requested_value,
                    }));
                }
            }
        }
        Ok(())
    }

    fn by_idempotency_key(&self, key: &str) -> Option<&Reservation> {
        self.reservations
            .values()
            .find(|reservation| reservation.idempotency_key == key)
    }

    fn check_capacity(
        &self,
        window: TimeWindow,
        requested: ResourceVector,
    ) -> Result<(), LedgerError> {
        for tick in self.breakpoints(window) {
            if tick >= window.end {
                continue;
            }
            let used = self.usage_at(tick)?;
            for kind in ResourceKind::ALL {
                let already_reserved = used.get(kind);
                let requested_value = requested.get(kind);
                let protected_headroom = self.limits.protected_headroom.get(kind);
                let capacity = self.limits.capacity.get(kind);
                let total = already_reserved
                    .checked_add(requested_value)
                    .and_then(|value| value.checked_add(protected_headroom));
                if total.is_none_or(|value| value > capacity) {
                    return Err(LedgerError::CapacityExceeded(CapacityViolation {
                        resource: kind,
                        tick,
                        capacity,
                        protected_headroom,
                        already_reserved,
                        requested: requested_value,
                    }));
                }
            }
        }
        Ok(())
    }

    fn usage_at(&self, tick: u64) -> Result<ResourceVector, LedgerError> {
        let mut used = ResourceVector::ZERO;
        for reservation in self.reservations.values().filter(|reservation| {
            reservation.status != ReservationStatus::Released && reservation.window.contains(tick)
        }) {
            used = used
                .checked_add(reservation.resources)
                .map_err(LedgerError::ArithmeticOverflow)?;
        }
        Ok(used)
    }

    fn breakpoints(&self, window: TimeWindow) -> BTreeSet<u64> {
        let mut points = BTreeSet::from([window.start, window.end]);
        for reservation in self.reservations.values().filter(|reservation| {
            reservation.status != ReservationStatus::Released && reservation.window.overlaps(window)
        }) {
            points.insert(reservation.window.start.max(window.start));
            points.insert(reservation.window.end.min(window.end));
        }
        points
    }
}

fn validate_limits(limits: InstallationLimits) -> Result<(), LedgerError> {
    for kind in ResourceKind::ALL {
        if limits.protected_headroom.get(kind) > limits.capacity.get(kind) {
            return Err(LedgerError::HeadroomExceedsCapacity(kind));
        }
    }
    Ok(())
}

fn validate_window(window: TimeWindow) -> Result<(), LedgerError> {
    if window.start < window.end {
        Ok(())
    } else {
        Err(LedgerError::InvalidWindow(window))
    }
}

fn validate_request(request: &ReservationRequest) -> Result<(), LedgerError> {
    validate_window(request.window)?;
    validate_label("idempotency key", &request.idempotency_key)?;
    validate_label("owner", &request.owner)?;
    if request.resources.is_zero() {
        return Err(LedgerError::EmptyReservation);
    }
    Ok(())
}

fn validate_observed(observed: &ObservedAllocation) -> Result<(), LedgerError> {
    validate_window(observed.window)?;
    validate_label("recovery key", &observed.recovery_key)?;
    validate_label("owner", &observed.owner)?;
    if observed.resources.is_zero() {
        return Err(LedgerError::EmptyReservation);
    }
    Ok(())
}

fn validate_label(label: &'static str, value: &str) -> Result<(), LedgerError> {
    if value.is_empty() || value.len() > MAX_LABEL_BYTES {
        Err(LedgerError::InvalidLabel { label })
    } else {
        Ok(())
    }
}

fn reservation_matches(existing: &Reservation, request: &ReservationRequest) -> bool {
    existing.owner == request.owner
        && existing.class == request.class
        && existing.window == request.window
        && existing.resources == request.resources
}

fn reservation_matches_observed(existing: &Reservation, observed: &ObservedAllocation) -> bool {
    existing.owner == observed.owner
        && existing.class == observed.class
        && existing.window == observed.window
        && existing.resources == observed.resources
        && existing.status == ReservationStatus::Active
}

fn observations_match(left: &ObservedAllocation, right: &ObservedAllocation) -> bool {
    left.owner == right.owner
        && left.class == right.class
        && left.window == right.window
        && left.resources == right.resources
}

fn add_capacity_events(
    events: &mut BTreeMap<u64, CapacityEvents>,
    window: TimeWindow,
    resources: ResourceVector,
    requested: bool,
) -> Result<(), LedgerError> {
    let start = events.entry(window.start).or_default();
    if requested {
        start.requested_starts = start
            .requested_starts
            .checked_add(resources)
            .map_err(LedgerError::ArithmeticOverflow)?;
    } else {
        start.existing_starts = start
            .existing_starts
            .checked_add(resources)
            .map_err(LedgerError::ArithmeticOverflow)?;
    }

    let end = events.entry(window.end).or_default();
    if requested {
        end.requested_ends = end
            .requested_ends
            .checked_add(resources)
            .map_err(LedgerError::ArithmeticOverflow)?;
    } else {
        end.existing_ends = end
            .existing_ends
            .checked_add(resources)
            .map_err(LedgerError::ArithmeticOverflow)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ReservationClass;
    use crate::quantity::StorageBytes;

    fn ledger_at_record_limit() -> InstallationResourceLedger {
        let mut ledger = InstallationResourceLedger::new(InstallationLimits {
            capacity: ResourceVector {
                storage: StorageBytes(u64::MAX),
                ..ResourceVector::ZERO
            },
            protected_headroom: ResourceVector::ZERO,
        })
        .expect("valid limits");
        ledger.generation = 1;
        ledger.next_reservation_id =
            u64::try_from(MAX_RETAINED_RESERVATIONS).expect("test limit fits") + 1;
        for index in 0..MAX_RETAINED_RESERVATIONS {
            let id = ReservationId(u64::try_from(index).expect("test index fits") + 1);
            ledger.reservations.insert(
                id,
                Reservation {
                    id,
                    idempotency_key: format!("retained/{index}"),
                    owner: "local/test".into(),
                    class: ReservationClass::Storage,
                    window: TimeWindow { start: 0, end: 1 },
                    resources: ResourceVector {
                        storage: StorageBytes(1),
                        ..ResourceVector::ZERO
                    },
                    status: ReservationStatus::Active,
                    delegation_id: None,
                    delegation_claim_generation: None,
                    created_generation: 1,
                    terminal_generation: None,
                },
            );
        }
        ledger
    }

    #[test]
    fn retained_record_cap_preserves_exact_retry_and_rejects_new_state_atomically() {
        let mut ledger = ledger_at_record_limit();
        let exact = ReservationRequest {
            expected_generation: 0,
            idempotency_key: "retained/0".into(),
            owner: "local/test".into(),
            class: ReservationClass::Storage,
            window: TimeWindow { start: 0, end: 1 },
            resources: ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        };
        let before_retry = ledger.clone();
        assert_eq!(
            ledger.reserve_unpersisted(exact).expect("exact retry"),
            ledger.reservations[&ReservationId(1)]
        );
        assert_eq!(ledger, before_retry);

        let fresh = ReservationRequest {
            expected_generation: ledger.generation,
            idempotency_key: "fresh".into(),
            owner: "local/test".into(),
            class: ReservationClass::Storage,
            window: TimeWindow { start: 1, end: 2 },
            resources: ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        };
        let before_fresh = ledger.clone();
        assert!(matches!(
            ledger.reserve_unpersisted(fresh),
            Err(LedgerError::ReservationRecordLimitReached { maximum })
                if maximum == MAX_RETAINED_RESERVATIONS
        ));
        assert_eq!(ledger, before_fresh);

        ledger.reconciliation_required = true;
        let before_reconciliation = ledger.clone();
        let observed = ObservedAllocation {
            recovery_key: "new-live-consumer".into(),
            owner: "local/reconciler".into(),
            class: ReservationClass::Recovered,
            window: TimeWindow { start: 2, end: 3 },
            resources: ResourceVector {
                storage: StorageBytes(1),
                ..ResourceVector::ZERO
            },
        };
        assert!(matches!(
            ledger.reconcile_unpersisted(ledger.generation, vec![observed]),
            Err(LedgerError::ReservationRecordLimitReached { maximum })
                if maximum == MAX_RETAINED_RESERVATIONS
        ));
        assert_eq!(ledger, before_reconciliation);
    }
}
