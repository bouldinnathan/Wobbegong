//! Bounded passive observation bookkeeping; native source ownership is external.
use super::{
    After, BufferClassV1, CONTROL_NS, ControlDispositionV1, ControlKindV1, CoreSessionErrorV1,
    CoreViewAgeV1, LifecycleStateV1, LinuxCoreSessionV1, MS, Phase, RefusalV1, Result, State,
    UntrustedResponseV1, UntrustedViewScopeV1, UntrustedViewV1, VIEWS, ViewKindV1, Zeroizing, fmt,
};
use crate::clock::ProtocolClock;
use ::profiles::{NativeProfileAttachmentWatchV1, ProfileSelectionV1};
use contract::response::ObservationEndReasonV1;
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

pub(super) const OBSERVATIONS: usize = 2;

pub(super) struct Shared {
    alive: Cell<bool>,
    abandoned: Cell<bool>,
    taken: Cell<bool>,
    capture: Cell<Option<u64>>,
    capture_state: Cell<LifecycleStateV1>,
    refused: Cell<bool>,
    clock: RefCell<ProtocolClock>,
    watch: Rc<NativeProfileAttachmentWatchV1>,
    selection: ProfileSelectionV1,
    selection_revision: u64,
    work_deadline: u64,
    installed: Cell<bool>,
}
impl Shared {
    fn time(&self) -> Result<u64> {
        let result = self.check_time();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    fn check_time(&self) -> Result<u64> {
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        if self.abandoned.get() || (!self.installed.get() && now >= self.work_deadline) {
            return Err(CoreSessionErrorV1);
        }
        let observed = self.watch.observe().map_err(|_| CoreSessionErrorV1)?;
        if observed.selection() != Some(self.selection)
            || observed.selection_revision() != self.selection_revision
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(now)
    }
}

/// One exact passive installation sink, usable only by trusted endpoint code.
///
/// This is bookkeeping, not native state, source, human or publication authority.
/// The endpoint must independently hold and check its actual selected native
/// subscription before and after every capture and before driving core output.
/// Unlocked capture additionally needs this core's completed retained intent. No caller
/// tokens, timestamps, arbitrary state, callback provider or cleanup claim enter.
/// Dropping a live sink fails closed; core stop/replacement first retires it.
pub struct CoreLifecycleObservationV1 {
    shared: Rc<Shared>,
}
impl CoreLifecycleObservationV1 {
    /// Check the exact core lifetime, selection revision and original installation bound.
    /// False is normal core retirement; it never permits retargeting or reuse.
    /// # Errors
    /// Clock/process/namespace/selection loss or an abandoned installation.
    pub fn is_current(&self) -> Result<bool> {
        if !self.shared.alive.get() {
            return Ok(false);
        }
        self.shared.time()?;
        Ok(true)
    }
    /// Start the original five-second capture window BEFORE reading native state.
    /// The mutable borrow permits only one outstanding capture per sink.
    /// Dropping a pending capture records nothing and issues no wire names.
    /// # Errors
    /// Retired sink or failed original owner/clock fence.
    pub fn begin_capture(&mut self) -> Result<CoreLifecycleCaptureV1<'_>> {
        if !self.is_current()? {
            return Err(CoreSessionErrorV1);
        }
        let began = self.shared.time()?;
        Ok(CoreLifecycleCaptureV1 { owner: self, began })
    }
    /// Refuse an initial native subscription that could not be obtained.
    /// This accepts no caller result/state or authorization flag.
    /// # Errors
    /// Already installed, retired, captured or otherwise stale work.
    pub fn refuse_unavailable(self) -> Result<()> {
        if !self.is_current()? || self.shared.installed.get() || self.shared.capture.get().is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        self.shared.refused.set(true);
        self.shared.alive.set(false);
        Ok(())
    }
}
impl Drop for CoreLifecycleObservationV1 {
    fn drop(&mut self) {
        if self.shared.alive.get() {
            self.shared.abandoned.set(true);
        }
    }
}
impl fmt::Debug for CoreLifecycleObservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreLifecycleObservationV1([redacted])")
    }
}

/// Original capture-start accounting, not proof that a native read succeeded.
pub struct CoreLifecycleCaptureV1<'a> {
    owner: &'a mut CoreLifecycleObservationV1,
    began: u64,
}
impl CoreLifecycleCaptureV1<'_> {
    /// Record one actual nonterminal Locked projection after native owner checks.
    /// Trusted endpoint code must establish that condition independently.
    /// Latest-only coalescing cannot extend this capture's original deadline.
    /// # Errors
    /// Stale owner or expired capture; no previous capture is resurrected.
    pub fn record_locked(self) -> Result<()> {
        self.record(LifecycleStateV1::Locked)
    }

    /// Record the native unlocked projection for the exact completed core scope.
    /// This remains bookkeeping; the endpoint checks the real native owner
    /// before and after capture and before driving any output.
    /// # Errors
    /// Wrong core/selection, incomplete or retired intent, or stale capture.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub fn record_unlocked(self, intent: &super::unlock_intent::CoreUnlockIntentV1) -> Result<()> {
        if intent
            .check_completed_for(&self.owner.shared.watch, self.owner.shared.selection)
            .is_err()
        {
            self.owner.shared.abandoned.set(true);
            return Err(CoreSessionErrorV1);
        }
        self.record(LifecycleStateV1::Unlocked)
    }

    fn record(self, state: LifecycleStateV1) -> Result<()> {
        let result = (|| {
            if !self.owner.is_current()?
                || self.owner.shared.time()?
                    >= self
                        .began
                        .checked_add(CONTROL_NS)
                        .ok_or(CoreSessionErrorV1)?
            {
                return Err(CoreSessionErrorV1);
            }
            // Coalescing several native notices before core collection cannot
            // postpone the earliest still-pending capture's original bound.
            let began = self
                .owner
                .shared
                .capture
                .get()
                .map_or(self.began, |old| old.min(self.began));
            self.owner.shared.capture.set(Some(began));
            self.owner.shared.capture_state.set(state);
            Ok(())
        })();
        if result.is_err() {
            self.owner.shared.abandoned.set(true);
        }
        result
    }
}
impl fmt::Debug for CoreLifecycleCaptureV1<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreLifecycleCaptureV1([redacted])")
    }
}

pub(super) struct ObservationView {
    token: Zeroizing<[u8; 16]>,
    age: CoreViewAgeV1,
    generation: u64,
    deadline: u64,
    announced: bool,
    state: LifecycleStateV1,
}
pub(super) struct Observation {
    shared: Rc<Shared>,
    request: u64,
    token: Zeroizing<[u8; 16]>,
    published: bool,
    sequence: u64,
    install_deadline: Option<u64>,
    install_state: LifecycleStateV1,
    view: Option<ObservationView>,
    end: Option<(ObservationEndReasonV1, u64)>,
}
impl Observation {
    pub(super) fn unclaimed(&self) -> bool {
        self.shared.alive.get() && !self.shared.taken.get()
    }

    fn active(&self) -> bool {
        self.published && self.end.is_none()
    }
}

impl State {
    pub(super) fn observation_count(&self) -> usize {
        let count = self.observations.iter().flatten().count();
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let count = count + self.delivery_subscription_count();
        count
    }
    pub(super) fn begin_observation(&mut self, index: usize) -> Result<()> {
        let number = self.requests[index]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .number;
        let selection = self
            .profiles
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .observation_selection()?;
        let refusal = if selection.is_none() {
            Some(RefusalV1::Unavailable)
        } else if self.observation_count() == OBSERVATIONS || self.views() >= VIEWS {
            Some(RefusalV1::Limit)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            request.refusal = Some(refusal);
            request.phase = Phase::Terminal;
            return Ok(());
        }
        let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
        clock.completed().map_err(|_| CoreSessionErrorV1)?;
        let watch = self
            .profiles
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .work_watch()?;
        let observed = watch.observe().map_err(|_| CoreSessionErrorV1)?;
        let selection = selection.ok_or(CoreSessionErrorV1)?;
        if observed.selection() != Some(selection) {
            return Err(CoreSessionErrorV1);
        }
        let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
        let shared = Rc::new(Shared {
            alive: Cell::new(true),
            abandoned: Cell::new(false),
            taken: Cell::new(false),
            capture: Cell::new(None),
            capture_state: Cell::new(LifecycleStateV1::Locked),
            refused: Cell::new(false),
            clock: RefCell::new(clock),
            watch,
            selection,
            selection_revision: observed.selection_revision(),
            work_deadline: request.work_deadline,
            installed: Cell::new(false),
        });
        request.phase = Phase::NativePending;
        let i = self
            .observations
            .iter()
            .position(Option::is_none)
            .ok_or(CoreSessionErrorV1)?;
        self.observations[i] = Some(Observation {
            shared,
            request: number,
            token: self.issuer.issue()?,
            published: false,
            sequence: 1,
            install_deadline: None,
            install_state: LifecycleStateV1::Locked,
            view: None,
            end: None,
        });
        Ok(())
    }
    pub(super) fn check_observations(&mut self, now: u64) -> Result<()> {
        for i in 0..OBSERVATIONS {
            let Some(value) = &self.observations[i] else {
                continue;
            };
            if value.end.is_some_and(|(_, deadline)| now >= deadline) {
                return Err(CoreSessionErrorV1);
            }
            if value.shared.alive.get() {
                value.shared.time()?;
            }
            if !value.published
                && value
                    .install_deadline
                    .is_some_and(|deadline| now >= deadline)
            {
                self.end_observation(i, ObservationEndReasonV1::Expired, now)?;
            } else if let Some(value) = &mut self.observations[i]
                && value.view.as_ref().is_some_and(|view| now >= view.deadline)
            {
                value.view = None;
            }
        }
        Ok(())
    }
    pub(super) fn retire_observations(&mut self) {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.cancel_delivery_handoff();
        for value in self.observations.iter().flatten() {
            value.shared.alive.set(false);
        }
    }
    pub(super) fn end_observation(
        &mut self,
        i: usize,
        reason: ObservationEndReasonV1,
        now: u64,
    ) -> Result<()> {
        let cancelled_control = self.data.as_ref().and_then(|output| match output.after {
            After::ObservationDelivery(index, control) if index == i => Some(control),
            _ => None,
        });
        if let Some(control) = cancelled_control {
            self.unavailable(control, RefusalV1::Stale, now)?;
        }
        if self.data.as_ref().is_some_and(|output| {
            matches!(output.after,
                After::ObservationReady(index) | After::ObservationDelivery(index, _) if index == i
            )
        }) {
            self.data = None;
        }
        let Some(value) = &mut self.observations[i] else {
            return Ok(());
        };
        value.shared.alive.set(false);
        value.shared.capture.set(None);
        value.view = None;
        if value.end.is_some() {
            return Ok(());
        }
        if value.published {
            value.sequence = value.sequence.checked_add(1).ok_or(CoreSessionErrorV1)?;
            value.end = Some((
                reason,
                now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?,
            ));
        } else {
            let number = value.request;
            if let Ok(index) = self.index(number) {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.snapshot = None;
                request.refusal = Some(RefusalV1::Expired);
                if request.phase == Phase::NativePending {
                    request.phase = Phase::Terminal;
                }
            }
            self.observations[i] = None;
        }
        Ok(())
    }
    pub(super) fn end_all_observations(
        &mut self,
        reason: ObservationEndReasonV1,
        now: u64,
    ) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.cancel_delivery_handoff();
        for i in 0..OBSERVATIONS {
            self.end_observation(i, reason, now)?;
        }
        Ok(())
    }
    pub(super) fn discard_observation_install(&mut self, number: u64, now: u64) -> Result<()> {
        if let Some(i) = self.observations.iter().position(|entry| {
            entry
                .as_ref()
                .is_some_and(|v| v.request == number && !v.published)
        }) {
            self.end_observation(i, ObservationEndReasonV1::Expired, now)?;
        }
        Ok(())
    }
    pub(super) fn publish_observation(&mut self, number: u64) -> Result<()> {
        let value = self
            .observations
            .iter_mut()
            .flatten()
            .find(|v| v.request == number)
            .ok_or(CoreSessionErrorV1)?;
        if !value.shared.alive.get() || value.published || !value.shared.installed.get() {
            return Err(CoreSessionErrorV1);
        }
        value.shared.time()?;
        value.published = true;
        value.install_deadline = None;
        Ok(())
    }
    pub(super) fn collect_observations(&mut self) -> Result<bool> {
        let mut captures = [None; OBSERVATIONS];
        let mut changed = false;
        let mut progressed = false;
        for (i, entry) in self.observations.iter().enumerate() {
            let Some(value) = entry else {
                continue;
            };
            if value.end.is_none() {
                captures[i] = value.shared.capture.take();
                changed |= captures[i].is_some() && value.shared.installed.get();
            }
        }
        if changed {
            self.invalidate_observation_views()?;
            progressed = true;
        }
        for (i, capture) in captures.into_iter().enumerate() {
            let Some(value) = &self.observations[i] else {
                continue;
            };
            if value.end.is_some() {
                continue;
            }
            if value.shared.refused.get() {
                let index = self.index(value.request)?;
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.refusal = Some(RefusalV1::Unavailable);
                request.phase = Phase::Terminal;
                self.observations[i] = None;
                progressed = true;
                continue;
            }
            let Some(began) = capture else {
                continue;
            };
            let deadline = began.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?;
            let now = self.check()?;
            if now >= deadline {
                self.end_observation(i, ObservationEndReasonV1::Expired, now)?;
                continue;
            }
            let value = self.observations[i].as_ref().ok_or(CoreSessionErrorV1)?;
            let state = value.shared.capture_state.get();
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            if state != self.completed_lifecycle() {
                return Err(CoreSessionErrorV1);
            }
            if !value.shared.installed.get() {
                let index = self.index(value.request)?;
                self.capture_snapshot(index)?;
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                if let Some(snapshot) = &mut request.snapshot {
                    snapshot.deadline = snapshot.deadline.min(deadline);
                    let value = self.observations[i].as_mut().ok_or(CoreSessionErrorV1)?;
                    value.shared.installed.set(true);
                    value.install_deadline = Some(deadline);
                    value.install_state = state;
                } else {
                    self.end_observation(i, ObservationEndReasonV1::Expired, now)?;
                }
            } else if value.active() {
                if value.sequence >= u64::MAX - 1 {
                    self.end_observation(i, ObservationEndReasonV1::SequenceExhausted, now)?;
                    continue;
                }
                let token = self.issuer.issue()?;
                let age = self
                    .clock
                    .capture_view(
                        &UntrustedViewScopeV1::new(*self.attachment, *token, self.generation)
                            .map_err(|_| CoreSessionErrorV1)?,
                    )
                    .map_err(|_| CoreSessionErrorV1)?;
                let value = self.observations[i].as_mut().ok_or(CoreSessionErrorV1)?;
                value.sequence += 1;
                value.view = Some(ObservationView {
                    token,
                    age,
                    generation: self.generation,
                    deadline,
                    announced: false,
                    state,
                });
            }
            progressed = true;
        }
        Ok(progressed)
    }
    pub(super) fn invalidate_observation_views(&mut self) -> Result<()> {
        let now = self.check()?;
        let generation = self.generation.checked_add(1).ok_or(CoreSessionErrorV1)?;
        let deadline = now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?;
        let deadline = self
            .invalidation
            .as_ref()
            .map_or(deadline, |old| deadline.min(old.deadline));
        let control = self.data.as_ref().and_then(|out| match out.after {
            After::Delivery(_, control) | After::ObservationDelivery(_, control) => Some(control),
            _ => None,
        });
        if let Some(control) = control {
            self.unavailable(control, RefusalV1::Stale, now)?;
        }
        if self.data.as_ref().is_some_and(|out| {
            matches!(
                out.after,
                After::Delivery(..)
                    | After::ObservationDelivery(..)
                    | After::ObservationReady(_)
                    | After::Terminal(_, true)
            )
        }) {
            self.data = None;
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        let state = self.completed_lifecycle();
        #[cfg(not(feature = "linux-core-unlock-intent-evidence"))]
        let state = LifecycleStateV1::Locked;
        self.invalidation = Some(self.encode(
            UntrustedResponseV1::Invalidation {
                projection_generation: generation,
                state,
                terminal: false,
            },
            BufferClassV1::Invalidation,
            deadline,
            After::None,
        )?);
        self.clock.invalidate().map_err(|_| CoreSessionErrorV1)?;
        self.generation = generation;
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.invalidate_contact_request();
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        self.invalidate_contact_journal_request();
        for request in self.requests.iter_mut().flatten() {
            request.snapshot = None;
            #[cfg(feature = "linux-core-unlock-intent-evidence")]
            {
                request.history_reply = None;
            }
        }
        self.invalidate_observation_records(now)
    }
    pub(super) fn invalidate_observation_records(&mut self, now: u64) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        {
            self.cancel_unqueued_delivery_update(now, RefusalV1::Stale)?;
            self.cancel_delivery_handoff();
        }
        let control = self.data.as_ref().and_then(|out| match out.after {
            After::ObservationDelivery(_, control) => Some(control),
            _ => None,
        });
        if let Some(control) = control {
            self.unavailable(control, RefusalV1::Stale, now)?;
        }
        if self.data.as_ref().is_some_and(|out| {
            matches!(
                out.after,
                After::ObservationDelivery(..) | After::ObservationReady(_)
            )
        }) {
            self.data = None;
        }
        for i in 0..OBSERVATIONS {
            if self.observations[i]
                .as_ref()
                .is_some_and(|v| v.shared.installed.get() && !v.published)
            {
                self.end_observation(i, ObservationEndReasonV1::Expired, now)?;
            } else if let Some(value) = &mut self.observations[i] {
                value.view = None;
            }
        }
        Ok(())
    }
    pub(super) fn release_observation_view(&mut self, token: &[u8; 16]) -> bool {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.release_delivery_update(token) {
            return true;
        }
        for value in self.observations.iter_mut().flatten() {
            if value.active()
                && value
                    .view
                    .as_ref()
                    .is_some_and(|view| view.announced && &*view.token == token)
            {
                value.view = None;
                return true;
            }
        }
        false
    }
    pub(super) fn advance_observations(&mut self) -> Result<bool> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.advance_delivery_end()? {
            return Ok(true);
        }
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.advance_delivery_update()? {
            return Ok(true);
        }
        for i in 0..OBSERVATIONS {
            let Some(value) = &self.observations[i] else {
                continue;
            };
            if let Some((reason, deadline)) = value.end {
                if let Some(slot) = self.controls.iter().position(Option::is_none) {
                    self.controls[slot] = Some(Self::encode_parts(
                        &mut self.storage,
                        &self.attachment,
                        UntrustedResponseV1::ObservationEnded {
                            subscription_token: &value.token,
                            sequence: value.sequence,
                            reason,
                        },
                        BufferClassV1::Control,
                        deadline,
                        After::None,
                    )?);
                    self.observations[i] = None;
                    return Ok(true);
                }
            } else if self.data.is_none()
                && value.active()
                && let Some(view) = &value.view
                && !view.announced
            {
                self.data = Some(Self::encode_parts(
                    &mut self.storage,
                    &self.attachment,
                    UntrustedResponseV1::ObservationUpdate {
                        subscription_token: &value.token,
                        sequence: value.sequence,
                        view_token: &view.token,
                        view_kind: ViewKindV1::LifecycleObservation,
                        projection_generation: view.generation,
                    },
                    BufferClassV1::Data,
                    view.deadline,
                    After::ObservationReady(i),
                )?);
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn after_observation(&mut self, after: After) -> Result<bool> {
        match after {
            After::ObservationReady(i) => {
                self.observations[i]
                    .as_mut()
                    .ok_or(CoreSessionErrorV1)?
                    .view
                    .as_mut()
                    .ok_or(CoreSessionErrorV1)?
                    .announced = true;
                Ok(true)
            }
            After::ObservationDelivery(_, _) => Ok(true),
            _ => Ok(false),
        }
    }
    pub(super) fn consume_observation_install(
        &mut self,
        number: u64,
        i: usize,
        now: u64,
    ) -> Result<()> {
        let r = self.requests[i].as_mut().ok_or(CoreSessionErrorV1)?;
        r.view_attempted = true;
        let snapshot = r.snapshot.take();
        let request = r.number;
        let generation = r.generation;
        let token = Zeroizing::new(*r.view);
        let entry = self.observations.iter().position(|v| {
            v.as_ref()
                .is_some_and(|v| v.request == request && v.end.is_none())
        });
        let Some(snapshot) = snapshot else {
            self.discard_observation_install(request, now)?;
            return self.unavailable(number, RefusalV1::Expired, now);
        };
        if self.data.is_some() || entry.is_none() {
            self.discard_observation_install(request, now)?;
            return self.unavailable(number, RefusalV1::Busy, now);
        }
        let budget = self
            .clock
            .consume_core_view(snapshot.age, number)
            .map_err(|_| CoreSessionErrorV1)?;
        let now = self.check()?;
        let remaining = snapshot.deadline.saturating_sub(now) / MS;
        let remaining = remaining.min(budget.remaining_age_ms());
        if remaining == 0 {
            self.discard_observation_install(request, now)?;
            return self.unavailable(number, RefusalV1::Expired, now);
        }
        let value = self.observations[entry.ok_or(CoreSessionErrorV1)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        value.shared.time()?;
        self.data = Some(Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: number,
                view_token: &token,
                projection_generation: generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::LifecycleSubscription {
                    subscription_token: &value.token,
                    state: value.install_state,
                },
            },
            BufferClassV1::Data,
            snapshot.deadline,
            After::Delivery(request, number),
        )?);
        Ok(())
    }
    pub(super) fn consume_observation_view(
        &mut self,
        number: u64,
        token: &[u8; 16],
        now: u64,
    ) -> Result<()> {
        #[cfg(feature = "linux-core-unlock-intent-evidence")]
        if self.consume_delivery_update(number, token, now)? {
            return Ok(());
        }
        let Some(i) = self.observations.iter().position(|v| {
            v.as_ref().is_some_and(|v| {
                v.active()
                    && v.view
                        .as_ref()
                        .is_some_and(|view| view.announced && &*view.token == token)
            })
        }) else {
            return self.unavailable(number, RefusalV1::Stale, now);
        };
        let view = self.observations[i]
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .view
            .take()
            .ok_or(CoreSessionErrorV1)?;
        if self.data.is_some() {
            return self.unavailable(number, RefusalV1::Busy, now);
        }
        let budget = self
            .clock
            .consume_core_view(view.age, number)
            .map_err(|_| CoreSessionErrorV1)?;
        let remaining = view.deadline.saturating_sub(self.check()?) / MS;
        let remaining = remaining.min(budget.remaining_age_ms());
        if remaining == 0 {
            return self.unavailable(number, RefusalV1::Expired, now);
        }
        self.data = Some(self.encode(
            UntrustedResponseV1::ViewDelivery {
                control_number: number,
                view_token: &view.token,
                projection_generation: view.generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::LifecycleObservation {
                    state: view.state,
                    terminal: false,
                },
            },
            BufferClassV1::Data,
            view.deadline,
            After::ObservationDelivery(i, number),
        )?);
        Ok(())
    }
    pub(super) fn stop_observation(
        &mut self,
        number: u64,
        token: &[u8; 16],
        now: u64,
    ) -> Result<()> {
        let Some(i) = self
            .observations
            .iter()
            .position(|v| v.as_ref().is_some_and(|v| v.active() && &*v.token == token))
        else {
            return self.receipt(
                number,
                ControlKindV1::StopObservation,
                ControlDispositionV1::NoCurrentTarget,
                now,
            );
        };
        self.end_observation(i, ObservationEndReasonV1::Stopped, now)
    }
}

impl LinuxCoreSessionV1 {
    /// Take one exact accepted lifecycle installation, once, without doing I/O.
    /// Only the explicit profile-handoff constructor admits this work.
    /// The endpoint must retain a real native subscription and continuously check
    /// source/child ownership. This sink cannot supply arbitrary lifecycle state.
    /// # Errors
    /// Original work/registry/clock/attachment failure closes the core.
    pub fn take_lifecycle_observation(&mut self) -> Result<Option<CoreLifecycleObservationV1>> {
        self.run(|state| {
            for value in state.observations.iter().flatten() {
                if value.shared.alive.get() && !value.shared.taken.replace(true) {
                    value.shared.time()?;
                    return Ok(Some(CoreLifecycleObservationV1 {
                        shared: Rc::clone(&value.shared),
                    }));
                }
            }
            Ok(None)
        })
    }
}

#[cfg(test)]
#[path = "core_observation_tests.rs"]
mod tests;
