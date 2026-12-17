//! Exact preview bookkeeping. Native provenance and human verification are separate.
use super::{CoreContactComparisonReservationV1, Pending, Shared, WorkStatus};
use crate::{
    BufferClassV1, CoreSessionErrorV1,
    core_session::{After, LinuxCoreSessionV1, Outgoing, Phase, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedReferenceV1},
    response::{UntrustedResponseV1, UntrustedViewV1},
};
use std::{cell::Cell, fmt, mem, rc::Rc};
use zeroize::Zeroizing;

const FENCES: usize = 4;
const FENCE_BACKING: usize = 1024;

impl CoreContactComparisonReservationV1 {
    /// Fixed allowance for all four restrictions within post-parser backing.
    /// The concrete adapter must include this in its checked retained-phase bound.
    #[must_use]
    pub const fn output_backing_limit(&self) -> usize {
        FENCES * FENCE_BACKING
    }

    /// Reserve one of four lifetime-bounded data-free output restrictions.
    ///
    /// Shares the already charged fixed backing; dropping a fence never restores
    /// its slot. Neither the fence nor its charge prolongs request/native authority.
    /// Encoded records and their queued copies remain separately charged.
    /// # Errors
    /// Parser scratch not yet retired, original scope/input loss, expiry or all
    /// four slots already issued.
    pub fn reserve_output_fence(&self) -> Result<CoreContactComparisonOutputFenceV1> {
        self.check_current()?;
        let used = self.fences_issued.get();
        if used >= FENCES || self.scratch.is_some() {
            return Err(CoreSessionErrorV1);
        }
        self.fences_issued.set(used + 1);
        let fence = CoreContactComparisonOutputFenceV1 {
            pending: Rc::clone(&self.work.pending),
            shared: Rc::clone(&self.work.shared),
            failed: Cell::new(false),
            _memory: Rc::clone(&self.memory),
        };
        fence.check_current()?;
        Ok(fence)
    }

    /// Borrow the exact core-issued unpublished intent syntax, not authority.
    ///
    /// The fixed endpoint binds it to the actual retained comparison. Names are
    /// never caller-selected or recycled. Before/after checks do not undo copies
    /// or callback effects. No publication or successful completion occurs here.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreContactComparisonReservationV1;
    /// fn escape(r: &CoreContactComparisonReservationV1) -> &[u8; 16] {
    ///     r.with_reserved_intent(|name| name.opaque()).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Original request/input loss or expiry before/after preparation.
    pub fn with_reserved_intent<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        self.check_current()?;
        let name = UntrustedReferenceV1::new(ReferenceKindV1::Intent, &self.work.pending.intent)
            .map_err(|_| CoreSessionErrorV1)?;
        let value = prepare(name);
        self.check_current()?;
        Ok(value)
    }

    /// Observe only this exact preview's published, unreleased intent name.
    /// This snapshot grants neither confirmation nor native use permission.
    /// # Errors
    /// Original request/input loss or expiry.
    pub fn is_published_intent(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let published = self.work.pending.published.get() == Some(true)
            && reference.kind() == ReferenceKindV1::Intent
            && reference.opaque() == &*self.work.pending.intent;
        self.check_current()?;
        Ok(published)
    }
}

/// Fixed charged restriction on an exact comparison request, never authority.
/// Dropping/refusing its reservation revokes it without core/native polling.
/// Native constraints must retain their original weak native/desktop supervision.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactComparisonOutputFenceV1;
/// fn duplicate(value: &CoreContactComparisonOutputFenceV1) -> CoreContactComparisonOutputFenceV1 { value.clone() }
/// ```
pub struct CoreContactComparisonOutputFenceV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    failed: Cell<bool>,
    _memory: Rc<super::ComparisonMemory>,
}
impl CoreContactComparisonOutputFenceV1 {
    /// Bound for this complete enclosing native callback, including this fence.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        FENCE_BACKING
    }

    /// Observe the original request, immutable input, completed unlock and clocks.
    /// # Errors
    /// Owner/input loss, cancellation/refusal, expiry or any previous failed check.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() || self.pending.status.get() != WorkStatus::Held {
            self.failed.set(true);
            return Err(CoreSessionErrorV1);
        }
        let result = self.shared.remaining(&self.pending).map(|_| ());
        self.failed.set(result.is_err());
        result
    }
}
impl fmt::Debug for CoreContactComparisonOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactComparisonOutputFenceV1([redacted])")
    }
}

// No cycle: State owns guards; each guard retains Shared, never State.
pub(in crate::core_session) struct Completion {
    number: u64,
    name: Zeroizing<[u8; 16]>,
    safety: Zeroizing<[u8; 32]>,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: Option<bool>,
    retiring: bool,
    _memory: MetadataCharge,
}

impl LinuxCoreSessionV1 {
    /// Record only this exact retained comparison's literal preview and guards.
    ///
    /// Trusted-local bookkeeping, not native provenance, contact verification or
    /// authorization. The fixed endpoint supplies its actual retained snapshot,
    /// four narrowing guards and continuous child/desktop/native supervision.
    /// This records no contact pin and publishes no name before queued delivery.
    /// # Errors
    /// Foreign, repeated, stale or malformed completion; guard/budget failure.
    /// Failure closes this core. Consumer installation does not grant confirmation.
    pub fn record_owned_contact_comparison(
        &mut self,
        reservation: &CoreContactComparisonReservationV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            reservation.check_current()?;
            let shared = state.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let pending = &reservation.work.pending;
            if !Rc::ptr_eq(shared, &reservation.work.shared)
                || !shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1)?
                    .as_ref()
                    .is_some_and(|p| Rc::ptr_eq(p, pending))
                || state.contact_completion.is_some()
                || state.unlock_retiring
                || pending.completed.get()
                || !reservation.data_issued
                || reservation.scratch.is_some()
                || reservation.fences_issued.get() != FENCES
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::VerifyContact
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
            {
                return Err(CoreSessionErrorV1);
            }
            let UntrustedViewV1::ContactComparison {
                intent,
                safety_code,
            } = view
            else {
                return Err(CoreSessionErrorV1);
            };
            if intent.kind() != ReferenceKindV1::Intent || intent.opaque() != &*pending.intent {
                return Err(CoreSessionErrorV1);
            }
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let memory = pending
                .original
                .charge_core_work_metadata(mem::size_of::<Completion>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            reservation.check_current()?;
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(pending.deadline);
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            reservation.check_current()?;
            let [terminal, ready, delivery, retained] = constraints;
            state.contact_completion = Some(Completion {
                number: pending.number,
                name: Zeroizing::new(*pending.intent),
                safety: Zeroizing::new(**safety_code),
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: None,
                retiring: false,
                _memory: memory,
            });
            pending.completed.set(true);
            Ok(())
        })
    }
}

impl State {
    // Called only after the exact confirmation's two encrypted lanes drain.
    // Keep the original narrowing guard through this last active check.
    pub(super) fn retire_contact_comparison_output(&mut self, number: u64) -> Result<()> {
        self.check_contact_completion()?;
        let c = self.contact_completion.as_ref().ok_or(CoreSessionErrorV1)?;
        if c.number != number || c.published != Some(false) {
            return Err(CoreSessionErrorV1);
        }
        self.contact_completion = None;
        Ok(())
    }

    pub(in crate::core_session) fn check_contact_completion(&mut self) -> Result<()> {
        let Some(c) = &mut self.contact_completion else {
            return Ok(());
        };
        c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = pending.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != c.number
            || !pending.completed.get()
            || pending.published.get() != c.published
            || pending.intent != c.name
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(in crate::core_session) fn contact_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .contact_completion
            .as_mut()
            .filter(|c| after.request() == Some(c.number))
        else {
            return Ok(None);
        };
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        c.constraints[index]
            .take()
            .map(Some)
            .ok_or(CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn contact_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self.contact_completion.as_ref().ok_or(CoreSessionErrorV1)?;
        if c.number != request || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: view,
                projection_generation: generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::ContactComparison {
                    intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &c.name)
                        .map_err(|_| CoreSessionErrorV1)?,
                    safety_code: &c.safety,
                },
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request, control),
        )?;
        output.constraint = self.contact_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }

    pub(in crate::core_session) fn publish_contact(&mut self, number: u64) -> Result<()> {
        self.check_contact_completion()?;
        let c = self.contact_completion.as_mut().ok_or(CoreSessionErrorV1)?;
        if c.number != number || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .published
            .set(Some(true));
        c.published = Some(true);
        Ok(())
    }

    pub(in crate::core_session) fn contact_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.contact_completion.as_ref().is_some_and(|c| {
            !c.retiring
                && c.published == Some(true)
                && kind == ReferenceKindV1::Intent
                && token == &*c.name
        })
    }

    pub(in crate::core_session) fn contact_reference_count(&self) -> u16 {
        u16::from(
            self.contact_completion
                .as_ref()
                .is_some_and(|c| !c.retiring && c.published == Some(true)),
        )
    }

    pub(in crate::core_session) fn release_contact_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.contact_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_contact_completion()?;
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .published
            .set(Some(false));
        self.contact_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .published = Some(false);
        Ok(())
    }

    pub(super) fn collect_contact_completion(&mut self) -> Result<bool> {
        let confirming = self.contact_confirmation_retains_source()?;
        let Some(c) = &mut self.contact_completion else {
            return Ok(false);
        };
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after, After::Delivery(n, _) if n == c.number));
        if (c.published.is_none() && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published == Some(false) && request.is_none() && !confirming)
        {
            c.retiring = true;
        }
        if !c.retiring
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.after.request() == Some(c.number))
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(false);
        }
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = slot.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != c.number || !pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        pending.published.set(None);
        pending.status.set(WorkStatus::Collected);
        *slot = None;
        self.contact_completion = None;
        Ok(true)
    }
}
