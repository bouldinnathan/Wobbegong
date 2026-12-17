//! Sequence-bound delivery views with original source and output lifetimes.
use super::{
    After, BufferClassV1, CONTROL_NS, CoreDeliveryObservationWorkV1, CoreSessionErrorV1,
    DeliveryStateV1, LinuxCoreSessionV1, Rc, ReferenceKindV1, Result, State, UntrustedReferenceV1,
    UntrustedResponseV1, UntrustedViewV1, Zeroizing,
};
use crate::core_session::{CoreViewAgeV1, MS, RefusalV1, UntrustedViewScopeV1, ViewKindV1};

pub(super) struct Update {
    token: Zeroizing<[u8; 16]>,
    age: CoreViewAgeV1,
    deadline: u64,
    generation: u64,
    sequence: u64,
    announced: bool,
}

impl LinuxCoreSessionV1 {
    /// Record the next exact original operation's authenticated receipt-derived state.
    ///
    /// The fixed endpoint must supply state and restriction from the same completed
    /// scan, after a successful refresh transition. This does not authenticate a
    /// caller's value. Only checked output publication advances the peer sequence;
    /// original request/send clocks and the one-read reservation remain mandatory.
    /// # Errors
    /// Foreign/repeated/unrefreshed work, lost source, stale generation, unsupported
    /// state or exhausted sequence closes the core without granting output.
    pub fn record_owned_delivery_update(
        &mut self,
        work: &CoreDeliveryObservationWorkV1,
        delivery: DeliveryStateV1,
        mut native: channel::TlsOutputConstraintV1,
    ) -> Result<()> {
        self.run(|state| {
            work.remaining()?;
            let now = state.check()?;
            let c = state
                .delivery_completion
                .as_mut()
                .ok_or(CoreSessionErrorV1)?;
            if !Rc::ptr_eq(&c.guard.shared, &work.shared)
                || !Rc::ptr_eq(&c.guard.pending, &work.pending)
                || !c.refreshing
                || !c.published
                || c.ended.is_some()
                || c.update.is_some()
                || !c.update_settled
                || c.guard.pending.generation != state.generation
                || Rc::strong_count(&c.guard) != 1
                || !matches!(
                    delivery,
                    DeliveryStateV1::LocalQueued | DeliveryStateV1::RecipientAcknowledged
                )
                || c.sequence >= u64::MAX - 1
            {
                return Err(CoreSessionErrorV1);
            }
            // A historical authenticated acknowledgement cannot be rolled back.
            if c.delivery == DeliveryStateV1::RecipientAcknowledged && delivery != c.delivery {
                return Err(CoreSessionErrorV1);
            }
            c.guard.check()?;
            native.check_current().map_err(|_| CoreSessionErrorV1)?;
            let token = state.issuer.issue()?;
            let age = state
                .clock
                .capture_view(
                    &UntrustedViewScopeV1::new(*state.attachment, *token, state.generation)
                        .map_err(|_| CoreSessionErrorV1)?,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let deadline = now
                .checked_add(CONTROL_NS)
                .ok_or(CoreSessionErrorV1)?
                .min(c.guard.pending.deadline);
            native.check_current().map_err(|_| CoreSessionErrorV1)?;
            c.guard.check()?;
            let previous = c.guard.native.replace(native);
            c.guard.check()?;
            drop(previous);
            c.guard.check()?;
            c.delivery = delivery;
            c.refreshing = false;
            c.update_settled = false;
            c.update = Some(Update {
                token,
                age,
                deadline,
                generation: state.generation,
                sequence: c.sequence + 1,
                announced: false,
            });
            Ok(())
        })
    }
}

impl State {
    pub(in crate::core_session) fn advance_delivery_update(&mut self) -> Result<bool> {
        if self
            .delivery_completion
            .as_ref()
            .is_none_or(|c| c.ended.is_some() || c.update.is_none())
        {
            return Ok(false);
        }
        let now = self.check()?;
        let Some(c) = &mut self.delivery_completion else {
            return Ok(false);
        };
        if c.ended.is_some() {
            return Ok(false);
        }
        let Some(view) = &c.update else {
            return Ok(false);
        };
        c.guard.check()?;
        if now >= view.deadline {
            c.update = None;
            c.update_settled = true;
            if self
                .data
                .as_ref()
                .is_some_and(|out| matches!(out.after, After::DeliveryUpdateReady(_)))
            {
                self.data = None;
            }
            return Ok(true);
        }
        if view.announced || self.data.is_some() {
            return Ok(false);
        }
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ObservationUpdate {
                subscription_token: &c.token,
                sequence: view.sequence,
                view_token: &view.token,
                view_kind: ViewKindV1::DeliveryObservation,
                projection_generation: view.generation,
            },
            BufferClassV1::Data,
            view.deadline,
            After::DeliveryUpdateReady(view.sequence),
        )?;
        output.constraint = Some(c.fence(3)?);
        self.data = Some(output);
        Ok(true)
    }

    pub(in crate::core_session) fn cancel_unqueued_delivery_update(
        &mut self,
        now: u64,
        refusal: RefusalV1,
    ) -> Result<()> {
        let control = match self.data.as_ref().map(|out| out.after) {
            Some(After::DeliveryUpdateReady(_)) => None,
            Some(After::DeliveryUpdateDelivery(_, control)) => Some(control),
            _ => return Ok(()),
        };
        self.data = None;
        if let Some(control) = control {
            self.unavailable(control, refusal, now)?;
        }
        Ok(())
    }

    pub(in crate::core_session) fn after_delivery_update(&mut self, after: After) -> Result<bool> {
        let (sequence, ready) = match after {
            After::DeliveryUpdateReady(sequence) => (sequence, true),
            After::DeliveryUpdateDelivery(sequence, _) => (sequence, false),
            _ => return Ok(false),
        };
        let c = self
            .delivery_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        c.guard.check()?;
        if c.ended.is_some() || c.refreshing {
            return Err(CoreSessionErrorV1);
        }
        if ready {
            let view = c.update.as_mut().ok_or(CoreSessionErrorV1)?;
            if view.sequence != sequence
                || view.announced
                || sequence != c.sequence.checked_add(1).ok_or(CoreSessionErrorV1)?
            {
                return Err(CoreSessionErrorV1);
            }
            view.announced = true;
            c.sequence = sequence;
        } else {
            if sequence != c.sequence || c.update.is_some() || c.update_settled {
                return Err(CoreSessionErrorV1);
            }
            c.update_settled = true;
        }
        Ok(true)
    }

    pub(in crate::core_session) fn release_delivery_update(&mut self, token: &[u8; 16]) -> bool {
        let Some(c) = &mut self.delivery_completion else {
            return false;
        };
        if c.ended.is_none()
            && c.update
                .as_ref()
                .is_some_and(|v| v.announced && &*v.token == token)
        {
            c.update = None;
            c.update_settled = true;
            true
        } else {
            false
        }
    }

    pub(in crate::core_session) fn consume_delivery_update(
        &mut self,
        control: u64,
        token: &[u8; 16],
        now: u64,
    ) -> Result<bool> {
        let Some(c) = self.delivery_completion.as_mut().filter(|c| {
            c.ended.is_none()
                && c.update
                    .as_ref()
                    .is_some_and(|v| v.announced && &*v.token == token)
        }) else {
            return Ok(false);
        };
        c.guard.check()?;
        let view = c.update.take().ok_or(CoreSessionErrorV1)?;
        if self.data.is_some() {
            c.update_settled = true;
            self.unavailable(control, RefusalV1::Busy, now)?;
            return Ok(true);
        }
        let budget = self
            .clock
            .consume_core_view(view.age, control)
            .map_err(|_| CoreSessionErrorV1)?;
        let remaining =
            (view.deadline.saturating_sub(self.check()?) / MS).min(budget.remaining_age_ms());
        let c = self
            .delivery_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if remaining == 0 {
            c.update_settled = true;
            self.unavailable(control, RefusalV1::Expired, now)?;
            return Ok(true);
        }
        c.guard.check()?;
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: &view.token,
                projection_generation: view.generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::DeliveryObservation {
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &c.operation)
                        .map_err(|_| CoreSessionErrorV1)?,
                    delivery: c.delivery,
                },
            },
            BufferClassV1::Data,
            view.deadline,
            After::DeliveryUpdateDelivery(view.sequence, control),
        )?;
        output.constraint = Some(c.fence(4)?);
        self.data = Some(output);
        Ok(true)
    }
}
