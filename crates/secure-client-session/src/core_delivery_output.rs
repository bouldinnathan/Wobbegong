//! Guarded installation of native-derived delivery state, never native provenance.
use super::{CoreDeliveryObservationWorkV1, Pending, Shared, Status};
use crate::{
    BufferClassV1, CoreSessionErrorV1,
    core_session::{
        After, CONTROL_NS, CommandKindV1, LinuxCoreSessionV1, Outgoing, Phase, Result, State,
    },
    retained::MetadataCharge,
};
use contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{DeliveryStateV1, ObservationEndReasonV1, UntrustedResponseV1, UntrustedViewV1},
};
use std::{
    cell::{Cell, RefCell},
    mem,
    rc::Rc,
};
use zeroize::Zeroizing;

#[path = "core_delivery_refresh.rs"]
mod refresh;
#[path = "core_delivery_updates.rs"]
mod updates;

struct Guard {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
    native: RefCell<channel::TlsOutputConstraintV1>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl Guard {
    fn check(&self) -> Result<()> {
        let result = (|| {
            if self.failed.get() || !self.pending.held.get() || !self.pending.completed.get() {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending)?;
            self.native
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .check_current()
                .map_err(|_| CoreSessionErrorV1)?;
            self.shared.remaining(&self.pending).map(|_| ())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}
struct Fence {
    guard: Rc<Guard>,
    _memory: MetadataCharge,
}
impl Fence {
    fn check(&self) -> std::result::Result<(), channel::TlsChannelErrorV1> {
        self.guard.check().map_err(|_| channel::TlsChannelErrorV1)
    }
}
pub(in crate::core_session) struct Completion {
    guard: Rc<Guard>,
    token: Zeroizing<[u8; 16]>,
    operation: Zeroizing<[u8; 16]>,
    delivery: DeliveryStateV1,
    issued: u8,
    published: bool,
    refreshing: bool,
    sequence: u64,
    update: Option<updates::Update>,
    update_settled: bool,
    ended: Option<(ObservationEndReasonV1, u64)>,
}
impl Completion {
    fn fence(&mut self, index: u8) -> Result<channel::TlsOutputConstraintV1> {
        self.guard.check()?;
        let bit = 1_u8
            .checked_shl(u32::from(index))
            .ok_or(CoreSessionErrorV1)?;
        if index >= 5 || self.issued & bit != 0 {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .guard
            .pending
            .original
            .charge_core_work_metadata(
                mem::size_of::<Fence>() + mem::size_of::<channel::TlsOutputConstraintV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.guard.check()?;
        self.issued |= bit;
        let fence = Fence {
            guard: Rc::clone(&self.guard),
            _memory: memory,
        };
        Ok(channel::TlsOutputConstraintV1::new(move || fence.check()))
    }
}

impl LinuxCoreSessionV1 {
    /// Install only this exact request's native-derived initial delivery state.
    /// The fixed endpoint must derive the state and restriction from the same
    /// authenticated receipt scan. This bookkeeping cannot establish provenance.
    /// Keep the work and original outcome alive until observation retirement.
    /// # Errors
    /// Foreign/repeated/stale work, wrong state, lost guard or insufficient backing
    /// closes the core. Publication occurs only at checked encrypted queue acceptance.
    pub fn record_owned_delivery_subscription(
        &mut self,
        work: &CoreDeliveryObservationWorkV1,
        delivery: DeliveryStateV1,
        mut native: channel::TlsOutputConstraintV1,
    ) -> Result<()> {
        self.run(|state| {
            work.remaining()?;
            if !matches!(
                delivery,
                DeliveryStateV1::LocalQueued | DeliveryStateV1::RecipientAcknowledged
            ) || state.unlock_retiring
                || state.delivery_completion.is_some()
                || work.pending.completed.get()
                || !Rc::ptr_eq(
                    state.delivery_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &work.shared,
                )
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(work.pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::ObserveDelivery
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
                || request.generation != work.pending.generation
            {
                return Err(CoreSessionErrorV1);
            }
            native.check_current().map_err(|_| CoreSessionErrorV1)?;
            let operation = work
                .shared
                .binding
                .with_operation(|r| Zeroizing::new(*r.opaque()))?;
            let token = state.issuer.issue()?;
            let memory = work
                .pending
                .original
                .charge_core_work_metadata(
                    mem::size_of::<Guard>() + mem::size_of::<Completion>() + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            work.remaining()?;
            state.capture_snapshot(index)?;
            let snapshot = state.requests[index]
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .snapshot
                .as_mut()
                .ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(work.pending.deadline);
            native.check_current().map_err(|_| CoreSessionErrorV1)?;
            work.remaining()?;
            work.pending.completed.set(true);
            let guard = Rc::new(Guard {
                shared: Rc::clone(&work.shared),
                pending: Rc::clone(&work.pending),
                native: RefCell::new(native),
                failed: Cell::new(false),
                _memory: memory,
            });
            guard.check()?;
            state.delivery_completion = Some(Completion {
                guard,
                token,
                operation,
                delivery,
                issued: 0,
                published: false,
                refreshing: false,
                sequence: 1,
                update: None,
                update_settled: true,
                ended: None,
            });
            Ok(())
        })
    }
}
impl State {
    pub(in crate::core_session) fn check_delivery_completion(&self) -> Result<()> {
        if let Some(c) = &self.delivery_completion {
            if let Some((_, deadline)) = c.ended {
                let now = c
                    .guard
                    .pending
                    .clock
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?
                    .current_time()
                    .map_err(|_| CoreSessionErrorV1)?;
                if now >= deadline {
                    return Err(CoreSessionErrorV1);
                }
            } else {
                if c.guard.pending.generation != self.generation {
                    return Err(CoreSessionErrorV1);
                }
                c.guard.check()?;
            }
        }
        Ok(())
    }
    pub(in crate::core_session) fn delivery_subscription_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .delivery_completion
            .as_mut()
            .filter(|c| after.request() == Some(c.guard.pending.number))
        else {
            return Ok(None);
        };
        if c.ended.is_some() {
            return Err(CoreSessionErrorV1);
        }
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        c.fence(index).map(Some)
    }
    pub(in crate::core_session) fn delivery_subscription_for_request(
        &mut self,
        index: usize,
        control: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        let number = request.number;
        let view = Zeroizing::new(*request.view);
        let generation = request.generation;
        self.delivery_subscription_view(number, control, &view, generation, remaining, deadline)
    }
    pub(in crate::core_session) fn delivery_subscription_view(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .delivery_completion
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if c.guard.pending.number != request
            || c.guard.pending.generation != generation
            || c.published
            || c.ended.is_some()
        {
            return Err(CoreSessionErrorV1);
        }
        c.guard.check()?;
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: view,
                projection_generation: generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::DeliverySubscription {
                    subscription_token: &c.token,
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &c.operation)
                        .map_err(|_| CoreSessionErrorV1)?,
                    delivery: c.delivery,
                },
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request, control),
        )?;
        output.constraint = self.delivery_subscription_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(in crate::core_session) fn publish_delivery_subscription(
        &mut self,
        number: u64,
    ) -> Result<()> {
        self.check_delivery_completion()?;
        let c = self
            .delivery_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if c.guard.pending.number != number || c.published || c.ended.is_some() || c.issued != 7 {
            return Err(CoreSessionErrorV1);
        }
        c.published = true;
        Ok(())
    }
    pub(in crate::core_session) fn stop_delivery_subscription(
        &mut self,
        token: &[u8; 16],
        now: u64,
    ) -> Result<bool> {
        let Some(c) = self
            .delivery_completion
            .as_mut()
            .filter(|c| c.published && c.ended.is_none() && &*c.token == token)
        else {
            return Ok(false);
        };
        c.guard.check()?;
        c.guard.pending.status.set(Status::Retired);
        c.guard.pending.collected.set(true);
        c.guard.failed.set(true);
        c.update = None;
        c.ended = Some((
            ObservationEndReasonV1::Stopped,
            now.checked_add(CONTROL_NS).ok_or(CoreSessionErrorV1)?,
        ));
        self.cancel_unqueued_delivery_update(now, crate::core_session::RefusalV1::Expired)?;
        Ok(true)
    }
    pub(in crate::core_session) fn advance_delivery_end(&mut self) -> Result<bool> {
        let Some(c) = &self.delivery_completion else {
            return Ok(false);
        };
        let Some((reason, deadline)) = c.ended else {
            return Ok(false);
        };
        self.check_delivery_completion()?;
        let Some(slot) = self.controls.iter().position(Option::is_none) else {
            return Ok(false);
        };
        self.controls[slot] = Some(Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ObservationEnded {
                subscription_token: &c.token,
                sequence: c.sequence.checked_add(1).ok_or(CoreSessionErrorV1)?,
                reason,
            },
            BufferClassV1::Control,
            deadline,
            After::None,
        )?);
        self.delivery_completion = None;
        Ok(true)
    }
    pub(in crate::core_session) fn delivery_subscription_count(&self) -> usize {
        if self.delivery_completion.is_some() {
            return 1;
        }
        self.delivery_handoff.as_ref().map_or(0, |shared| {
            shared
                .pending
                .try_borrow()
                .map_or(1, |p| usize::from(p.is_some()))
        })
    }
}
