//! Fixed actual committed-result join; no replacement result, consent or clock.
use super::{
    Cell, Commit, CommittedAbandonment, CoreUnlockIntentV1, Guard, LOST, LinuxClientAttachmentV1,
    NativeProfileAbandonmentConfirmationV1, NativeProfileLifecycleV1, Rc, Result,
    TrustedDesktopWaylandV1, Weak, mem,
};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::UntrustedViewV1;
use wobbegong_secure_client_session::{
    CoreContactAbandonmentOutcomeOutputFenceV1, CoreContactAbandonmentOutcomeResourcesV1,
};
#[path = "native_profile_abandonment_finish.rs"]
mod finish;

// The sole strong owner is the original Commit. Drop frees the boxed data even
// while weak callbacks retain this small allocation, covered by each fence charge.
pub(super) struct Retained {
    data: Box<Data>,
}
struct Data {
    outcome: CommittedAbandonment,
    recorded: Cell<bool>,
    // Last: wrapper accounting survives actual result destruction.
    resources: CoreContactAbandonmentOutcomeResourcesV1,
}
impl Retained {
    pub(super) fn is_core_current(&self) -> Result<bool> {
        self.data.resources.is_core_current().map_err(|_| LOST)
    }
    pub(super) fn check(&self) -> Result<()> {
        self.data.resources.check_current().map_err(|_| LOST)?;
        // retain_outcome checked the exact immutable entry and completed result
        // observation before moving either here. Neither is replaceable, and the
        // private authentication phase cannot return from ResultChecked to an
        // earlier phase. Cleanup/refusal revokes the original receipt and work.
        // Recheck all live restrictions once, rather than repeatedly comparing
        // those immutable entries through the same nested filesystem fences.
        self.data.outcome.original.check()?;
        self.data
            .outcome
            .original
            .mutation
            .check_entered()
            .map_err(|_| LOST)?;
        self.data.resources.check_current().map_err(|_| LOST)
    }
    fn constraint(this: &Rc<Self>) -> Result<TlsOutputConstraintV1> {
        this.check()?;
        // Charge the concrete callback before its allocation, retaining that
        // charge even after the native owner is gone and the weak link is stale.
        let core = this
            .data
            .resources
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            retained: Rc::downgrade(this),
            core,
            failed: Cell::new(false),
        };
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check)
            + mem::size_of::<TlsOutputConstraintV1>()
            + mem::size_of::<Retained>()
            + 512
            > limit
        {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        this.check()?;
        Ok(constraint)
    }
}

struct Output {
    retained: Weak<Retained>,
    core: CoreContactAbandonmentOutcomeOutputFenceV1,
    failed: Cell<bool>,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            self.retained.upgrade().ok_or(LOST)?.check()?;
            self.core.check_current().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
}

impl Commit {
    fn retain_outcome(&mut self) -> Result<()> {
        self.shared.check()?;
        if self.delivery.is_some() || self.operation.is_some() {
            return Err(LOST);
        }
        let outcome = self.outcome.take().ok_or(LOST)?;
        if !Rc::ptr_eq(&outcome.original, &self.shared) {
            return Err(LOST);
        }
        self.shared.check_outcome(&outcome.entry)?;
        let resources = {
            let original = self.shared.original.try_borrow().map_err(|_| LOST)?;
            original
                .fresh
                .as_ref()
                .ok_or(LOST)?
                .check_result_observation(&original.work)
                .map_err(|_| LOST)?;
            original
                .work
                .reserve_outcome_resources()
                .map_err(|_| LOST)?
        };
        if mem::size_of::<Retained>() + mem::size_of::<Data>() + 512 > resources.backing_limit() {
            return Err(LOST);
        }
        let retained = Rc::new(Retained {
            data: Box::new(Data {
                outcome,
                recorded: Cell::new(false),
                resources,
            }),
        });
        retained.check()?;
        self.delivery = Some(retained);
        Ok(())
    }
    fn record_with(
        &mut self,
        record: impl FnOnce(
            &CoreContactAbandonmentOutcomeResourcesV1,
            &UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        self.retain_outcome()?;
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        if retained.data.recorded.get() {
            return Err(LOST);
        }
        let constraints = [
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
        ];
        retained
            .data
            .resources
            .with_outcome_reference(|operation| {
                record(
                    &retained.data.resources,
                    &UntrustedViewV1::ContactAbandonmentOutcome { operation },
                    constraints,
                )
            })
            .map_err(|_| LOST)??;
        retained.data.recorded.set(true);
        retained.check()
    }
}

impl NativeProfileAbandonmentConfirmationV1 {
    /// Join this original operation's actual retained native result to its core.
    /// The completed result-account observation, original consent, source, child,
    /// desktop and all original clocks are required. No replacement result is
    /// accepted. Keep this owner through output and published-reference use.
    /// Four weak, charged restrictions guard terminal/ready/delivery/reference;
    /// queue acceptance alone does not prove that the peer consumed the outcome.
    /// # Errors
    /// Missing/repeated completion, original loss or exhausted output backing
    /// cancels this owner. A persisted write cannot be rolled back or retried.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        guard
            .owner
            .commit
            .as_mut()
            .ok_or(LOST)?
            .record_with(|resources, view, constraints| {
                child
                    .record_owned_abandonment_outcome(resources, view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(())
    }
    #[cfg(test)]
    pub(in super::super::super::super::super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        let commit = guard.owner.commit.as_mut().ok_or(LOST)?;
        commit.shared.check_native(native, intent)?;
        commit.record_with(|resources, view, constraints| {
            core.record_owned_abandonment_outcome(resources, view, constraints)
                .map_err(|_| LOST)
        })?;
        commit.shared.check_native(native, intent)?;
        guard.armed = false;
        Ok(())
    }
}
