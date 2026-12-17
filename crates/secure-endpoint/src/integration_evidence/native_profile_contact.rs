//! Exact-request selected-native comparison preparation, without confirmation.
use super::super::{CatalogueRead, ContactComparisonQuery};
use super::{
    Binding, FirstDeviceUnlockStateV1, NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
    Result,
};
use crate::integration_evidence::{
    ClientContactComparisonV1, NativeLifecycleErrorV1, client_contact::backing,
};
use std::{
    cell::Cell,
    fmt,
    future::Future,
    mem,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::{command::UntrustedReferenceV1, response::UntrustedViewV1};
use wobbegong_secure_client_session::{
    CoreContactComparisonOutputFenceV1, CoreContactComparisonReservationV1,
    CoreContactComparisonWorkV1, CoreContactConfirmationWorkV1, CoreUnlockIntentV1,
    LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};
use wobbegong_secure_identity::InviteDirectionV1;

const LOST: NativeProfileLifecycleErrorV1 = NativeProfileLifecycleErrorV1::Unavailable;
type Operation = Pin<
    Box<
        dyn Future<Output = std::result::Result<ClientContactComparisonV1, NativeLifecycleErrorV1>>,
    >,
>;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
macro_rules! confirmation_guard {
    ($result:expr, $phase:literal) => {
        $result.inspect_err(|_| {
            #[cfg(test)]
            eprintln!($phase);
        })
    };
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_profile_contact_prompt.rs"]
pub(super) mod prompt;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub(in crate::integration_evidence) use prompt::commit::ConfirmedContact;
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
pub use prompt::{
    NativeProfileContactPromptV1, NativeProfileConversationReadV1, NativeProfileConversationV1,
    NativeProfileSelectedDraftReadV1, NativeProfileSelectedDraftV1,
    NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1,
};

#[derive(Clone, Copy)]
struct PreparationContext {
    direction: InviteDirectionV1,
    bucket: u64,
}

struct Scope {
    native: Weak<Binding>,
    read: CatalogueRead,
    context: PreparationContext,
    core: CoreContactComparisonReservationV1,
}
impl Scope {
    fn check(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        response: bool,
    ) -> Result<()> {
        self.core.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.check_native_owner(native, intent)?;
        self.core.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.check_read(response)
    }

    fn check_native_owner(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        if !Weak::ptr_eq(
            &self.native,
            &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
        ) || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        super::CatalogueScope(self.native.clone()).check()
    }

    // The exact confirmation keeps the old input/history/request clocks after
    // core output retirement. It never revives this reservation's data or output
    // APIs, and it cannot substitute another native read or completed unlock.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    fn check_confirmation(
        &self,
        work: &CoreContactConfirmationWorkV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        confirmation_guard!(
            work.matches_comparison(&self.core).map_err(|_| LOST),
            "native-confirm-scope-comparison-before"
        )?;
        confirmation_guard!(
            work.check_completed_unlock(intent).map_err(|_| LOST),
            "native-confirm-scope-unlock-before"
        )?;
        confirmation_guard!(
            self.check_native_owner(native, intent),
            "native-confirm-scope-owner"
        )?;
        confirmation_guard!(self.check_read(true), "native-confirm-scope-read")?;
        confirmation_guard!(
            work.check_completed_unlock(intent).map_err(|_| LOST),
            "native-confirm-scope-unlock-after"
        )?;
        confirmation_guard!(
            work.matches_comparison(&self.core).map_err(|_| LOST),
            "native-confirm-scope-comparison-after"
        )
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    // Both private callers bracket this attachment check with their full native
    // check, including check_confirmation. Keep the potentially reentrant core
    // check inside those brackets without duplicating their ancestry traversal.
    fn check_confirmation_attachment(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        confirmation_guard!(
            native.check_unlock_intent(child, intent, Some(&self.native)),
            "native-confirm-scope-child-unlock"
        )?;
        confirmation_guard!(
            child.check_unlock_desktop(desktop).map_err(|_| LOST),
            "native-confirm-scope-desktop"
        )
    }

    fn check_read(&self, response: bool) -> Result<()> {
        let unlocked = || self.read.status.borrow().state == FirstDeviceUnlockStateV1::Unlocked;
        if !unlocked() {
            return Err(LOST);
        }
        if response {
            self.read.check_response()
        } else {
            self.read.check_pending()
        }
        .map_err(|_| LOST)?;
        if !unlocked() {
            return Err(LOST);
        }
        Ok(())
    }

    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        response: bool,
    ) -> Result<()> {
        self.check(native, intent, response)?;
        native.check_unlock_intent(child, intent, Some(&self.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check(native, intent, response)
    }
}

/// One fixed native comparison read of the exact accepted core input.
///
/// Immutable preparation direction/time are data checks, not a trusted clock or
/// human confirmation. No comparison intent, successful output, pin, CAS or send
/// is granted. The final ceremony must still supply its own trusted time policy.
/// Original request/upload BOOTTIME and native source/epoch/idle/read deadlines
/// remain effective before and after every checked poll. This read retains only
/// weak native selection/queue ownership and cannot extend custody or cleanup.
///
/// Dropping a queued read abandons the core immediately. Its memory-only charge
/// follows any candidate still owned by the native queue until actual destruction.
/// This does not acknowledge native cleanup. Enclosing supervision must continue
/// source/account/membership and actual child/desktop checks. Production is closed.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileContactReadV1;
/// fn duplicate(value: &NativeProfileContactReadV1) -> NativeProfileContactReadV1 { value.clone() }
/// ```
pub struct NativeProfileContactReadV1 {
    operation: Option<Operation>,
    scope: Option<Scope>,
}

impl NativeProfileLifecycleV1 {
    /// Prepare the exact accepted invite/history under this selected native owner.
    ///
    /// Construction does not enqueue work. `direction` and `current_bucket` are
    /// explicitly caller-supplied preparation context, not confirmation authority.
    /// The contact-ceremony supervisor supplies a fixed Offer direction and native
    /// OS preparation time. This component entry point retains explicit context.
    /// # Errors
    /// Foreign/lost child, native owner, completed unlock, input, original expiry,
    /// invalid signed candidate/context or exhausted existing data budget.
    pub fn begin_client_contact_comparison_v1(
        &self,
        child: &mut LinuxClientAttachmentV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactComparisonWorkV1,
        desktop: &TrustedDesktopWaylandV1,
        direction: InviteDirectionV1,
        current_bucket: u64,
    ) -> Result<NativeProfileContactReadV1> {
        self.check_unlock_intent(child, intent, None)?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        let read =
            NativeProfileContactReadV1::prepare(self, intent, work, direction, current_bucket)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check_child(child, self, intent, desktop, false)?;
        Ok(read)
    }
}

impl NativeProfileContactReadV1 {
    // Fixed component seam: no future, replacement candidate or authority flag.
    pub(super) fn prepare(
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactComparisonWorkV1,
        direction: InviteDirectionV1,
        bucket: u64,
    ) -> Result<Self> {
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        if native.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(LOST);
        }
        let core = backing::reserve(work).map_err(|_| LOST)?;
        let earlier = tokio::time::Instant::now();
        let deadline = earlier
            .checked_add(core.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        // Capture before potentially expensive canonical/cryptographic parsing.
        // Parsing cannot recapture a new source, epoch or native read deadline.
        let mut read =
            CatalogueRead::new(native.controller.as_ref().ok_or(LOST)?).map_err(|_| LOST)?;
        read.deadline = read.deadline.min(deadline);
        let mut scope = Scope {
            native: Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
            read,
            context: PreparationContext { direction, bucket },
            core,
        };
        scope.check(native, intent, false)?;
        let candidate = backing::prepare(&mut scope.core, direction, bucket).map_err(|_| LOST)?;
        scope.check(native, intent, false)?;
        let query = ContactComparisonQuery {
            candidate,
            direction,
            current_bucket: bucket,
        };
        let request = scope.read.clone();
        let operation = async move { request.execute_contact(Box::new(query)).await };
        backing::check_backing(
            &scope.core,
            mem::size_of_val(&operation)
                + mem::size_of::<Self>()
                + mem::size_of::<NativeProfileContactComparisonV1>()
                + 4096,
        )
        .map_err(|_| LOST)?;
        scope.check(native, intent, false)?;
        Ok(Self {
            operation: Some(Box::pin(operation)),
            scope: Some(scope),
        })
    }

    /// Poll the same fixed request under its actual child/desktop and original owners.
    /// No polling after completion can restart the operation. Every failure retires
    /// it permanently; current native custody is still required after return.
    /// # Errors
    /// Owner substitution/loss, original expiry, native refusal or cancelled data.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileContactComparisonV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            let result = self.poll_native(cx, native, intent);
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(data))) => {
                let result = self.finish(data).and_then(|value| {
                    value
                        .retained
                        .as_ref()
                        .ok_or(LOST)?
                        .scope
                        .check_child(child, native, intent, desktop, true)?;
                    Ok(value)
                });
                self.retire();
                Poll::Ready(result)
            }
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.retire();
                Poll::Ready(Err(LOST))
            }
        }
    }

    pub(super) fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<ClientContactComparisonV1>> {
        let result: Result<_> = (|| {
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check(native, intent, false)?;
            let result = self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx);
            self.scope
                .as_ref()
                .ok_or(LOST)?
                .check(native, intent, false)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(data))) => Poll::Ready(Ok(data)),
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.retire();
                Poll::Ready(Err(LOST))
            }
        }
    }

    pub(super) fn finish(
        &mut self,
        mut data: ClientContactComparisonV1,
    ) -> Result<NativeProfileContactComparisonV1> {
        self.operation = None;
        let mut scope = self.scope.take().ok_or(LOST)?;
        if scope.core.check_current().is_err() {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=core-current-initial");
            return Err(LOST);
        }
        scope.check_read(true).inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=reader-check-initial");
        })?;
        if data
            .candidate()
            .check_context(scope.context.direction, scope.context.bucket)
            .is_err()
        {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=candidate-context");
            return Err(LOST);
        }
        if scope.core.check_current().is_err() {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=core-current-confirmation");
            return Err(LOST);
        }
        scope.check_read(true).inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=reader-check-confirmation");
        })?;
        if backing::finish_preparation(
            &mut scope.core,
            &mut data,
            mem::size_of::<Retained>() + mem::size_of::<NativeProfileContactComparisonV1>() + 4096,
        )
        .is_err()
        {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=backing-preparation");
            return Err(LOST);
        }
        scope.check_read(true).inspect_err(|_| {
            #[cfg(test)]
            eprintln!("native-contact-finish-refusal=reader-check-final");
        })?;
        Ok(NativeProfileContactComparisonV1 {
            retained: Some(Retained {
                data,
                retirement: Retirement(Rc::new(Cell::new(false))),
                scope,
            }),
        })
    }

    fn retire(&mut self) {
        self.operation = None;
        self.scope = None;
    }
}

struct Retained {
    data: ClientContactComparisonV1,
    retirement: Retirement,
    scope: Scope,
}

struct Retirement(Rc<Cell<bool>>);
impl Drop for Retirement {
    fn drop(&mut self) {
        self.0.set(true);
    }
}
impl Retained {
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    fn check_confirmation(
        &self,
        work: &CoreContactConfirmationWorkV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        if self.retirement.0.get() {
            return Err(LOST);
        }
        let result = self.scope.check_confirmation(work, native, intent);
        if result.is_err() {
            self.retirement.0.set(true);
        }
        result
    }

    fn check(&self, native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1) -> Result<()> {
        if self.retirement.0.get() {
            return Err(LOST);
        }
        let result = self.scope.check(native, intent, true);
        if result.is_err() {
            self.retirement.0.set(true);
        }
        result
    }
}

// No result data, native owner or caller callback is captured here. The original
// reservation precharges at most four such restrictions, including their boxes.
struct Output {
    native: Weak<Binding>,
    read: CatalogueRead,
    revoked: Rc<Cell<bool>>,
    core: CoreContactComparisonOutputFenceV1,
}
impl Output {
    fn check(&self) -> Result<()> {
        let result = (|| {
            if self.revoked.get() {
                return Err(LOST);
            }
            self.core.check_current().map_err(|_| LOST)?;
            super::CatalogueScope(self.native.clone()).check()?;
            let unlocked = || self.read.status.borrow().state == FirstDeviceUnlockStateV1::Unlocked;
            if !unlocked() {
                return Err(LOST);
            }
            self.read.check_response().map_err(|_| LOST)?;
            if !unlocked() {
                return Err(LOST);
            }
            Ok(())
        })();
        if result.is_err() {
            self.revoked.set(true);
        }
        result
    }
}

/// One retained original comparison snapshot and its fixed preview-delivery join.
///
/// Borrowing checks the same child, desktop, completed unlock and weak native
/// selection before/after use. The fixed completion records only its own literal
/// safety-code preview and core-issued name under four charged output restrictions.
/// No raw extraction, replacement result, human approval or native mutation is
/// provided. Callback copies and effects cannot be retracted; the actual child,
/// desktop and enclosing account/source supervision remain mandatory.
/// Any failed ownership check or unwind drops the snapshot and abandons unfinished work.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileContactComparisonV1;
/// fn duplicate(value: &NativeProfileContactComparisonV1) -> NativeProfileContactComparisonV1 { value.clone() }
/// ```
pub struct NativeProfileContactComparisonV1 {
    retained: Option<Retained>,
}
impl NativeProfileContactComparisonV1 {
    /// Observe exact core disposal only; this never grants comparison-data use.
    /// The ordinary driver drops retained data only after a false observation.
    /// Native custody, child, desktop and payload checks remain on actual use.
    /// # Errors
    /// Missing retained owner, abandoned input/scope or original active expiry.
    pub fn is_core_current(&self) -> Result<bool> {
        self.retained
            .as_ref()
            .ok_or(LOST)?
            .scope
            .core
            .is_current()
            .map_err(|_| LOST)
    }

    /// Move this exact published comparison into its accepted pending ceremony.
    /// The name is consumed once by the core. No replacement candidate, deadline,
    /// trusted-time value, human receipt, verified contact or pin is accepted.
    /// # Errors
    /// Foreign/retired work, wrong child/native/desktop or original lifetime loss.
    pub fn begin_confirmation(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        work: CoreContactConfirmationWorkV1,
    ) -> Result<NativeProfileContactCeremonyV1> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let value = self.prepare_confirmation(native, intent, work)?;
            value.check_child(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    pub(super) fn prepare_confirmation(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactConfirmationWorkV1,
    ) -> Result<NativeProfileContactCeremonyV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        work.matches_comparison(&retained.scope.core)
            .map_err(|_| LOST)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        // Conservative wrapper accounting; the same data lease remains inside
        // Retained and no allocation, native query or fresh clock is introduced.
        if mem::size_of::<Ceremony>() + mem::size_of::<NativeProfileContactCeremonyV1>() + 512
            > work.backing_limit()
        {
            return Err(LOST);
        }
        let value = NativeProfileContactCeremonyV1 {
            ceremony: Some(Ceremony { retained, work }),
        };
        value.ceremony.as_ref().ok_or(LOST)?.check(native, intent)?;
        Ok(value)
    }

    /// Record this exact retained comparison's bounded preview in its actual core.
    ///
    /// Four charged narrowing guards follow terminal, ready, delivery and retained
    /// ownership. The core publishes its name only after checked encrypted queue
    /// acceptance. This is a preview, not human comparison or a contact pin.
    /// The contact-ceremony supervisor drives this fixed comparison consumer;
    /// successful confirmation/contact publication remains a separate join.
    /// # Errors
    /// Lost/foreign owner, original expiry, repeated recording or failed output.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            self.record_with(native, intent, |core, view, constraints| {
                child
                    .record_owned_contact_comparison(core, &view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
            self.check_child(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    // Component evidence uses actual encrypted core/client pipes, not public
    // child/desktop admission or native custody/human acceptance.
    #[cfg(test)]
    pub(super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.record_with(native, intent, |reservation, view, constraints| {
            core.record_owned_contact_comparison(reservation, &view, constraints)
                .map_err(|_| LOST)
        })
    }

    fn record_with(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        record: impl FnOnce(
            &CoreContactComparisonReservationV1,
            UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        let constraints = [
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
            self.native_output_constraint(native, intent)?,
        ];
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        let safety = retained.data.candidate().safety_code().to_bytes();
        retained
            .scope
            .core
            .with_reserved_intent(|name| {
                retained.check(native, intent)?;
                record(
                    &retained.scope.core,
                    UntrustedViewV1::ContactComparison {
                        intent: name,
                        safety_code: &safety,
                    },
                    constraints,
                )?;
                retained.check(native, intent)
            })
            .map_err(|_| LOST)??;
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(())
    }

    pub(super) fn native_output_constraint(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<TlsOutputConstraintV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        let core = retained
            .scope
            .core
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            native: retained.scope.native.clone(),
            read: retained.scope.read.clone(),
            revoked: Rc::clone(&retained.retirement.0),
            core,
        };
        output.check()?;
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let guard = TlsOutputConstraintV1::new(check);
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(guard)
    }

    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let retained = self.retained.as_ref().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .scope
            .check_child(child, native, intent, desktop, true)?;
        retained.check(native, intent)
    }

    /// Borrow only the comparison named by this core's published, unreleased intent.
    /// No new query, trusted time, confirmation or mutation occurs.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileContactComparisonV1, NativeProfileLifecycleV1, ClientContactComparisonV1};
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// use wobbegong_secure_client_contract::command::UntrustedReferenceV1;
    /// fn escape<'a>(value: &'a mut NativeProfileContactComparisonV1, child: &mut LinuxClientAttachmentV1,
    ///     native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1,
    ///     reference: &UntrustedReferenceV1<'_>) -> &'a ClientContactComparisonV1 {
    ///     value.with_checked_intent(child, native, intent, desktop, reference, |snapshot| snapshot).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Unpublished/wrong/released reference or original owner/native lifetime loss.
    pub fn with_checked_intent<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let value = self.with_native_intent(native, intent, reference, prepare)?;
            self.check_child(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    pub(super) fn with_native_intent<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        if !retained
            .scope
            .core
            .is_published_intent(reference)
            .map_err(|_| LOST)?
        {
            return Err(LOST);
        }
        let value = prepare(&retained.data);
        retained.check(native, intent)?;
        if !retained
            .scope
            .core
            .is_published_intent(reference)
            .map_err(|_| LOST)?
        {
            return Err(LOST);
        }
        self.retained = Some(retained);
        Ok(value)
    }

    /// Borrow data only under the original actual owners. No confirmation occurs.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileContactComparisonV1, NativeProfileLifecycleV1, ClientContactComparisonV1};
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// fn escape<'a>(value: &'a mut NativeProfileContactComparisonV1, child: &mut LinuxClientAttachmentV1,
    ///     native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1)
    ///     -> &'a ClientContactComparisonV1 {
    ///     value.with_checked_comparison(child, native, intent, desktop, |snapshot| snapshot).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Retired/substituted owner, input release, original expiry or native loss.
    pub fn with_checked_comparison<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            let value = self.with_native_comparison(native, intent, prepare)?;
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }

    pub(super) fn with_native_comparison<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        retained
            .data
            .candidate()
            .check_context(
                retained.scope.context.direction,
                retained.scope.context.bucket,
            )
            .map_err(|_| LOST)?;
        retained.check(native, intent)?;
        let value = prepare(&retained.data);
        retained.check(native, intent)?;
        self.retained = Some(retained);
        Ok(value)
    }

    /// Discard the snapshot and request only Unavailable, never success or a pin.
    /// # Errors
    /// Previously retired result, cancelled/expired request or lost core scope.
    pub fn refuse_unavailable(mut self) -> Result<()> {
        let Retained {
            data,
            retirement,
            scope,
        } = self.retained.take().ok_or(LOST)?;
        drop(data);
        drop(retirement);
        let Scope {
            native,
            read,
            context: _,
            core,
        } = scope;
        drop((native, read));
        core.refuse_unavailable().map_err(|_| LOST)
    }
}

struct Ceremony {
    retained: Retained,
    // Last: metadata/native-wrapper backing survives actual retained destruction.
    work: CoreContactConfirmationWorkV1,
}
impl Ceremony {
    fn check(&self, native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1) -> Result<()> {
        let result = (|| {
            self.work
                .matches_comparison(&self.retained.scope.core)
                .map_err(|_| LOST)?;
            self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
            self.retained.check(native, intent)?;
            self.work.check_current().map_err(|_| LOST)
        })();
        if result.is_err() {
            self.retained.retirement.0.set(true);
        }
        result
    }
}

/// Pending one-use comparison ceremony, not evidence of human verification.
///
/// Owns the same native snapshot, original core request and weak native fences.
/// Moving it here does not requery, copy inputs, renew deadlines or revoke queued
/// preview restrictions. A separate trusted prompt and fresh time/CAS join are
/// still required. The only terminal operation provided here is Unavailable.
/// Refusal keeps data and backing until orderly original-preview retirement and
/// actual destruction. Dropping an active owner abandons its core.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileContactCeremonyV1;
/// fn duplicate(value: &NativeProfileContactCeremonyV1) -> NativeProfileContactCeremonyV1 { value.clone() }
/// ```
pub struct NativeProfileContactCeremonyV1 {
    ceremony: Option<Ceremony>,
}
impl NativeProfileContactCeremonyV1 {
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let c = self.ceremony.as_ref().ok_or(LOST)?;
        c.check(native, intent)?;
        c.retained
            .scope
            .check_child(child, native, intent, desktop, true)?;
        c.check(native, intent)
    }

    /// Borrow the same snapshot under actual child/native/desktop checks.
    /// Copies and effects cannot be undone; this callback cannot approve or pin.
    /// Any failure or unwind destroys the owner and revokes sibling output guards.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileContactCeremonyV1, NativeProfileLifecycleV1, ClientContactComparisonV1};
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// fn escape<'a>(value: &'a mut NativeProfileContactCeremonyV1, child: &mut LinuxClientAttachmentV1,
    ///     native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1)
    ///     -> &'a ClientContactComparisonV1 {
    ///     value.with_checked_comparison(child, native, intent, desktop, |snapshot| snapshot).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Refused/retired work, wrong original owner, input release, expiry or native loss.
    pub fn with_checked_comparison<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let value = self.with_native_comparison(native, intent, prepare)?;
            self.check_child(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.ceremony = None;
        }
        result
    }

    pub(super) fn with_native_comparison<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&'a ClientContactComparisonV1) -> R,
    ) -> Result<R> {
        let c = self.ceremony.take().ok_or(LOST)?;
        c.check(native, intent)?;
        let value = prepare(&c.retained.data);
        c.check(native, intent)?;
        self.ceremony = Some(c);
        Ok(value)
    }

    /// Observe original-preview core retirement, without granting native/data use.
    /// Keep a refused owner until this returns false or the enclosing core closes.
    /// # Errors
    /// Missing/abandoned owner or original input/scope/clock failure.
    pub fn is_core_current(&self) -> Result<bool> {
        self.ceremony
            .as_ref()
            .ok_or(LOST)?
            .retained
            .scope
            .core
            .is_current()
            .map_err(|_| LOST)
    }

    /// Refuse without dropping data/backing or revoking queued preview guards early.
    /// No further comparison borrowing is permitted after refusal.
    /// # Errors
    /// Already refused/retired or original core/input lifetime loss.
    pub fn refuse_unavailable(&mut self) -> Result<()> {
        self.ceremony
            .as_mut()
            .ok_or(LOST)?
            .work
            .refuse_unavailable()
            .map_err(|_| LOST)
    }
}
impl fmt::Debug for NativeProfileContactCeremonyV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileContactCeremonyV1([redacted])")
    }
}

impl fmt::Debug for NativeProfileContactReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileContactReadV1([redacted])")
    }
}
impl fmt::Debug for NativeProfileContactComparisonV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileContactComparisonV1([redacted])")
    }
}

#[cfg(all(test, feature = "native-linux-contact-ceremony-prompt-evidence"))]
#[test]
fn complete_retained_contact_comparison_fits_fixed_core_charge() {
    // Four fixed 1-KiB output fences are included in finish_preparation's bound.
    let adapter =
        mem::size_of::<Retained>() + mem::size_of::<NativeProfileContactComparisonV1>() + 4096;
    let required = backing::maximum_finish_preparation_bound(adapter, 4 * 1024)
        .expect("bounded retained comparison size");
    let limit = 575 * 1024 + 512;
    assert!(
        required <= limit,
        "retained comparison requires {required} bytes, fixed core charge is {limit}"
    );
}
