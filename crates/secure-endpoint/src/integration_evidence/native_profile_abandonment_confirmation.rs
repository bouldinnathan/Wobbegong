//! One exact consumed preview retained for fresh authentication, never approval.
use super::super::super::super::unlock_attempt::AttemptOwner;
use super::{
    ContactJournalEntryV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileAbandonmentCheckV1, NativeProfileLifecycleV1, Result, RetainedCheck,
    TrustedDesktopWaylandV1,
};
use std::{fmt, mem};
use wobbegong_secure_client_session::CoreContactAbandonmentConfirmationWorkV1;
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_profile_abandonment_authentication.rs"]
mod authentication;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in super::super::super::super) use authentication::AuthenticationFence;
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_profile_abandonment_commit.rs"]
mod commit;
#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_profile_abandonment_retirement.rs"]
mod retirement;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(in crate::integration_evidence) use commit::ConfirmedAbandonment;

struct Confirmation {
    retained: RetainedCheck,
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    fresh: Option<super::super::super::super::abandonment_authentication::Handle>,
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    output_retirement: Option<retirement::Phase>,
    authentication: AttemptOwner,
    // Last: wrapper accounting survives actual native data destruction.
    work: CoreContactAbandonmentConfirmationWorkV1,
}
impl Confirmation {
    fn check(&self, native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1) -> Result<()> {
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if self.output_retirement == Some(retirement::Phase::Drained) {
            return self.check_retired(native, intent);
        }
        self.work
            .matches_preview(&self.retained.scope.core)
            .map_err(|_| LOST)?;
        self.work.check_completed_unlock(intent).map_err(|_| LOST)?;
        self.retained.check(native, intent)?;
        self.authentication
            .check_work(&self.work)
            .map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if let Some(fresh) = &self.fresh {
            fresh.check_work(&self.work).map_err(|_| LOST)?;
        }
        self.work.check_current().map_err(|_| LOST)
    }
}
impl NativeProfileAbandonmentCheckV1 {
    /// Move the same retained Prepared entry into its exact consumed core request.
    /// No replacement snapshot, deadline, credential receipt or success is accepted.
    /// Actual child/native/desktop checks bracket this one-way move.
    /// # Errors
    /// Unpublished/foreign/refused work, wrong original owners or original expiry.
    pub fn begin_confirmation(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        work: CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<NativeProfileAbandonmentConfirmationV1> {
        let result = (|| {
            self.retained
                .as_ref()
                .ok_or(LOST)?
                .scope
                .check_child(child, native, intent, desktop, true)?;
            let value = self.prepare_confirmation(native, intent, work)?;
            value.check_child(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super::super) fn prepare_confirmation(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<NativeProfileAbandonmentConfirmationV1> {
        let retained = self.retained.take().ok_or(LOST)?;
        retained.check(native, intent)?;
        work.matches_preview(&retained.scope.core)
            .map_err(|_| LOST)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        if mem::size_of::<Confirmation>()
            + mem::size_of::<NativeProfileAbandonmentConfirmationV1>()
            + 512
            > work.backing_limit()
        {
            return Err(LOST);
        }
        let value = NativeProfileAbandonmentConfirmationV1 {
            #[cfg(feature = "native-linux-authentication-host-evidence")]
            commit: None,
            confirmation: Some(Confirmation {
                retained,
                #[cfg(feature = "native-linux-authentication-host-evidence")]
                fresh: None,
                #[cfg(feature = "native-linux-authentication-host-evidence")]
                output_retirement: None,
                authentication: AttemptOwner::default(),
                work,
            }),
        };
        value
            .confirmation
            .as_ref()
            .ok_or(LOST)?
            .check(native, intent)?;
        Ok(value)
    }
}

/// The same retained native check and one-use original confirmation request.
///
/// Moving here neither copies the entry nor re-queries storage, renews clocks,
/// extends native ownership or revokes the original preview's output guards.
/// Fresh account authentication, explicit trusted confirmation and exact output
/// retirement precede the fixed `begin_commit` transition. Moving here alone
/// grants no dispatch or success; native completion grants no successful GUI view.
/// Refusal retains original data/backing until checked disposal and actual drop;
/// active drop abandons the core. Callback copies cannot be retracted.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileAbandonmentConfirmationV1;
/// fn duplicate(v: &NativeProfileAbandonmentConfirmationV1) -> NativeProfileAbandonmentConfirmationV1 { v.clone() }
/// ```
pub struct NativeProfileAbandonmentConfirmationV1 {
    confirmation: Option<Confirmation>,
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    commit: Option<commit::Commit>,
}
impl NativeProfileAbandonmentConfirmationV1 {
    fn cancel(&mut self) {
        self.confirmation = None;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if let Some(commit) = &mut self.commit {
            commit.cancel();
        }
    }
    /// Precharge the concrete fresh-authentication owner for this original work.
    /// This starts no service request, credential prompt, consent or mutation.
    /// The charge stays with this owner through actual worker/data destruction.
    /// # Errors
    /// Repetition, exhausted budgets or lost original child/native/request/desktop.
    pub fn reserve_authentication_backing(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            self.reserve_native_authentication(native, intent)?;
            self.check_child(child, native, intent, desktop)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
    pub(in super::super::super) fn reserve_native_authentication(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let mut value = self.confirmation.take().ok_or(LOST)?;
        value.check(native, intent)?;
        value
            .authentication
            .reserve_for(&value.work)
            .map_err(|_| LOST)?;
        value.check(native, intent)?;
        self.confirmation = Some(value);
        Ok(())
    }
    #[cfg(test)]
    pub(in super::super::super) fn fixture_attempt(&mut self) -> &mut AttemptOwner {
        &mut self.confirmation.as_mut().unwrap().authentication
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if let Some(commit) = &self.commit {
            return commit.check_child(child, native, intent, desktop);
        }
        let value = self.confirmation.as_ref().ok_or(LOST)?;
        value.check(native, intent)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if value.output_retirement == Some(retirement::Phase::Drained) {
            native.check_unlock_intent(child, intent, Some(&value.retained.scope.native.native))?;
            child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
            return value.check(native, intent);
        }
        value
            .retained
            .scope
            .check_child(child, native, intent, desktop, true)?;
        value.check(native, intent)
    }
    /// Borrow the exact original Prepared entry under actual child/native/desktop checks.
    /// This callback cannot authenticate, approve or dispatch. Any failure/unwind
    /// destroys this owner and revokes queued original-preview restrictions.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::{NativeProfileAbandonmentConfirmationV1, NativeProfileLifecycleV1, ContactJournalEntryV1};
    /// use wobbegong_secure_client_session::{LinuxClientAttachmentV1, CoreUnlockIntentV1, TrustedDesktopWaylandV1};
    /// fn escape<'a>(v: &'a mut NativeProfileAbandonmentConfirmationV1, child: &mut LinuxClientAttachmentV1,
    /// native: &NativeProfileLifecycleV1, intent: &CoreUnlockIntentV1, desktop: &TrustedDesktopWaylandV1) -> &'a ContactJournalEntryV1 {
    ///     v.with_prepared_entry(child, native, intent, desktop, |entry| entry).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Refused/retired request, original source release/expiry or owner substitution/loss.
    pub fn with_prepared_entry<R>(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<R> {
        let result = (|| {
            self.check_child(child, native, intent, desktop)?;
            let value = self.with_native_entry(native, intent, prepare)?;
            self.check_child(child, native, intent, desktop)?;
            Ok(value)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
    pub(in super::super::super) fn with_native_entry<R>(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        prepare: impl for<'a> FnOnce(&'a ContactJournalEntryV1) -> R,
    ) -> Result<R> {
        let value = self.confirmation.take().ok_or(LOST)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if value.output_retirement.is_some() {
            return Err(LOST);
        }
        value.check(native, intent)?;
        let result = prepare(value.retained.data.entry());
        value.check(native, intent)?;
        self.confirmation = Some(value);
        Ok(result)
    }
    /// Observe original-preview disposal, or the recorded outcome's disposal.
    /// False permits destruction only, never further data use or mutation.
    /// Keep a refused owner until false or enclosing core closure, then destroy it.
    /// # Errors
    /// Missing/abandoned owner or original active scope/input/clock loss.
    pub fn is_core_current(&self) -> Result<bool> {
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if let Some(commit) = &self.commit {
            return commit.is_core_current();
        }
        self.confirmation
            .as_ref()
            .ok_or(LOST)?
            .retained
            .scope
            .core
            .is_core_current()
            .map_err(|_| LOST)
    }
    /// Refuse without dropping original data/backing or prematurely revoking output.
    /// No further entry borrowing is permitted after refusal. A marked dispatch
    /// stays Indeterminate; already-started persistent work cannot be rolled back.
    /// # Errors
    /// Already refused/retired work, original source/request loss or expiry.
    pub fn refuse_unavailable(&mut self) -> Result<()> {
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if let Some(commit) = &mut self.commit {
            return commit.refuse();
        }
        self.confirmation
            .as_mut()
            .ok_or(LOST)?
            .work
            .refuse_unavailable()
            .map_err(|_| LOST)
    }
}
impl fmt::Debug for NativeProfileAbandonmentConfirmationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAbandonmentConfirmationV1([redacted])")
    }
}
