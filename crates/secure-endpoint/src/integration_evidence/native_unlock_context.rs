//! Private retained request/check binding in the actual owned-child profile loop.
//! Concrete checked-account consumption; never a transferable unlock permit.
use super::{
    logind::{AttachmentMonitor, NativeLogindErrorV1, account::SessionAccount},
    profiles::{Binding, NativeProfileLifecycleV1},
};
use sha2::{Digest, Sha256};
use std::rc::Weak;
use wobbegong_secure_client_session::{CoreUnlockIntentV1, LinuxClientAttachmentV1};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;

#[cfg(feature = "native-linux-authentication-prompt-evidence")]
use crate::integration_evidence::NativePromptAccountCheckV1;

#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) enum PromptAdvance {
    Pending,
    Spent,
    Checked(NativePromptAccountCheckV1),
}

// Not Clone and no public constructor: the actual prompt observation and actual
// core ticket move together. Retaining this does not retain the native lease or
// grant custody/output admission. Only the explicit joined mode can consume it
// into the fixed selected-custody operation; ordinary completion is Unavailable.
#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) struct CheckedUnlock {
    bound: BoundUnlockIntent,
    receipt: NativePromptAccountCheckV1,
    deadline: std::time::Instant,
}

#[cfg(feature = "native-linux-authentication-prompt-evidence")]
impl CheckedUnlock {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn open(
        mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<OpeningUnlock> {
        if !self.check(child, native, monitor)? {
            return Err(LOST);
        }
        let operation = native
            .begin_authenticated_unlock(child, &self.bound.intent, self.deadline)
            .map_err(|_| LOST)?;
        if !self.check(child, native, monitor)? {
            return Err(LOST);
        }
        Ok(OpeningUnlock {
            checked: self,
            operation,
        })
    }

    pub(super) fn check(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<bool> {
        if !self.bound.check(child, native, monitor)? {
            return Ok(false);
        }
        let deadline = self
            .receipt
            .check_for(&self.bound.context, self.bound.account.username()?)
            .map_err(|_| LOST)?;
        self.deadline = self.deadline.min(deadline);
        if std::time::Instant::now() >= self.deadline {
            return Err(LOST);
        }
        // Recheck after receipt/account/clock work, with the same actual ticket,
        // selected owner and monitor; never recapture a newer request context.
        self.bound.check(child, native, monitor)
    }

    pub(super) fn refuse(
        mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<()> {
        if !self.check(child, native, monitor)? {
            return Err(LOST);
        }
        self.bound.refuse()?;
        #[cfg(test)]
        CONSUMED_CHECKS.with(|value| value.set(value.get().saturating_add(1).min(64)));
        Ok(())
    }
}

// The future is the fixed selected OpenExisting operation, with weak controller
// ownership. The enclosing attachment must close before this or native state is
// dropped: rejecting a buffered result is not rollback of already-open custody.
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(super) struct OpeningUnlock {
    checked: CheckedUnlock,
    operation: super::profiles::SelectedOpen,
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
impl OpeningUnlock {
    pub(super) fn check(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<()> {
        if self.checked.check(child, native, monitor)? {
            Ok(())
        } else {
            Err(LOST)
        }
    }

    pub(super) async fn poll(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<bool> {
        self.check(child, native, monitor)?;
        // Give the actual custody owner and I/O reactor a bounded scheduling
        // turn, even when outer source notifications remain immediately ready.
        // The original live scope is checked again before polling work.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        self.check(child, native, monitor)?;
        let ready = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(match self.operation.as_mut().poll(cx) {
                std::task::Poll::Pending => None,
                std::task::Poll::Ready(result) => Some(result),
            })
        })
        .await;
        self.check(child, native, monitor)?;
        match ready {
            None => Ok(false),
            Some(result) => {
                result.map_err(|_| LOST)?;
                Ok(true)
            }
        }
    }

    pub(super) fn complete(
        mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
        desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
    ) -> Result<BoundUnlockIntent> {
        self.check(child, native, monitor)?;
        native
            .record_authenticated_unlock(child, &self.checked.bound.intent, desktop)
            .map_err(|_| LOST)?;
        // Consume the original receipt once. Continued unlocked lifetime uses
        // the actual native idle/source/child scope, not a renewed credential.
        #[cfg(test)]
        CONSUMED_CHECKS.with(|value| value.set(value.get().saturating_add(1).min(64)));
        Ok(self.checked.bound)
    }
}

// One inline record per supervised attachment; it cannot keep a native lease
// alive. The core ticket continues charging its original retained allocation.
// Session properties come from the admitted source reply, never GUI metadata.
pub(super) struct BoundUnlockIntent {
    intent: CoreUnlockIntentV1,
    native: Weak<Binding>,
    context: Zeroizing<[u8; 32]>,
    account: SessionAccount,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    retirement_context: Zeroizing<[u8; 32]>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    retirement_selection: wobbegong_secure_repository_linux::ProfileSelectionV1,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    completed_scope: Option<wobbegong_secure_client_session::CoreCompletedUnlockV1>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    contents: Option<Box<super::client_content::Contents>>,
    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    prompt_started: bool,
    #[cfg(test)]
    _retirement: RetirementWitness,
}

impl BoundUnlockIntent {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn completed_intent(&self) -> &CoreUnlockIntentV1 {
        &self.intent
    }

    // Called only for the coordinator's actual completed native unlock, inside
    // its ordinary per-step source/child/desktop fences. Concrete content intake
    // is installed only after taking this exact completed scope once.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn check_completed(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
        desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        contact_owner: &super::contact_supervision::ContactOwner,
    ) -> Result<bool> {
        if !self.check(child, native, monitor)? {
            // Cancellation authorizes retirement only. Do not preserve a stale
            // completed lifetime while the actual owner is being locked/joined.
            self.completed_scope = None;
            self.contents = None;
            return Ok(false);
        }
        if self.completed_scope.is_none() && self.contents.is_none() {
            self.completed_scope = native
                .take_completed_unlock_scope(child, &self.intent, desktop)
                .map_err(|_| LOST)?;
            #[cfg(test)]
            if self.completed_scope.is_some() {
                COMPLETED_SCOPES.with(|count| count.set(count.get().saturating_add(1).min(64)));
            }
        }
        if let Some(scope) = self.completed_scope.take() {
            scope.check_current().map_err(|_| LOST)?;
            self.contents = Some(Box::new(
                super::client_content::Contents::install_configured(
                    scope,
                    child,
                    desktop,
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    contact_owner.clone(),
                )?,
            ));
        }
        if let Some(contents) = &mut self.contents {
            contents.check_between_owner_fences(child, native, &self.intent, desktop)?;
        }
        self.check(child, native, monitor)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) async fn advance_contents(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
        desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        contact_owner: &super::contact_supervision::ContactOwner,
    ) -> Result<()> {
        if !self.check_completed(
            child,
            native,
            monitor,
            desktop,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            contact_owner,
        )? {
            return Err(LOST);
        }
        if let Some(contents) = &mut self.contents {
            contents
                .advance_between_owner_fences(child, native, &self.intent, desktop)
                .await?;
        }
        if !self.check_completed(
            child,
            native,
            monitor,
            desktop,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            contact_owner,
        )? {
            return Err(LOST);
        }
        Ok(())
    }

    pub(super) fn capture(
        intent: CoreUnlockIntentV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<Self> {
        let owner = native
            .check_unlock_intent(child, &intent, None)
            .map_err(|_| LOST)?;
        let context = Zeroizing::new(Self::digest(&intent, monitor)?);
        let account = monitor.unlock_account()?;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let retirement_selection = intent.selection().map_err(|_| LOST)?;
        let bound = Self {
            intent,
            native: owner,
            context,
            account,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            retirement_context: Zeroizing::new(*monitor.unlock_context()?),
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            retirement_selection,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            completed_scope: None,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            contents: None,
            #[cfg(feature = "native-linux-authentication-prompt-evidence")]
            prompt_started: false,
            #[cfg(test)]
            _retirement: RetirementWitness,
        };
        if !bound.check(child, native, monitor)? {
            return Err(LOST);
        }
        #[cfg(test)]
        CAPTURED.with(|value| value.set(value.get().saturating_add(1).min(64)));
        Ok(bound)
    }

    // Called inside the same per-step native/source/child fences as profile work.
    // Core cancellation retires the operation; uncertainty closes the driver.
    pub(super) fn check(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<bool> {
        if !self.intent.is_current().map_err(|_| LOST)? {
            return Ok(false);
        }
        native
            .check_unlock_intent(child, &self.intent, Some(&self.native))
            .map_err(|_| LOST)?;
        if Self::digest(&self.intent, monitor)? != *self.context
            || monitor.unlock_account()? != self.account
        {
            return Err(LOST);
        }
        self.intent.check_current().map_err(|_| LOST)?;
        Ok(true)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn check_retiring(
        &self,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<()> {
        if self.intent.is_current().map_err(|_| LOST)?
            || !monitor.matches_retiring_unlock(&self.retirement_context, self.account)
        {
            return Err(LOST);
        }
        native
            .check_retiring_binding(&self.native, self.retirement_selection)
            .map_err(|_| LOST)
    }

    fn digest(intent: &CoreUnlockIntentV1, monitor: &AttachmentMonitor) -> Result<[u8; 32]> {
        // The unique checked core challenge also binds its original request and
        // deadline. Exact live ownership, not this copied digest, binds the
        // selected configuration. Authenticated repository identity remains a
        // later custody join; this must never be treated as proof of that join.
        let mut digest = Sha256::new();
        digest.update(b"wobbegong.native-preauthentication-unlock-context.v1\0");
        digest.update(Zeroizing::new(intent.challenge().map_err(|_| LOST)?).as_ref());
        digest.update(monitor.unlock_context()?);
        Ok(digest.finalize().into())
    }

    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(super) fn advance_prompt(
        &mut self,
        prompt: &super::unlock_prompt::PromptOwner,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<PromptAdvance> {
        let result = (|| {
            if !self.check(child, native, monitor)? {
                return Err(LOST);
            }
            if !self.prompt_started {
                // Sample Instant BEFORE the checked BOOTTIME remaining duration;
                // setup/scheduling delay can only shorten the original allowance.
                let earlier = std::time::Instant::now();
                let deadline = earlier
                    .checked_add(self.intent.remaining().map_err(|_| LOST)?)
                    .ok_or(LOST)?;
                #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
                {
                    if !prompt.advance_attempt(&self.context, self.account.uid(), deadline)? {
                        return Ok(PromptAdvance::Pending);
                    }
                    // A joined debit is a prerequisite, not authority. Retain
                    // the actual child/native/source/account/intent fence before
                    // consuming it and touching credential-process artifacts.
                    if !self.check(child, native, monitor)? {
                        return Err(LOST);
                    }
                }
                match prompt.start(
                    *self.context,
                    self.account.username()?,
                    self.account.uid(),
                    deadline,
                )? {
                    super::unlock_prompt::Start::NotConfigured => {
                        return Ok(PromptAdvance::Pending);
                    }
                    super::unlock_prompt::Start::Spent => return Ok(PromptAdvance::Spent),
                    super::unlock_prompt::Start::Started => self.prompt_started = true,
                }
            }
            if !self.check(child, native, monitor)? {
                return Err(LOST);
            }
            let checked = prompt.advance(&self.context)?;
            if !self.check(child, native, monitor)? {
                return Err(LOST);
            }
            Ok(match checked {
                Some(receipt) => PromptAdvance::Checked(receipt),
                None => PromptAdvance::Pending,
            })
        })();
        if result.is_err() {
            prompt.begin_cleanup();
        }
        result
    }

    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(super) fn bind_check(
        self,
        mut receipt: NativePromptAccountCheckV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        monitor: &AttachmentMonitor,
    ) -> Result<CheckedUnlock> {
        if !self.check(child, native, monitor)? {
            return Err(LOST);
        }
        let earlier = std::time::Instant::now();
        let deadline = earlier
            .checked_add(self.intent.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?
            .min(
                receipt
                    .check_for(&self.context, self.account.username()?)
                    .map_err(|_| LOST)?,
            );
        let mut checked = CheckedUnlock {
            bound: self,
            receipt,
            deadline,
        };
        if !checked.check(child, native, monitor)? {
            return Err(LOST);
        }
        #[cfg(test)]
        BOUND_CHECKS.with(|value| value.set(value.get().saturating_add(1).min(64)));
        Ok(checked)
    }

    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(super) fn retire_prompt(&self, prompt: &super::unlock_prompt::PromptOwner) {
        if self.prompt_started || cfg!(feature = "native-linux-core-attempt-composition-evidence") {
            prompt.begin_cleanup();
        }
    }

    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    pub(super) fn refuse(self) -> Result<()> {
        self.intent.refuse_unavailable().map_err(|_| LOST)
    }
}

#[cfg(test)]
thread_local! {
    static CAPTURED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static RETIRED: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static BOUND_CHECKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static CONSUMED_CHECKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, feature = "native-linux-core-unlock-composition-evidence"))]
thread_local! {
    // Actual issuance count only, never an input to runtime admission.
    static COMPLETED_SCOPES: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(all(
    test,
    feature = "native-linux-core-credential-composition-tests",
    feature = "native-linux-core-unlock-composition-evidence"
))]
pub(super) fn fixture_completed_scopes(reset: bool) -> u32 {
    COMPLETED_SCOPES.with(|count| if reset { count.replace(0) } else { count.get() })
}

#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
thread_local! {
    static HOLD_CONSUMPTION: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_hold_consumption(hold: bool) {
    HOLD_CONSUMPTION.with(|value| value.set(hold));
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_consumption_held() -> bool {
    HOLD_CONSUMPTION.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_check_counts(reset: bool) -> (u32, u32) {
    let counts = (
        BOUND_CHECKS.with(std::cell::Cell::get),
        CONSUMED_CHECKS.with(std::cell::Cell::get),
    );
    if reset {
        BOUND_CHECKS.with(|value| value.set(0));
        CONSUMED_CHECKS.with(|value| value.set(0));
    }
    counts
}
#[cfg(test)]
struct RetirementWitness;
#[cfg(test)]
impl Drop for RetirementWitness {
    fn drop(&mut self) {
        RETIRED.with(|value| value.set(value.get().saturating_add(1).min(64)));
    }
}
#[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
pub(super) fn fixture_counts(reset: bool) -> (u32, u32) {
    let counts = (
        CAPTURED.with(std::cell::Cell::get),
        RETIRED.with(std::cell::Cell::get),
    );
    if reset {
        CAPTURED.with(|value| value.set(0));
        RETIRED.with(|value| value.set(0));
    }
    counts
}
