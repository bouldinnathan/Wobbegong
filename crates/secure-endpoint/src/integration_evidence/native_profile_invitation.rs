//! Selected-native invitation issuance under one exact core request.
use super::{
    Binding, CatalogueScope, FirstDeviceUnlockStateV1, NativeProfileLifecycleErrorV1,
    NativeProfileLifecycleV1, Result,
};
use crate::integration_evidence::{CatalogueRead, NativeLifecycleErrorV1};
use std::{
    cell::Cell,
    future::Future,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
use wobbegong_secure_client_contract::command::ContactInvitationDirectionV1;
use wobbegong_secure_client_session::{
    CoreContactInvitationWorkV1, CoreUnlockIntentV1, LinuxClientAttachmentV1,
    TrustedDesktopWaylandV1,
};
use wobbegong_secure_identity::InviteDirectionV1;
use zeroize::Zeroizing;

const LOST: NativeProfileLifecycleErrorV1 = NativeProfileLifecycleErrorV1::Unavailable;
type Operation =
    Pin<Box<dyn Future<Output = std::result::Result<Zeroizing<Vec<u8>>, NativeLifecycleErrorV1>>>>;

// This is deliberately one-use and sticky: after the captured native source
// changes, the issued operation cannot be retried against a replacement.
struct NativeInvitationSource {
    read: CatalogueRead,
    failed: Cell<bool>,
}

impl NativeInvitationSource {
    fn new(controller: &super::super::NativeLifecycleControllerV1) -> Result<Self> {
        Ok(Self {
            read: CatalogueRead::new(controller).map_err(|_| LOST)?,
            failed: Cell::new(false),
        })
    }

    fn check(&self) -> Result<()> {
        if self.failed.get() || self.read.check_pending().is_err() {
            self.failed.set(true);
            return Err(LOST);
        }
        Ok(())
    }
}

/// One fixed selected-native invitation issue, never a native provider.
///
/// It captures the native controller's ordinary invitation future once. Each
/// poll rechecks the exact selected binding, actual completed unlock, child and
/// desktop before and after polling; the wrapped native future independently
/// fences its source revision, epoch and clock.
pub struct NativeProfileInvitationIssueV1 {
    operation: Option<Operation>,
    native: Weak<Binding>,
    source: NativeInvitationSource,
    work: Option<CoreContactInvitationWorkV1>,
}

impl NativeProfileLifecycleV1 {
    /// Start issuance for one exact accepted core request without polling it.
    /// # Errors
    /// Lost child, desktop, selected owner, source, completed unlock or request.
    pub fn begin_client_contact_invitation_v1(
        &self,
        child: &mut LinuxClientAttachmentV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactInvitationWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileInvitationIssueV1> {
        self.check_unlock_intent(child, intent, None)?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        let issue = NativeProfileInvitationIssueV1::prepare(self, intent, work)?;
        issue.check(child, self, intent, desktop)?;
        Ok(issue)
    }
}

impl NativeProfileInvitationIssueV1 {
    pub(super) fn prepare(
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactInvitationWorkV1,
    ) -> Result<Self> {
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let binding = native.check()?;
        intent
            .check_profile_owner(&binding.attachment)
            .map_err(|_| LOST)?;
        if native.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(LOST);
        }
        let direction = match work.direction().map_err(|_| LOST)? {
            ContactInvitationDirectionV1::Offer => InviteDirectionV1::Offer,
            ContactInvitationDirectionV1::Response => InviteDirectionV1::Response,
        };
        // Capture and verify the selected controller before starting its future.
        // `check_native` repeats this around every poll and result completion.
        let controller = native.controller.as_ref().ok_or(LOST)?;
        let source = NativeInvitationSource::new(controller)?;
        source.check()?;
        let operation: Operation =
            Box::pin(controller.issue_fresh_contact_invitation_file_v1(direction));
        let issue = Self {
            operation: Some(operation),
            native: Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
            source,
            work: Some(work),
        };
        issue.check_native(native, intent)?;
        Ok(issue)
    }

    pub(super) fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.source.check()?;
        let work = self.work.as_ref().ok_or(LOST)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        if self.operation.is_none()
            || !Weak::ptr_eq(
                &self.native,
                &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
            )
            || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        let binding = native.check()?;
        intent
            .check_profile_owner(&binding.attachment)
            .map_err(|_| LOST)?;
        CatalogueScope(self.native.clone()).check()?;
        self.source.check()?;
        work.check_completed_unlock(intent).map_err(|_| LOST)
    }

    fn check(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        native.check_unlock_intent(child, intent, Some(&self.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check_native(native, intent)
    }

    /// Poll the single captured native future and complete only its exact core work.
    /// # Errors
    /// Any source/owner/clock/child/desktop loss permanently refuses this issue.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<()>> {
        let result: Result<Poll<std::result::Result<Zeroizing<Vec<u8>>, NativeLifecycleErrorV1>>> =
            (|| {
                self.check(child, native, intent, desktop)?;
                let polled = self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx);
                self.check(child, native, intent, desktop)?;
                Ok(polled)
            })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(bytes))) => {
                let result = (|| {
                    self.check(child, native, intent, desktop)?;
                    let work = self.work.take().ok_or(LOST)?;
                    self.operation = None;
                    work.complete(bytes).map_err(|_| LOST)
                })();
                if result.is_err() {
                    self.operation = None;
                }
                Poll::Ready(result)
            }
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.operation = None;
                Poll::Ready(Err(LOST))
            }
        }
    }
}
