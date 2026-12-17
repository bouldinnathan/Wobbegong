//! Invitation issue driving inside the exact selected native-content lifetime.
use super::{
    CoreConversationListHandoffV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileInvitationIssueV1, NativeProfileLifecycleV1, Poll, Result,
    TrustedDesktopWaylandV1, poll_fn,
};
use wobbegong_secure_client_session::CoreContactInvitationHandoffV1;

/// One retained invitation route. It accepts only core-issued work and has no
/// path, provider, write or arbitrary-result input.
pub(super) struct Invitations {
    handoff: CoreContactInvitationHandoffV1,
    issue: Option<NativeProfileInvitationIssueV1>,
}

impl Invitations {
    pub(super) fn install(
        child: &mut LinuxClientAttachmentV1,
        catalogue: &CoreConversationListHandoffV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self> {
        let handoff = child
            .install_contact_invitation_handoff(catalogue, desktop)
            .map_err(|_| LOST)?;
        Ok(Self {
            handoff,
            issue: None,
        })
    }

    pub(super) fn check_handoff(&self) -> Result<()> {
        if !self.handoff.is_current().map_err(|_| LOST)? {
            return Err(LOST);
        }
        Ok(())
    }

    pub(super) fn pending(&self) -> bool {
        self.issue.is_some()
    }

    pub(super) fn take(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_handoff()?;
        if self.issue.is_some() {
            return Ok(());
        }
        let Some(work) = self.handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        self.issue = Some(
            native
                .begin_client_contact_invitation_v1(child, intent, work, desktop)
                .map_err(|_| LOST)?,
        );
        self.check_handoff()
    }

    pub(super) async fn poll(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let Some(issue) = &mut self.issue else {
            return Ok(());
        };
        let ready =
            poll_fn(|cx| Poll::Ready(issue.poll_checked(cx, child, native, intent, desktop))).await;
        if let Poll::Ready(result) = ready {
            result.map_err(|_| LOST)?;
            self.issue = None;
        }
        self.check_handoff()
    }
}
