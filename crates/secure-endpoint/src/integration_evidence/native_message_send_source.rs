//! Original immutable draft and weak native ancestry, without renewed authority.
use super::{
    CatalogueRead, Context, CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1,
    CoreMessageSendWorkV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileCatalogueV1, NativeProfileLifecycleV1, NativeProfileMessageSendV1, Poll,
    PreparedSend, Result, TrustedDesktopWaylandV1,
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use crate::integration_evidence::NativeProfileSelectedDraftV1;
use crate::integration_evidence::{ClientMessageDraftV1, NativeProfileMessageDraftV1};
use wobbegong_secure_client_session::{CoreMessageDraftDataChargeV1, CoreMessageDraftWorkV1};

pub(in crate::integration_evidence) struct SendSource<'a> {
    pub(in crate::integration_evidence) draft: &'a ClientMessageDraftV1,
    pub(in crate::integration_evidence) resources: &'a CoreMessageDraftResourcesV1,
    pub(in crate::integration_evidence) work: &'a CoreMessageDraftWorkV1,
    pub(in crate::integration_evidence) charge: &'a CoreMessageDraftDataChargeV1,
    pub(in crate::integration_evidence) read: &'a CatalogueRead,
}
impl SendSource<'_> {
    pub(in crate::integration_evidence) fn check(
        &self,
        work: &CoreMessageSendWorkV1,
        charge: &CoreMessageSendDataChargeV1,
    ) -> Result<()> {
        work.check_draft_native_data(self.work, self.resources, self.charge)
            .map_err(|_| LOST)?;
        work.check_native_data(charge).map_err(|_| LOST)?;
        work.check_retired_output().map_err(|_| LOST)?;
        self.read.check_response().map_err(|_| LOST)
    }
}

// Each variant owns the original retained draft, resources and native charge.
// No owned parent is added: releasing the original catalogue/selection revokes it.
pub(in crate::integration_evidence) enum SendOrigin {
    Catalogue(NativeProfileMessageDraftV1),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    Selected(NativeProfileSelectedDraftV1),
}
impl SendOrigin {
    pub(super) fn source(&self) -> Result<SendSource<'_>> {
        match self {
            Self::Catalogue(draft) => draft.send_source(),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            Self::Selected(draft) => draft.send_source(),
        }
    }
}

impl PreparedSend {
    pub(super) fn check_catalogue(
        &self,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check()?;
        #[allow(irrefutable_let_patterns)]
        let SendOrigin::Catalogue(draft) = &self.origin else {
            return Err(LOST);
        };
        draft.check_send_owner(catalogue, native, intent, &self.work.borrow(), &self.charge)?;
        self.check()
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn check_selected(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check()?;
        let SendOrigin::Selected(draft) = &self.origin else {
            return Err(LOST);
        };
        draft.check_send_owner(
            child,
            native,
            intent,
            desktop,
            &self.work.borrow(),
            &self.charge,
        )?;
        self.check()
    }
}

impl NativeProfileMessageSendV1 {
    /// Poll the fixed native commit with the original catalogue and live owners.
    /// Completion retains private commit evidence; it grants no GUI success or
    /// transmission. Keep this owner until outcome retirement/reconciliation.
    /// # Errors
    /// Any original loss, cancellation, foreign parent or native failure stops
    /// the child. An attempted operation remains uncertain, even on late failure.
    pub fn poll_catalogue_checked(
        &mut self,
        cx: &mut Context<'_>,
        catalogue: &NativeProfileCatalogueV1,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<()>> {
        let result: Result<_> = (|| {
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            catalogue.check(child, native, intent, desktop)?;
            let result = self.poll_component(cx, catalogue, native, intent);
            catalogue.check(child, native, intent, desktop)?;
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            _ => {
                self.cancel();
                child.request_stop();
                Poll::Ready(Err(LOST))
            }
        }
    }

    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    /// Poll the fixed native commit under the original selected conversation.
    /// Completion retains only private evidence, without delivery/output authority.
    /// # Errors
    /// Wrong origin or any original owner, source, clock, desktop or native loss.
    pub fn poll_selected_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<()>> {
        let result: Result<_> = (|| {
            self.shared()?
                .check_selected(child, native, intent, desktop)?;
            let result = self.poll_fixed(cx);
            self.shared()?
                .check_selected(child, native, intent, desktop)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            _ => {
                self.cancel();
                child.request_stop();
                Poll::Ready(Err(LOST))
            }
        }
    }

    pub(in crate::integration_evidence) fn poll_component(
        &mut self,
        cx: &mut Context<'_>,
        catalogue: &NativeProfileCatalogueV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<()>> {
        let result: Result<_> = (|| {
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            let result = self.poll_fixed(cx);
            self.shared()?.check_catalogue(catalogue, native, intent)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(()))) => Poll::Ready(Ok(())),
            _ => {
                self.cancel();
                Poll::Ready(Err(LOST))
            }
        }
    }
}
