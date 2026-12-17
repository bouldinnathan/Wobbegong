//! Keep exact original native draft accounting through output retirement.
use super::{CoreMessageSendWorkV1, CoreSessionErrorV1, Rc, Result};
use crate::{CoreMessageDraftDataChargeV1, CoreMessageDraftResourcesV1, CoreMessageDraftWorkV1};

impl CoreMessageSendWorkV1 {
    /// Match this send's actual original draft work, resources and native charge.
    /// Checks remain valid through this send's exact output drain; they do not
    /// restore draft input, publication, output or allocation APIs. The charge
    /// identifies accounting, not authenticated native data or permission to send.
    /// A fixed native adapter must retain the actual result behind this charge.
    ///
    /// # Errors
    /// Foreign/unissued charge or work, missing resources, parent/unlock loss,
    /// original expiry or retirement other than this send's completed drain.
    pub fn check_draft_native_data(
        &self,
        work: &CoreMessageDraftWorkV1,
        resources: &CoreMessageDraftResourcesV1,
        data: &CoreMessageDraftDataChargeV1,
    ) -> Result<()> {
        self.check_draft_resources(resources)?;
        if !Rc::ptr_eq(&self.shared.drafts, &work.shared)
            || !Rc::ptr_eq(&self.pending.source, &work.pending)
            || !work.data_issued
            || !Rc::ptr_eq(&work.memory, &data.memory)
        {
            return Err(CoreSessionErrorV1);
        }
        // check_draft_resources keeps every original private owner and clock
        // live, including after public draft APIs have been irreversibly revoked.
        self.check_draft_resources(resources)
    }
}
