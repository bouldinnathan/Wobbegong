//! Move only the original authenticated native cursor; retain original clocks.
use super::{
    ContactJournalRequestV1, CoreContactJournalWorkV1, CoreUnlockIntentV1, LOST,
    LinuxClientAttachmentV1, NativeProfileJournalReadV1, NativeProfileJournalV1,
    NativeProfileLifecycleV1, Result, Scope, TrustedDesktopWaylandV1,
};
impl NativeProfileJournalV1 {
    /// Continue this exact page with the request that consumed its published cursor.
    /// Old operation references must already be released. The successor inherits
    /// the native snapshot, source/epoch/idle/deadline and original core ceiling.
    /// Keep this predecessor until normal core/output retirement; no data extraction
    /// or replacement scan is exposed. This does not install an ordinary consumer.
    /// # Errors
    /// Foreign/lost owners, wrong/replayed predecessor, missing cursor, prior native
    /// loss, expired original clocks or exhausted backing retires the result.
    pub fn begin_continuation_checked(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactJournalWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileJournalReadV1> {
        let result = (|| {
            self.check_owners(child, native, intent, desktop)?;
            let read = self.prepare_continuation(native, intent, work)?;
            read.scope
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            self.check_owners(child, native, intent, desktop)?;
            Ok(read)
        })();
        if result.is_err() {
            self.retained = None;
        }
        result
    }
    pub(in super::super) fn prepare_continuation(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreContactJournalWorkV1,
    ) -> Result<NativeProfileJournalReadV1> {
        let mut source = self.retained.take().ok_or(LOST)?;
        source.check(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let core = work.reserve_journal_resources().map_err(|_| LOST)?;
        core.claim_continuation_from(&source.scope.core)
            .map_err(|_| LOST)?;
        let cursor = source.cursor.take().ok_or(LOST)?;
        let scope = Scope {
            core,
            fence: source.scope.fence.clone(),
        };
        let read = NativeProfileJournalReadV1::from_scope(
            scope,
            ContactJournalRequestV1::continue_from(cursor),
            native,
            intent,
        )?;
        source.check(native, intent)?;
        read.scope
            .as_ref()
            .ok_or(LOST)?
            .check(native, intent, false)?;
        self.retained = Some(source);
        Ok(read)
    }
}
