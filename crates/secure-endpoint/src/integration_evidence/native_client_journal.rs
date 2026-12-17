//! Fixed journal dispatch inside the existing supervised completed-unlock lifetime.
use super::{
    CoreConversationListHandoffV1, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileLifecycleV1, Result, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{NativeProfileJournalReadV1, NativeProfileJournalV1};
use std::{future::poll_fn, task::Poll};
use wobbegong_secure_client_session::{CoreContactJournalHandoffV1, CoreContactJournalWorkV1};

const PAGES: usize = 2;

// Report only a fixed phase in the existing test diagnostic. The macro is a
// no-op outside the explicit native composition test build.
macro_rules! journal_phase {
    ($phase:literal) => {
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        super::PHASE.with(|phase| phase.set($phase));
    };
}

#[cfg(feature = "native-linux-authentication-host-evidence")]
#[path = "native_client_abandonment.rs"]
mod abandonment;

// Drop pending jobs and retained data before intake. Concrete readers precharge
// heap backing; the enclosing catalogue driver's fixed charge covers these slots.
pub(super) struct Journals {
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    abandonment: abandonment::Abandonment,
    read: Option<(usize, Box<NativeProfileJournalReadV1>)>,
    pages: [Option<Box<NativeProfileJournalV1>>; PAGES],
    handoff: CoreContactJournalHandoffV1,
}
impl Journals {
    pub(super) fn install(
        child: &mut LinuxClientAttachmentV1,
        catalogue: &CoreConversationListHandoffV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self> {
        let handoff = child
            .install_contact_journal_handoff(catalogue, desktop)
            .map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        let abandonment = abandonment::Abandonment::install(child, &handoff, desktop)?;
        Ok(Self {
            #[cfg(feature = "native-linux-authentication-host-evidence")]
            abandonment,
            read: None,
            pages: std::array::from_fn(|_| None),
            handoff,
        })
    }
    pub(super) fn check_handoff(&self) -> Result<()> {
        let current = self.handoff.is_current().map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        {
            self.abandonment.check_handoffs(current)
        }
        #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
        {
            current.then_some(()).ok_or(LOST)
        }
    }
    // Retirement observations permit only disposal. Whole-core checks below the
    // caller enforce the recorded native guards for every remaining populated slot.
    pub(super) fn collect(&mut self) -> Result<bool> {
        self.check_handoff()?;
        for slot in &mut self.pages {
            if let Some(page) = slot
                && !page.is_core_current().map_err(|_| LOST)?
            {
                *slot = None;
            }
        }
        self.check_handoff()?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        let abandonment_current = self.abandonment.collect()?;
        #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
        let abandonment_current = false;
        Ok(abandonment_current || self.pages.iter().any(Option::is_some))
    }
    pub(super) const fn pending(&self) -> bool {
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        let abandonment_pending = self.abandonment.pending();
        #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
        let abandonment_pending = false;
        self.read.is_some() || abandonment_pending
    }
    fn predecessor(&self, work: &CoreContactJournalWorkV1) -> Result<usize> {
        let mut found = None;
        for (index, page) in self.pages.iter().enumerate() {
            if let Some(page) = page
                && page.matches_continuation(work).map_err(|_| LOST)?
                && found.replace(index).is_some()
            {
                return Err(LOST);
            }
        }
        found.ok_or(LOST)
    }
    pub(super) fn take(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        journal_phase!("native-journal-take");
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if self.abandonment.operating() {
            return Ok(());
        }
        self.take_journal(child, native, intent, desktop)?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        {
            journal_phase!("native-journal-abandonment-take");
            self.abandonment
                .take(&mut self.pages, child, native, intent, desktop)?;
        }
        journal_phase!("native-journal-prepared");
        Ok(())
    }
    fn take_journal(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        journal_phase!("native-journal-pending-check");
        if self.read.is_some() {
            return Ok(());
        }
        journal_phase!("native-journal-request-take");
        let Some(work) = self.handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        journal_phase!("native-journal-slot-select");
        let slot = self.pages.iter().position(Option::is_none).ok_or(LOST)?;
        journal_phase!("native-journal-continuation-check");
        let read = if work.is_continuation().map_err(|_| LOST)? {
            journal_phase!("native-journal-predecessor-lookup");
            let parent = self.predecessor(&work)?;
            journal_phase!("native-journal-continuation-begin");
            self.pages[parent]
                .as_mut()
                .ok_or(LOST)?
                .begin_continuation_checked(child, native, intent, work, desktop)
                .map_err(|_| LOST)?
        } else {
            journal_phase!("native-journal-initial-page-check");
            if self.pages.iter().any(Option::is_some) {
                return Err(LOST);
            }
            journal_phase!("native-journal-initial-begin");
            native
                .begin_client_contact_journal_v1(child, intent, work, desktop)
                .map_err(|_| LOST)?
        };
        journal_phase!("native-journal-retain-read");
        self.read = Some((slot, Box::new(read)));
        Ok(())
    }
    pub(super) async fn poll(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        catalogue: &CoreConversationListHandoffV1,
    ) -> Result<()> {
        self.poll_journal(child, native, intent, desktop).await?;
        #[cfg(feature = "native-linux-authentication-host-evidence")]
        if self
            .abandonment
            .poll(child, native, intent, desktop)
            .await?
        {
            // The concrete consuming finish precedes destruction of old intake
            // and installation of a new issuer-bound journal/preview/request set.
            *self = Self::install(child, catalogue, desktop)?;
        }
        #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
        let _ = catalogue;
        Ok(())
    }
    async fn poll_journal(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let Some((slot, read)) = &mut self.read else {
            return Ok(());
        };
        let ready =
            poll_fn(|cx| Poll::Ready(read.poll_checked(cx, child, native, intent, desktop))).await;
        if let Poll::Ready(result) = ready {
            let target = self
                .pages
                .get_mut(*slot)
                .filter(|page| page.is_none())
                .ok_or(LOST)?;
            *target = Some(Box::new(result.map_err(|_| LOST)?));
            self.read = None;
            // A failed recording propagates out and destroys the whole driver.
            // No populated slot survives without its actual core's retained guards.
            target
                .as_mut()
                .ok_or(LOST)?
                .record_completion(child, native, intent, desktop)
                .map_err(|_| LOST)?;
        }
        Ok(())
    }
}
