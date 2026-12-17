//! Concrete catalogue/message/draft/send dispatch inside the owned unlock lifetime.
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use super::profiles::NativeProfileInvitationIssueV1;
use super::{
    logind::NativeLogindErrorV1,
    profiles::{
        NativeProfileCatalogueReadV1, NativeProfileCatalogueV1, NativeProfileLifecycleV1,
        NativeProfileMessagePageV1, NativeProfileMessageReadV1,
    },
};
use std::{future::poll_fn, mem, task::Poll, time::Duration};
use wobbegong_secure_client_session::{
    CoreCompletedUnlockV1, CoreConversationListHandoffV1, CoreConversationListWorkV1,
    CoreMessageDraftHandoffV1, CoreMessagePageHandoffV1, CoreMessagePageWorkV1,
    CoreMessageSendHandoffV1, CoreRecoveryHandoffV1, CoreUnlockIntentV1, LinuxClientAttachmentV1,
    TrustedDesktopWaylandV1,
};

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;
const CATALOGUES: usize = 8;
const MESSAGES: usize = 2;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_client_journal.rs"]
mod journal;

#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
thread_local! {
    static PHASE: std::cell::Cell<&'static str> = const { std::cell::Cell::new("native-content-idle") };
    static PENDING_KIND: std::cell::Cell<&'static str> = const { std::cell::Cell::new("none") };
    static LAST_PENDING_KIND: std::cell::Cell<&'static str> = const { std::cell::Cell::new("none") };
    static SEND_STAGE_SAMPLE: std::cell::Cell<(&'static str, &'static str)> = const { std::cell::Cell::new(("absent", "entry")) };
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
fn sample_fixture_send_stage(slot: Option<&sends::Job>, point: &'static str) {
    let stage = match slot.map(sends::Job::phase) {
        None => "absent",
        Some(0) => "draining",
        Some(1) => "committing",
        Some(2) => "recorded",
        _ => "invalid",
    };
    SEND_STAGE_SAMPLE.with(|sample| sample.set((stage, point)));
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn report_fixture_send_stage() {
    // A last sample is not proof of the operation executing at failure. The
    // existing independent execution-phase marker must be retained alongside it.
    let (stage, point) = SEND_STAGE_SAMPLE.with(std::cell::Cell::get);
    eprintln!("native-send-stage={stage};sample={point}");
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
fn phase_with_pending_kind(phase: &'static str, kind: &'static str) -> &'static str {
    match (phase, kind) {
        ("native-content-schedule-wait", "catalogue") => "native-content-schedule-wait-catalogue",
        ("native-content-schedule-wait", "message") => "native-content-schedule-wait-message",
        ("native-content-schedule-wait", "draft") => "native-content-schedule-wait-draft",
        ("native-content-schedule-wait", "send") => "native-content-schedule-wait-send",
        ("native-content-schedule-wait", "journal") => "native-content-schedule-wait-journal",
        ("native-content-schedule-wait", "contact") => "native-content-schedule-wait-contact",
        ("native-content-checked", "catalogue") => "native-content-checked-last-pending-catalogue",
        ("native-content-checked", "message") => "native-content-checked-last-pending-message",
        ("native-content-checked", "draft") => "native-content-checked-last-pending-draft",
        ("native-content-checked", "send") => "native-content-checked-last-pending-send",
        ("native-content-checked", "journal") => "native-content-checked-last-pending-journal",
        ("native-content-checked", "contact") => "native-content-checked-last-pending-contact",
        _ => phase,
    }
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_phase() -> &'static str {
    let phase = PHASE.with(std::cell::Cell::get);
    let kind = if phase == "native-content-schedule-wait" {
        PENDING_KIND.with(std::cell::Cell::get)
    } else {
        LAST_PENDING_KIND.with(std::cell::Cell::get)
    };
    phase_with_pending_kind(phase, kind)
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_last_pending_kind() -> &'static str {
    LAST_PENDING_KIND.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
#[test]
fn fixture_schedule_wait_phase_uses_fixed_pending_kind_labels() {
    for (kind, expected) in [
        ("catalogue", "native-content-schedule-wait-catalogue"),
        ("message", "native-content-schedule-wait-message"),
        ("draft", "native-content-schedule-wait-draft"),
        ("send", "native-content-schedule-wait-send"),
        ("journal", "native-content-schedule-wait-journal"),
        ("contact", "native-content-schedule-wait-contact"),
        ("private", "native-content-schedule-wait"),
    ] {
        assert_eq!(
            phase_with_pending_kind("native-content-schedule-wait", kind),
            expected
        );
    }
    for (kind, expected) in [
        ("catalogue", "native-content-checked-last-pending-catalogue"),
        ("message", "native-content-checked-last-pending-message"),
        ("draft", "native-content-checked-last-pending-draft"),
        ("send", "native-content-checked-last-pending-send"),
        ("journal", "native-content-checked-last-pending-journal"),
        ("contact", "native-content-checked-last-pending-contact"),
    ] {
        assert_eq!(
            phase_with_pending_kind("native-content-checked", kind),
            expected
        );
    }
    assert_eq!(
        phase_with_pending_kind("native-content-message-poll", "contact"),
        "native-content-message-poll"
    );
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
fn clear_fixture_pending_kind() {
    PENDING_KIND.with(|kind| kind.set("none"));
    LAST_PENDING_KIND.with(|kind| kind.set("none"));
}
macro_rules! fixture_phase {
    ($phase:literal) => {
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        PHASE.with(|phase| phase.set($phase));
    };
}
macro_rules! fixture_pending {
    ($kind:literal, $pending:expr) => {{
        let pending = $pending;
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        if pending {
            PENDING_KIND.with(|kind| kind.set($kind));
            LAST_PENDING_KIND.with(|kind| kind.set($kind));
        }
        pending
    }};
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
#[test]
fn fixture_last_pending_kind_survives_current_phase_updates() {
    clear_fixture_pending_kind();
    fixture_pending!("message", true);
    PENDING_KIND.with(|kind| kind.set("none"));
    PHASE.with(|phase| phase.set("native-content-checked"));
    assert_eq!(
        fixture_phase(),
        "native-content-checked-last-pending-message"
    );
    assert_eq!(fixture_last_pending_kind(), "message");
    clear_fixture_pending_kind();
    PHASE.with(|phase| phase.set("native-content-idle"));
}

// Destroy pending replies and page data before their enclosing handoff charge.
// No raw query/name, arbitrary future/provider, result flag or native lease is held.
pub(super) struct Contents {
    send: Option<sends::Job>,
    draft: Option<drafts::Job>,
    catalogue_read: Option<(usize, NativeProfileCatalogueReadV1)>,
    message_read: Option<messages::Read>,
    messages: [Option<messages::Message>; MESSAGES],
    // Each fixed reader precharges its concrete retained page and allocation
    // overhead before starting work. Keep only its pointer in an empty slot;
    // inline page storage would exceed the supervisor's independent allowance.
    catalogues: [Option<Box<NativeProfileCatalogueV1>>; CATALOGUES],
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    journals: journal::Journals,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    contacts: contacts::Contacts,
    send_handoff: CoreMessageSendHandoffV1,
    draft_handoff: CoreMessageDraftHandoffV1,
    message_handoff: CoreMessagePageHandoffV1,
    catalogue_handoff: CoreConversationListHandoffV1,
    recovery_handoff: CoreRecoveryHandoffV1,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    invitations: invitations::Invitations,
}

impl Contents {
    #[cfg(all(
        test,
        feature = "native-linux-core-attempt-composition-tests",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn install(
        scope: CoreCompletedUnlockV1,
        child: &mut LinuxClientAttachmentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<Self> {
        Self::install_configured(
            scope,
            child,
            desktop,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            super::contact_supervision::ContactOwner::default(),
        )
    }

    pub(super) fn install_configured(
        scope: CoreCompletedUnlockV1,
        child: &mut LinuxClientAttachmentV1,
        desktop: &TrustedDesktopWaylandV1,
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        contact_owner: super::contact_supervision::ContactOwner,
    ) -> Result<Self> {
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        sample_fixture_send_stage(None, "entry");
        let catalogue_handoff = child
            .install_conversation_list_handoff(scope, desktop)
            .map_err(|_| LOST)?;
        let recovery_handoff = child
            .install_recovery_handoff(&catalogue_handoff, desktop)
            .map_err(|_| LOST)?;
        if mem::size_of::<Self>() + mem::size_of::<drafts::Draft>() + 512
            > catalogue_handoff.driver_backing_limit()
        {
            return Err(LOST);
        }
        let message_handoff = child
            .install_message_page_handoff(&catalogue_handoff, desktop)
            .map_err(|_| LOST)?;
        let draft_handoff = child
            .install_message_draft_handoff(&catalogue_handoff, desktop)
            .map_err(|_| LOST)?;
        let send_handoff = child
            .install_message_send_handoff(&draft_handoff, desktop)
            .map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let invitations = invitations::Invitations::install(child, &catalogue_handoff, desktop)?;
        child
            .install_history_candidate_ingress(&catalogue_handoff, desktop)
            .map_err(|_| LOST)?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let journals = journal::Journals::install(child, &catalogue_handoff, desktop)?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let contacts =
            contacts::Contacts::install(child, &catalogue_handoff, desktop, contact_owner)?;
        Ok(Self {
            send: None,
            draft: None,
            catalogue_read: None,
            message_read: None,
            messages: std::array::from_fn(|_| None),
            catalogues: std::array::from_fn(|_| None),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            journals,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            contacts,
            send_handoff,
            draft_handoff,
            message_handoff,
            catalogue_handoff,
            recovery_handoff,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            invitations,
        })
    }

    // Every populated slot has successfully recorded its concrete completion;
    // failure during recording terminates the driver. The actual child's core
    // therefore owns the matching retained native guard for EVERY live slot.
    // Its checked unlock-intent validation runs all those guards. Do not call
    // that whole-core validation again for each retained page: nested checks
    // grow quadratically and can expire output before the peer can consume it.
    // The observations below authorize dropping normally retired data only.
    // All native operations, view preparation and actual output retain their
    // own full checks; account/membership supervision remains outside this pass.
    pub(super) fn check(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.collect_current(child, native, intent, desktop)? {
            Self::check_child(child, native, intent, desktop)?;
            self.check_handoffs()?;
        }
        fixture_phase!("native-content-checked");
        Ok(())
    }

    // Only check_completed calls this between its complete native owner checks.
    // Collection grants disposal only; desktop and retained handoff checks stay
    // here, and the enclosing closing owner check validates every core guard.
    pub(super) fn check_between_owner_fences(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.collect_current(child, native, intent, desktop)? {
            fixture_phase!("native-content-desktop-owner-check");
            child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
            self.check_handoffs()?;
        }
        fixture_phase!("native-content-checked");
        Ok(())
    }

    fn collect_current(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<bool> {
        fixture_phase!("native-content-check");
        self.check_handoffs().map_err(|_| {
            fixture_phase!("native-content-handoff-check");
            LOST
        })?;
        let send_current = self.collect_send(child, native, intent, desktop)?;
        let draft_current = self.collect_draft()?;
        for slot in &mut self.messages {
            if let Some(message) = slot {
                if !message.is_core_current().map_err(|_| {
                    fixture_phase!("native-content-message-core");
                    LOST
                })? {
                    *slot = None;
                    continue;
                }
                match message.parent() {
                    messages::Parent::Catalogue(index) => {
                        if self
                            .catalogues
                            .get(index)
                            .and_then(Option::as_ref)
                            .is_none()
                        {
                            return Err(LOST);
                        }
                    }
                    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                    messages::Parent::Selected => {
                        if !self.contacts.has_selection()? {
                            return Err(LOST);
                        }
                    }
                }
            }
        }
        for slot in &mut self.catalogues {
            if let Some(catalogue) = slot
                && !catalogue.is_core_current().map_err(|_| {
                    fixture_phase!("native-content-catalogue-core");
                    LOST
                })?
            {
                *slot = None;
            }
        }
        self.check_handoffs().map_err(|_| {
            fixture_phase!("native-content-handoff-check");
            LOST
        })?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let journal_current = {
            fixture_phase!("native-content-journal-collect");
            self.journals.collect()?
        };
        #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
        let journal_current = false;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let contact_current = {
            fixture_phase!("native-content-contact-collect");
            self.contacts.collect()?
        };
        #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
        let contact_current = false;
        Ok(journal_current
            || contact_current
            || draft_current
            || send_current
            || self.catalogues.iter().any(Option::is_some)
            || self.messages.iter().any(Option::is_some))
    }

    fn check_child(
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        fixture_phase!("native-content-native-owner-check");
        native
            .check_unlock_intent(child, intent, None)
            .map_err(|_| LOST)?;
        fixture_phase!("native-content-desktop-owner-check");
        child.check_unlock_desktop(desktop).map_err(|_| LOST)
    }

    fn check_handoffs(&self) -> Result<()> {
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            self.journals.check_handoff()?;
            self.contacts.check_handoff()?;
        }
        if !self.catalogue_handoff.is_current().map_err(|_| LOST)?
            || !self.message_handoff.is_current().map_err(|_| LOST)?
            || !self.draft_handoff.is_current().map_err(|_| LOST)?
            || !self.send_handoff.is_current().map_err(|_| LOST)?
            || !self.recovery_handoff.is_current().map_err(|_| LOST)?
            || {
                #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
                {
                    self.invitations.check_handoff().is_err()
                }
                #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
                {
                    false
                }
            }
        {
            return Err(LOST);
        }
        Ok(())
    }

    // Recovery-candidate/range ingress is not installed yet. Retire one typed
    // recovery request with the core's closed Unavailable refusal so the peer
    // receives a truthful terminal result instead of leaving accepted work
    // pending. This is not recovery dispatch or approval; once an authenticated
    // candidate owner is connected, it must replace this fail-closed path.
    fn refuse_recovery_without_candidate_owner(&mut self) -> Result<bool> {
        fixture_phase!("native-content-recovery-dequeue");
        let Some(work) = self.recovery_handoff.take_request().map_err(|_| LOST)? else {
            return Ok(false);
        };
        fixture_phase!("native-content-recovery-unavailable");
        work.refuse_unavailable().map_err(|_| LOST)?;
        Ok(true)
    }

    fn catalogue_predecessor(&self, work: &CoreConversationListWorkV1) -> Result<usize> {
        let mut found = None;
        for (index, page) in self.catalogues.iter().enumerate() {
            if let Some(page) = page
                && page.matches_continuation(work).map_err(|_| LOST)?
                && found.replace(index).is_some()
            {
                return Err(LOST);
            }
        }
        found.ok_or(LOST)
    }

    fn take_catalogue(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        if self.catalogue_read.is_some() {
            return Ok(());
        }
        let Some(work) = self.catalogue_handoff.take_request().map_err(|_| LOST)? else {
            return Ok(());
        };
        let slot = self
            .catalogues
            .iter()
            .position(Option::is_none)
            .ok_or(LOST)?;
        let read = if work.is_continuation().map_err(|_| LOST)? {
            fixture_phase!("native-content-catalogue-continuation");
            let parent = self.catalogue_predecessor(&work)?;
            self.catalogues[parent]
                .as_mut()
                .ok_or(LOST)?
                .begin_continuation_checked(child, native, intent, work, desktop)
                .map_err(|_| LOST)?
        } else {
            fixture_phase!("native-content-catalogue-prepare");
            if self.catalogues.iter().any(Option::is_some) {
                return Err(LOST);
            }
            native
                .begin_client_catalogue_v1(child, intent, work, desktop)
                .map_err(|_| LOST)?
        };
        self.catalogue_read = Some((slot, read));
        Ok(())
    }

    async fn poll_catalogue(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let Some((slot, read)) = &mut self.catalogue_read else {
            return Ok(());
        };
        fixture_phase!("native-content-catalogue-poll");
        let ready =
            poll_fn(|cx| Poll::Ready(read.poll_checked(cx, child, native, intent, desktop))).await;
        if let Poll::Ready(result) = ready {
            let target = self
                .catalogues
                .get_mut(*slot)
                .filter(|p| p.is_none())
                .ok_or(LOST)?;
            *target = Some(Box::new(result.map_err(|_| LOST)?));
            self.catalogue_read = None;
            fixture_phase!("native-content-catalogue-complete");
            target
                .as_mut()
                .ok_or(LOST)?
                .record_completion(child, native, intent, desktop)
                .map_err(|_| LOST)?;
        }
        Ok(())
    }

    // The sole caller brackets this turn with complete check_completed calls.
    // Keep the fresh check after the scheduling wait and every operation's own
    // fences; entry/exit collection and owner checks belong to those brackets.
    pub(super) async fn advance_between_owner_fences(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        sample_fixture_send_stage(self.send.as_ref(), "entry");
        fixture_phase!("native-content-take-catalogue");
        self.take_catalogue(child, native, intent, desktop)?;
        fixture_phase!("native-content-take-catalogue-done");
        fixture_phase!("native-content-take-message");
        self.take_message(child, native, intent, desktop)?;
        fixture_phase!("native-content-take-message-done");
        fixture_phase!("native-content-take-draft");
        self.take_draft(child, native, intent, desktop)?;
        fixture_phase!("native-content-take-draft-done");
        fixture_phase!("native-content-take-send");
        self.take_send(child, native, intent, desktop)?;
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        sample_fixture_send_stage(self.send.as_ref(), "after-take");
        fixture_phase!("native-content-take-send-done");
        fixture_phase!("native-content-take-recovery");
        self.refuse_recovery_without_candidate_owner()?;
        fixture_phase!("native-content-take-recovery-done");
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            fixture_phase!("native-content-take-invitation");
            self.invitations.take(child, native, intent, desktop)?;
            fixture_phase!("native-content-take-invitation-done");
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            fixture_phase!("native-content-take-contact");
            self.contacts.take(child, native, intent, desktop)?;
            fixture_phase!("native-content-take-contact-done");
            fixture_phase!("native-content-journal-prepare");
            self.journals.take(child, native, intent, desktop)?;
            fixture_phase!("native-content-take-journal-done");
        }
        fixture_phase!("native-content-pending-check");
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        clear_fixture_pending_kind();
        let pending = fixture_pending!("catalogue", self.catalogue_read.is_some())
            || fixture_pending!("message", self.message_read.is_some())
            || fixture_pending!(
                "draft",
                self.draft.as_ref().is_some_and(drafts::Job::pending)
            )
            || fixture_pending!("send", self.send.as_ref().is_some_and(sends::Job::pending));
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let pending = pending || fixture_pending!("invitation", self.invitations.pending());
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let pending = pending
            || fixture_pending!("journal", self.journals.pending())
            || fixture_pending!("contact", self.contacts.pending());
        if pending {
            fixture_phase!("native-content-schedule-wait");
            // Bounded reactor/owner scheduling only; no whole operation is awaited.
            tokio::time::sleep(Duration::from_millis(5)).await;
            fixture_phase!("native-content-schedule-wait-done");
        }
        fixture_phase!("native-content-between-fence-check");
        self.check(child, native, intent, desktop)?;
        fixture_phase!("native-content-between-fence-check-done");
        fixture_phase!("native-content-poll-catalogue");
        self.poll_catalogue(child, native, intent, desktop).await?;
        fixture_phase!("native-content-poll-catalogue-done");
        fixture_phase!("native-content-poll-message");
        self.poll_message(child, native, intent, desktop).await?;
        fixture_phase!("native-content-poll-message-done");
        fixture_phase!("native-content-poll-draft");
        self.poll_draft(child, native, intent, desktop).await?;
        fixture_phase!("native-content-poll-draft-done");
        fixture_phase!("native-content-poll-send");
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        sample_fixture_send_stage(self.send.as_ref(), "before-poll");
        self.poll_send(child, native, intent, desktop).await?;
        #[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
        sample_fixture_send_stage(self.send.as_ref(), "after-poll");
        fixture_phase!("native-content-poll-send-done");
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            fixture_phase!("native-content-poll-invitation");
            self.invitations
                .poll(child, native, intent, desktop)
                .await?;
            fixture_phase!("native-content-poll-invitation-done");
        }
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        {
            fixture_phase!("native-content-poll-contact");
            self.contacts
                .poll(child, native, intent, desktop, &self.catalogue_handoff)
                .await?;
            fixture_phase!("native-content-poll-contact-done");
            fixture_phase!("native-content-journal-poll");
            self.journals
                .poll(child, native, intent, desktop, &self.catalogue_handoff)
                .await?;
            fixture_phase!("native-content-poll-journal-done");
        }
        Ok(())
    }

    // Direct fixture driving has no BoundUnlockIntent brackets. Preserve its
    // original full entry/exit checks around the same operation sequence.
    #[cfg(all(
        test,
        feature = "native-linux-core-attempt-composition-tests",
        feature = "native-linux-authentication-host-tests",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) async fn advance(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check(child, native, intent, desktop)?;
        self.advance_between_owner_fences(child, native, intent, desktop)
            .await?;
        self.check(child, native, intent, desktop)
    }
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_client_contacts.rs"]
mod contacts;

#[path = "native_client_messages.rs"]
mod messages;

#[path = "native_client_drafts.rs"]
pub(super) mod drafts;

#[path = "native_client_sends.rs"]
pub(super) mod sends;

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_client_invitation.rs"]
mod invitations;

#[cfg(test)]
mod layout_tests {
    #[test]
    fn ordinary_content_driver_and_draft_allocation_fit_original_allowance() {
        assert!(
            std::mem::size_of::<super::Contents>()
                + std::mem::size_of::<super::drafts::Draft>()
                + 512
                <= 8 * 1024
        );
    }

    #[test]
    fn ordinary_content_driver_fits_the_existing_fixed_metadata_allowance() {
        // Independent cross-crate ceiling: core_catalogue_request::DRIVER_BACKING.
        // Installation still checks the actual handoff's reported allowance.
        assert!(std::mem::size_of::<super::Contents>() + 512 <= 8 * 1024);
    }
}
