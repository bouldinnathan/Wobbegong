//! Fixed native journal jobs; no callback, replay, clock renewal or GUI grant.
use super::{
    CatalogueRead, Command, Future, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Poll, Request, Response, mpsc, poll_fn, timeout_at,
};
use crate::integration_evidence::{
    ContactAbandonmentCheckV1, ContactJournalEntryV1, ContactJournalPageV1, ContactJournalRequestV1,
};
use std::mem;
#[cfg(feature = "native-linux-authentication-host-evidence")]
use std::rc::Rc;
use wobbegong_secure_client_session::{
    CoreContactAbandonmentDataChargeV1, CoreContactJournalDataChargeV1,
};

// The charge follows the actual queued job and returned page, independently of
// the caller's reservation. Dropped receivers cannot release live native backing.
pub(super) struct JournalRead {
    pub(super) request: ContactJournalRequestV1,
    pub(super) data: Option<CoreContactJournalDataChargeV1>,
}
pub(super) struct JournalPage {
    pub(super) page: ContactJournalPageV1,
    pub(super) data: Option<CoreContactJournalDataChargeV1>,
}
pub(super) const NATIVE_JOURNAL_OPERATION_BYTES: usize = 16 * 1024;

pub(super) fn journal_backing() -> usize {
    // One fixed-capacity native page plus scoped literal projection/reference
    // scratch; sealed-intent authentication opens one <=1-KiB record at a time.
    // Existing repository/custody backing is separate. This models retained
    // object/allocation backing, not allocator internals or whole-process RSS.
    32 * (mem::size_of::<ContactJournalEntryV1>()
        + mem::size_of::<
            wobbegong_secure_client_contract::response::ContactOperationEntryV1<'static>,
        >()
        + mem::size_of::<wobbegong_secure_client_contract::command::UntrustedReferenceV1<'static>>(
        )
        + 32)
        + 3 * wobbegong_secure_repository::MAX_CONTACT_CONFIRMATION_INTENT_BYTES
        + mem::size_of::<JournalRead>()
        + mem::size_of::<JournalPage>()
        + 8192
}
impl JournalRead {
    pub(super) fn check_operation_backing(
        &self,
        bytes: usize,
    ) -> Result<(), NativeLifecycleErrorV1> {
        if let Some(data) = &self.data
            && (bytes > NATIVE_JOURNAL_OPERATION_BYTES
                || journal_backing()
                    .checked_add(bytes)
                    .is_none_or(|n| n > data.backing_limit()))
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }
    pub(super) fn finish(self, page: ContactJournalPageV1) -> JournalPage {
        JournalPage {
            page,
            data: self.data,
        }
    }
}

pub(super) struct AbandonmentRead {
    pub(super) entry: ContactJournalEntryV1,
    pub(super) data: Option<CoreContactAbandonmentDataChargeV1>,
}
pub(super) struct AbandonmentCheck {
    pub(super) checked: ContactAbandonmentCheckV1,
    pub(super) data: Option<CoreContactAbandonmentDataChargeV1>,
}
pub(super) fn abandonment_backing() -> usize {
    3 * wobbegong_secure_repository::MAX_CONTACT_CONFIRMATION_INTENT_BYTES
        + mem::size_of::<AbandonmentRead>()
        + mem::size_of::<AbandonmentCheck>()
        + 4096
}
impl AbandonmentRead {
    pub(super) fn check_operation_backing(
        &self,
        bytes: usize,
    ) -> Result<(), NativeLifecycleErrorV1> {
        if let Some(data) = &self.data
            && (bytes > NATIVE_JOURNAL_OPERATION_BYTES
                || abandonment_backing()
                    .checked_add(bytes)
                    .is_none_or(|n| n > data.backing_limit()))
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }
    pub(super) fn finish(self, checked: ContactAbandonmentCheckV1) -> AbandonmentCheck {
        AbandonmentCheck {
            checked,
            data: self.data,
        }
    }
}

enum Work {
    Read(Box<JournalRead>),
    Abandon(Box<ContactJournalEntryV1>),
    CheckAbandonment(Box<AbandonmentRead>),
}

#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(super) struct CommittedAbandonment {
    pub(super) entry: ContactJournalEntryV1,
    // Keep the original charges through actual queued reply destruction.
    pub(super) original: Rc<super::ConfirmedAbandonment>,
}

impl CatalogueRead {
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    pub(super) async fn execute_confirmed_abandonment(
        self,
        confirmed: Rc<super::ConfirmedAbandonment>,
    ) -> Result<CommittedAbandonment, NativeLifecycleErrorV1> {
        confirmed
            .check()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        self.check_invite_owner()?;
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let (reply, receive) = super::reply_channel(&requests, &self.reply_budget)?;
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: Command::AbandonConfirmedContact(Rc::clone(&confirmed)),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = std::pin::pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            confirmed
                .check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            self.check_invite_owner()?;
            let result = receive.as_mut().poll(cx);
            confirmed
                .check()
                .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
            self.check_invite_owner()?;
            result.map(|r| {
                r.map_err(|_| NativeLifecycleErrorV1::Interrupted)
                    .and_then(|r| r.map_err(|_| NativeLifecycleErrorV1::Stopped))
                    .and_then(|r| r)
            })
        })
        .await?;
        confirmed
            .check_entered()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
        match response {
            Response::ContactAbandonmentCommitted(outcome)
                if Rc::ptr_eq(&outcome.original, &confirmed) =>
            {
                confirmed
                    .check_outcome(&outcome.entry)
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)?;
                self.check_invite_owner()?;
                Ok(*outcome)
            }
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }
    pub(super) async fn execute_abandonment(
        self,
        request: AbandonmentRead,
    ) -> Result<AbandonmentCheck, NativeLifecycleErrorV1> {
        match self
            .journal(Work::CheckAbandonment(Box::new(request)))
            .await?
        {
            Response::ContactAbandonmentChecked(checked) => Ok(*checked),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }
    pub(super) async fn execute_journal(
        self,
        request: JournalRead,
    ) -> Result<JournalPage, NativeLifecycleErrorV1> {
        match self.journal(Work::Read(Box::new(request))).await? {
            Response::ContactJournal(page) => Ok(*page),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }
    async fn journal(self, work: Work) -> Result<Response, NativeLifecycleErrorV1> {
        self.check_invite_owner()?;
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let (reply, receive) = super::reply_channel(&requests, &self.reply_budget)?;
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: match work {
                    Work::Read(request) => Command::ListContactJournal(request),
                    Work::Abandon(entry) => Command::AbandonContactJournal(entry),
                    Work::CheckAbandonment(entry) => Command::CheckContactAbandonment(entry),
                },
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = std::pin::pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            let current = self.check_invite_owner();
            match receive.as_mut().poll(cx) {
                // Refusals carry no journal data or permission. Native failure
                // advances the epoch before sending its bounded error.
                Poll::Ready(Ok(Ok(Err(error)))) => Poll::Ready(Err(error)),
                result => {
                    current?;
                    self.check_invite_owner()?;
                    result.map(|result| {
                        result
                            .map_err(|_| NativeLifecycleErrorV1::Interrupted)
                            .and_then(|result| result.map_err(|_| NativeLifecycleErrorV1::Stopped))
                            .and_then(|result| result)
                    })
                }
            }
        })
        .await?;
        self.check_invite_owner()?;
        Ok(response)
    }
}

impl NativeLifecycleControllerV1 {
    /// Enumerate bounded historical contact operations under actual native custody.
    /// Captures original source/epoch/deadline before the first poll and holds no
    /// strong controller or selection lease. It neither unlocks nor renews idle.
    /// This is not fresh human authorization, a live GUI view or permission to retry.
    /// # Errors
    /// Lost/locked native owner, stale continuation, ambiguous storage or invalid intent.
    pub fn list_contact_confirmations_v1(
        &self,
        request: ContactJournalRequestV1,
    ) -> impl Future<Output = Result<ContactJournalPageV1, NativeLifecycleErrorV1>> + use<> {
        let read = CatalogueRead::new(self);
        async move {
            let result = read?
                .execute_journal(JournalRead {
                    request,
                    data: None,
                })
                .await?;
            if result.data.is_some() {
                return Err(NativeLifecycleErrorV1::Interrupted);
            }
            Ok(result.page)
        }
    }

    /// Reauthenticate one exact Prepared entry without changing storage or idle.
    /// Captures the original weak owner/source/epoch/deadline before first poll.
    /// The result is immutable snapshot data, not a live preview or fresh human
    /// authorization. No GUI dispatch is installed; final mutation rechecks custody.
    /// # Errors
    /// Original scope loss, foreign/terminal/stale entry, bad intent or lost custody.
    pub fn check_contact_abandonment_v1(
        &self,
        entry: ContactJournalEntryV1,
    ) -> impl Future<Output = Result<ContactAbandonmentCheckV1, NativeLifecycleErrorV1>> + use<>
    {
        let read = CatalogueRead::new(self);
        async move {
            let result = read?
                .execute_abandonment(AbandonmentRead { entry, data: None })
                .await?;
            if result.data.is_some() {
                return Err(NativeLifecycleErrorV1::Interrupted);
            }
            Ok(result.checked)
        }
    }

    /// Abandon the exact still-Prepared entry at its unchanged authenticated snapshot.
    /// Never replays a ceremony or removes an installed pin. The serialized native
    /// owner must still hold exclusive custody; unresolved external writes refuse
    /// reopening. An interrupted abandonment may itself have committed: enumerate
    /// again under fresh authorized native unlock, without resetting uncertainty.
    /// Invocation captures original clocks/owners; no GUI consumer is installed.
    /// # Errors
    /// Lost original scope, terminal/foreign/stale selection or failed custody/CAS.
    pub fn abandon_contact_confirmation_v1(
        &self,
        entry: ContactJournalEntryV1,
    ) -> impl Future<Output = Result<ContactJournalEntryV1, NativeLifecycleErrorV1>> + use<> {
        let read = CatalogueRead::new(self);
        async move {
            match read?.journal(Work::Abandon(Box::new(entry))).await? {
                Response::ContactAbandoned(entry) => Ok(*entry),
                _ => Err(NativeLifecycleErrorV1::Interrupted),
            }
        }
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Read the same historical journal using only this recovered device's custody.
    /// No account-root capability, GUI publication or activity renewal is granted.
    /// # Errors
    /// Lost source/deadline, stale cursor, ambiguous custody or invalid intent.
    pub fn list_contact_confirmations_v1(
        &self,
        request: ContactJournalRequestV1,
    ) -> impl Future<Output = Result<ContactJournalPageV1, NativeLifecycleErrorV1>> + use<> {
        self.inner.list_contact_confirmations_v1(request)
    }
    /// Reauthenticate this recovered owner's exact Prepared snapshot without mutation.
    /// Does not acquire account-root authority, renew idle or grant GUI abandonment.
    /// # Errors
    /// Original scope loss, foreign/terminal/stale entry or failed custody/authentication.
    pub fn check_contact_abandonment_v1(
        &self,
        entry: ContactJournalEntryV1,
    ) -> impl Future<Output = Result<ContactAbandonmentCheckV1, NativeLifecycleErrorV1>> + use<>
    {
        self.inner.check_contact_abandonment_v1(entry)
    }
    /// Retire this recovered owner's exact still-Prepared operation, never apply it.
    /// # Errors
    /// Lost original scope, terminal/foreign/stale selection or unresolved custody.
    pub fn abandon_contact_confirmation_v1(
        &self,
        entry: ContactJournalEntryV1,
    ) -> impl Future<Output = Result<ContactJournalEntryV1, NativeLifecycleErrorV1>> + use<> {
        self.inner.abandon_contact_confirmation_v1(entry)
    }
}
