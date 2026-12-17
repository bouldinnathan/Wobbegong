//! Concrete original-request job retained outside cancellable native borrows.
use super::{
    logind::{AttachmentMonitor, NativeLogindErrorV1, account::SessionAccount},
    profiles::{AuthenticationFence, NativeProfileLifecycleV1},
    unlock_attempt::AttemptOwner,
};
use crate::integration_evidence::{
    ContactJournalEntryV1, NativeAbandonmentConsentViewV1,
    NativeAuthenticationHostOutcomeV1 as Outcome, NativeAuthenticationHostProgressV1 as Progress,
    NativeAuthenticationHostV1, NativePromptAbandonmentConsentV1,
};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    rc::{Rc, Weak},
    time::Instant,
};
use wobbegong_secure_client_session::{
    CoreContactAbandonmentConfirmationWorkV1, CoreUnlockIntentV1, LinuxClientAttachmentV1,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;

#[derive(Eq, PartialEq)]
enum Phase {
    Account,
    Debit,
    Host,
    Checked,
    Draining,
    Drained,
    DispatchChecking,
    Dispatching,
    ResultChecking,
    ResultChecked,
}
impl Phase {
    fn requires_receipt(&self) -> bool {
        !matches!(self, Self::Account | Self::Debit | Self::Host)
    }
}

pub(super) struct Request {
    fence: AuthenticationFence,
    monitor: AttachmentMonitor,
    seed: Zeroizing<[u8; 32]>,
    context: Option<Zeroizing<[u8; 32]>>,
    account: Option<SessionAccount>,
    deadline: Instant,
    phase: Phase,
    receipt: Option<NativePromptAbandonmentConsentV1>,
    description: NativeAbandonmentConsentViewV1,
    // Last: all metadata/receipt destruction precedes the original charge.
    pub(super) attempt: AttemptOwner,
}

// Weak handle plus irreversible revocation, not a host/native ownership lease.
pub(super) struct Handle {
    request: Weak<RefCell<Request>>,
    abandoned: Rc<Cell<bool>>,
}
impl Handle {
    pub(super) fn begin_dispatch(
        &self,
        work: &mut CoreContactAbandonmentConfirmationWorkV1,
        mutation: &Rc<super::snapshot::Mutation>,
    ) -> Result<()> {
        let result = (|| {
            self.check_work(work)?;
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            if request.phase != Phase::Drained {
                return Err(LOST);
            }
            request.check()?;
            work.check_retired_output().map_err(|_| LOST)?;
            request.fence.adopt_mutation(mutation).map_err(|_| LOST)?;
            request.attempt.begin_abandonment_dispatch(work)?;
            request.monitor.begin_abandonment_observation()?;
            request.phase = Phase::DispatchChecking;
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    pub(super) fn check_dispatch(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_work(work)?;
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            if request.phase != Phase::Dispatching {
                return Err(LOST);
            }
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    pub(super) fn begin_result_observation(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_dispatch(work)?;
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            request.monitor.begin_abandonment_observation()?;
            request.phase = Phase::ResultChecking;
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    pub(super) fn check_result_observation(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        let result = (|| {
            self.check_work(work)?;
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            if request.phase != Phase::ResultChecked {
                return Err(LOST);
            }
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    fn transition_output(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
        finish: bool,
    ) -> Result<()> {
        let result = (|| {
            self.check_work(work)?;
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            if request.phase
                != if finish {
                    Phase::Draining
                } else {
                    Phase::Checked
                }
            {
                return Err(LOST);
            }
            request.check()?; // Revalidate the concrete original typed receipt.
            if finish {
                work.check_retired_output().map_err(|_| LOST)?;
                request.fence.retire_source(work).map_err(|_| LOST)?;
                request.phase = Phase::Drained;
            } else {
                request.phase = Phase::Draining;
            }
            request.attempt.check_work(work)?;
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
    pub(super) fn begin_output_retirement(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        self.transition_output(work, false)
    }
    pub(super) fn finish_output_retirement(
        &self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        self.transition_output(work, true)
    }
    pub(super) fn new(request: &Rc<RefCell<Request>>, abandoned: Rc<Cell<bool>>) -> Self {
        Self {
            request: Rc::downgrade(request),
            abandoned,
        }
    }
    pub(super) fn matches(&self, request: &Rc<RefCell<Request>>) -> bool {
        !self.abandoned.get() && Weak::ptr_eq(&self.request, &Rc::downgrade(request))
    }
    pub(super) fn check_work(&self, work: &CoreContactAbandonmentConfirmationWorkV1) -> Result<()> {
        let result = (|| {
            if self.abandoned.get() {
                return Err(LOST);
            }
            let request = self.request.upgrade().ok_or(LOST)?;
            let mut request = request.try_borrow_mut().map_err(|_| LOST)?;
            request.attempt.check_work(work)?;
            request.check()
        })();
        if result.is_err() {
            self.abandoned.set(true);
        }
        result
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        self.abandoned.set(true);
    }
}

impl Request {
    // Generic host supervision may schedule destruction of this exact completed
    // job after core output disposal. It may not advance the job, consume a host
    // record or admit another request. All live-operation checks stay unchanged.
    pub(super) fn check_scheduled(&mut self) -> Result<()> {
        if self.phase == Phase::ResultChecked && self.attempt.completed_outcome_collected()? {
            if self.receipt.is_none() {
                return Err(LOST);
            }
            return self.attempt.check_completed_quiescence();
        }
        self.check()
    }

    pub(super) fn finish_completed(&mut self) -> Result<()> {
        if self.phase != Phase::ResultChecked
            || self.receipt.is_none()
            || !self.attempt.completed_outcome_collected()?
        {
            return Err(LOST);
        }
        self.attempt.check_completed_quiescence()?;
        self.begin_cleanup();
        if !self.attempt.poll_cleanup() || self.attempt.join_failed() || self.attempt.late() {
            return Err(LOST);
        }
        Ok(())
    }

    pub(super) fn check_backing(attempt: &AttemptOwner) -> Result<()> {
        // Source-driver bus/proc buffers already belong to the retained source;
        // include this monitor/oneshot and fixed request/receipt/handle metadata.
        attempt.check_application_bound(
            std::mem::size_of::<Self>() + std::mem::size_of::<Handle>() + 8192,
        )
    }
    pub(super) fn seed(
        intent: &CoreUnlockIntentV1,
        entry: &ContactJournalEntryV1,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let mut nonce = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *nonce).map_err(|_| LOST)?;
        if *nonce == [0; 32] {
            return Err(LOST);
        }
        let mut digest = Sha256::new();
        digest.update(b"wobbegong.native-fresh-abandonment-account.v1\0");
        digest.update(nonce.as_ref());
        digest.update(Zeroizing::new(intent.challenge().map_err(|_| LOST)?).as_ref());
        digest.update(entry.claim().operation().as_bytes());
        digest.update(
            entry
                .claim()
                .begin_commit()
                .generation()
                .get()
                .to_be_bytes(),
        );
        let anchor = entry.claim().begin_commit().anchor();
        digest.update(anchor.generation().get().to_be_bytes());
        digest.update(anchor.writer_epoch().as_bytes());
        digest.update(anchor.tip().as_bytes());
        let binding = entry.binding();
        for field in [
            binding.local_identity(),
            binding.local_history(),
            binding.peer_identity(),
            binding.candidate_history(),
            binding.context(),
        ] {
            digest.update(field.as_bytes());
        }
        digest.update([u8::from(binding.expected_history().is_some())]);
        if let Some(expected) = binding.expected_history() {
            digest.update(expected.as_bytes());
        }
        Ok(Zeroizing::new(digest.finalize().into()))
    }
    pub(super) fn new(
        fence: AuthenticationFence,
        monitor: AttachmentMonitor,
        seed: Zeroizing<[u8; 32]>,
        description: NativeAbandonmentConsentViewV1,
        deadline: Instant,
        attempt: AttemptOwner,
    ) -> Self {
        Self {
            fence,
            monitor,
            seed,
            description,
            context: None,
            account: None,
            deadline,
            phase: Phase::Account,
            receipt: None,
            attempt,
        }
    }
    pub(super) fn check(&mut self) -> Result<()> {
        self.fence.check().map_err(|_| LOST)?;
        self.attempt.check_reserved()?;
        if Instant::now() >= self.deadline {
            return Err(LOST);
        }
        if self.phase.requires_receipt() {
            self.receipt
                .as_mut()
                .ok_or(LOST)?
                .check_for(
                    self.context.as_ref().ok_or(LOST)?,
                    self.account.as_ref().ok_or(LOST)?.username()?,
                    &self.description,
                )
                .map_err(|_| LOST)?;
        }
        self.fence.check().map_err(|_| LOST)?;
        // Native/receipt checks above can observe the filesystem. Finish with
        // the original core BOOTTIME and captured scheduling ceiling afterward.
        self.attempt.check_reserved()?;
        if Instant::now() >= self.deadline {
            return Err(LOST);
        }
        Ok(())
    }
    fn bind_account(&mut self) -> Result<()> {
        let account = self.monitor.unlock_account()?;
        let source = self.monitor.unlock_context()?;
        let mut digest = Sha256::new();
        digest.update(b"wobbegong.native-fresh-abandonment-session.v1\0");
        digest.update(self.seed.as_ref());
        digest.update(source);
        digest.update(account.uid().to_be_bytes());
        let username = account.username()?;
        digest.update([u8::try_from(username.len()).map_err(|_| LOST)?]);
        digest.update(username.as_bytes());
        let context: [u8; 32] = digest.finalize().into();
        if context == [0; 32] {
            return Err(LOST);
        }
        if self.account.is_some_and(|original| original != account)
            || self
                .context
                .as_ref()
                .is_some_and(|original| **original != context)
        {
            return Err(LOST);
        }
        self.account = Some(account);
        self.context = Some(Zeroizing::new(context));
        Ok(())
    }
    pub(super) fn advance(
        &mut self,
        host: &mut NativeAuthenticationHostV1,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
    ) -> Result<bool> {
        self.check()?;
        let ready = native
            .attachment_source()
            .map_err(|_| LOST)?
            .poll_attachment_monitor(child, &mut self.monitor)?;
        self.check()?;
        host.check_liveness().map_err(|_| LOST)?;
        if !ready {
            return Ok(false);
        }
        self.bind_account()?;
        self.check()?;
        let context = Zeroizing::new(**self.context.as_ref().ok_or(LOST)?);
        let account = self.account.ok_or(LOST)?;
        if self.phase == Phase::Account {
            self.phase = Phase::Debit;
        }
        if self.phase == Phase::Debit {
            if !self
                .attempt
                .advance(&context, account.uid(), self.deadline)?
            {
                return Ok(false);
            }
            self.attempt.consume(&context, account.uid())?;
            self.check()?;
            if !native
                .attachment_source()
                .map_err(|_| LOST)?
                .poll_attachment_monitor(child, &mut self.monitor)?
            {
                return Err(LOST);
            }
            self.bind_account()?;
            self.check()?;
            host.begin_abandonment_request(
                *context,
                account.username()?,
                self.deadline,
                self.description.clone(),
            )
            .map_err(|_| LOST)?;
            self.phase = Phase::Host;
            self.check()?;
        }
        if self.phase == Phase::Host {
            match host.poll_once().map_err(|_| LOST)? {
                Progress::Pending => (),
                Progress::Finished => {
                    self.check()?;
                    self.receipt = Some(match host.take_outcome().map_err(|_| LOST)? {
                        Some(Outcome::AbandonmentConsented(receipt)) => receipt,
                        _ => return Err(LOST),
                    });
                    self.phase = Phase::Checked;
                }
                _ => return Err(LOST),
            }
        }
        if !native
            .attachment_source()
            .map_err(|_| LOST)?
            .poll_attachment_monitor(child, &mut self.monitor)?
        {
            return Err(LOST);
        }
        self.bind_account()?;
        self.check()?;
        if self.phase.requires_receipt() {
            self.receipt
                .as_mut()
                .ok_or(LOST)?
                .check_for(
                    self.context.as_ref().ok_or(LOST)?,
                    account.username()?,
                    &self.description,
                )
                .map_err(|_| LOST)?;
            self.check()?;
            if self.phase == Phase::DispatchChecking {
                self.phase = Phase::Dispatching;
            } else if self.phase == Phase::ResultChecking {
                self.phase = Phase::ResultChecked;
            }
            self.check()?;
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn begin_cleanup(&mut self) {
        // Receipt dies before charged backing; retained job stays until host+worker join.
        self.receipt = None;
        self.attempt.begin_cleanup();
    }
}
