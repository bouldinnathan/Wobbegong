//! Private off-loop debit prerequisite. No caller-supplied result or unlock grant.
use super::logind::NativeLogindErrorV1;
use crate::integration_evidence::{
    NativeAuthenticationAttemptServiceV1,
    native_authentication_attempt_common::{Deadline, uid_valid},
};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
use wobbegong_secure_client_session::CoreContactAbandonmentConfirmationWorkV1;
use wobbegong_secure_client_session::{
    CoreAuthenticationWorkerLeaseV1, CoreContactAuthenticationBackingV1,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;
const STOP_LIMIT: Duration = Duration::from_secs(2);

struct Request {
    context: Zeroizing<[u8; 32]>,
    uid: u32,
    deadline: Deadline,
}
impl Request {
    fn check(&self, cancelled: &AtomicBool) -> Result<()> {
        if cancelled.load(Ordering::Acquire) {
            return Err(LOST);
        }
        self.deadline.check().map_err(|_| LOST)
    }
    fn matches(&self, context: &[u8; 32], uid: u32) -> bool {
        self.context.as_ref() == context && self.uid == uid
    }
}

// The worker receives fixed private correlation data, never a native capability,
// password, prompt executable, callback, repository owner or unlock authority.
// It constructs and consumes the actual client on ONE thread. A result exists
// only inside this concrete retained owner, and is checked again after joining.
fn debit(
    service: NativeAuthenticationAttemptServiceV1,
    request: &Request,
    cancelled: &AtomicBool,
) -> Result<()> {
    request.check(cancelled)?;
    let ids = nix::unistd::getresuid().map_err(|_| LOST)?;
    if [
        ids.real.as_raw(),
        ids.effective.as_raw(),
        ids.saved.as_raw(),
    ] != [request.uid; 3]
    {
        return Err(LOST);
    }
    let mut client = service
        .begin_debit(*request.context, request.deadline.original)
        .map_err(|_| LOST)?;
    loop {
        request.check(cancelled)?;
        let result = client.poll_debit().map_err(|_| LOST)?;
        request.check(cancelled)?;
        if let Some(receipt) = result {
            receipt
                .consume_matching(&request.context, request.uid)
                .map_err(|_| LOST)?;
            return request.check(cancelled);
        }
        // Cancellation unparks this wait. Proc/crypto calls are bounded but not
        // preemptible; neither cancellation nor Drop proves thread retirement.
        thread::park_timeout(Duration::from_millis(1));
    }
}

#[derive(Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Unused,
    Running,
    Ready,
    Spent,
}

// One concrete task owns all worker correlation data until debit's client and
// receipt have been destroyed, including unwind. The lease MUST be last.
struct DebitTask {
    service: Option<NativeAuthenticationAttemptServiceV1>,
    request: Arc<Request>,
    cancelled: Arc<AtomicBool>,
    _lease: Option<CoreAuthenticationWorkerLeaseV1>,
}
impl DebitTask {
    fn run(mut self) -> Result<()> {
        debit(
            self.service.take().ok_or(LOST)?,
            &self.request,
            &self.cancelled,
        )
    }
    fn backing_bound() -> usize {
        crate::integration_evidence::NativeAuthenticationAttemptClientV1::application_backing_bound(
        ) + std::mem::size_of::<Self>()
            + std::mem::size_of::<Request>()
            + 512
    }
}

#[derive(Default)]
pub(super) struct AttemptOwner {
    service: Option<NativeAuthenticationAttemptServiceV1>,
    request: Option<Arc<Request>>,
    worker: Option<JoinHandle<Result<()>>>,
    cancelled: Arc<AtomicBool>,
    phase: Phase,
    stopped_at: Option<Instant>,
    failed: bool,
    late: bool,
    join_failed: bool,
    // Last: retain fixed request/worker accounting through all actual data drop.
    backing: Option<CoreContactAuthenticationBackingV1>,
}
impl AttemptOwner {
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn completed_outcome_collected(&self) -> Result<bool> {
        self.backing
            .as_ref()
            .ok_or(LOST)?
            .completed_outcome_collected()
            .map_err(|_| LOST)
    }
    // Disposal only: do not apply an expired live-work fence to already collected
    // output. Every actual debit worker must already have joined and been consumed.
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn check_completed_quiescence(&self) -> Result<()> {
        if self.backing.is_none()
            || self.phase != Phase::Spent
            || self.worker.is_some()
            || self.request.is_some()
            || self.service.is_some()
            || self.stopped_at.is_some()
            || self.cancelled.load(Ordering::Acquire)
            || self.failed
            || self.join_failed
            || self.late
        {
            return Err(LOST);
        }
        Ok(())
    }

    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn begin_abandonment_dispatch(
        &self,
        work: &mut CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        self.check_reserved()?;
        self.check_work(work)?;
        if self.phase != Phase::Spent {
            return Err(LOST);
        }
        work.begin_dispatch_attempt(self.backing.as_ref().ok_or(LOST)?)
            .map_err(|_| LOST)?;
        self.check_reserved()?;
        self.check_work(work)
    }
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn ensure_reserved_for(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        if self.backing.is_none() {
            self.reserve_for(work)?;
        }
        self.check_work(work)?;
        self.check_backing()
    }
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn check_reserved(&self) -> Result<()> {
        if self.backing.is_none() || self.stopped_at.is_some() || self.failed {
            return Err(LOST);
        }
        self.check_backing()
    }
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn check_application_bound(&self, bytes: usize) -> Result<()> {
        self.check_reserved()?;
        if bytes
            > self
                .backing
                .as_ref()
                .ok_or(LOST)?
                .application_backing_limit()
        {
            return Err(LOST);
        }
        Ok(())
    }
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn join_failed(&self) -> bool {
        self.join_failed
    }
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn reserve_for(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        let result = (|| {
            if self.backing.is_some()
                || self.phase != Phase::Unused
                || self.service.is_some()
                || self.stopped_at.is_some()
                || self.failed
            {
                return Err(LOST);
            }
            let backing = work.reserve_authentication_backing().map_err(|_| LOST)?;
            self.backing = Some(backing);
            self.check_work(work)?;
            self.check_backing()
        })();
        if result.is_err() {
            self.failed = true;
            self.begin_cleanup();
        }
        result
    }
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) fn check_work(&self, work: &CoreContactAbandonmentConfirmationWorkV1) -> Result<()> {
        if self.failed || self.stopped_at.is_some() {
            return Err(LOST);
        }
        if let Some(backing) = &self.backing {
            backing.check_work(work).map_err(|_| LOST)?;
        }
        Ok(())
    }
    fn check_backing(&self) -> Result<()> {
        if let Some(backing) = &self.backing {
            backing.check_current().map_err(|_| LOST)?;
            if DebitTask::backing_bound() > backing.worker_backing_limit()
                || std::mem::size_of::<Self>() + std::mem::size_of::<Request>() + 4096
                    > backing.application_backing_limit()
            {
                return Err(LOST);
            }
        }
        Ok(())
    }
    pub(super) fn configure(
        &mut self,
        service: NativeAuthenticationAttemptServiceV1,
    ) -> Result<()> {
        if self.service.is_some() || self.phase != Phase::Unused || self.stopped_at.is_some() {
            return Err(LOST);
        }
        self.service = Some(service);
        Ok(())
    }
    pub(super) fn configured(&self) -> bool {
        self.service.is_some() && self.phase == Phase::Unused && self.stopped_at.is_none()
    }
    pub(super) fn advance(
        &mut self,
        context: &[u8; 32],
        uid: u32,
        deadline: Instant,
    ) -> Result<bool> {
        let result = (|| {
            self.check_backing()?;
            let result = self.advance_inner(context, uid, deadline)?;
            self.check_backing()?;
            Ok(result)
        })();
        if result.is_err() {
            self.failed = true;
            self.begin_cleanup();
        }
        result
    }
    fn advance_inner(&mut self, context: &[u8; 32], uid: u32, deadline: Instant) -> Result<bool> {
        if self.stopped_at.is_some() || self.failed || !uid_valid(uid) || *context == [0; 32] {
            return Err(LOST);
        }
        if self.phase == Phase::Unused {
            self.phase = Phase::Running; // Includes setup failure: no second attempt.
            let service = self.service.take().ok_or(LOST)?;
            let request = Arc::new(Request {
                context: Zeroizing::new(*context),
                uid,
                // This clock starts BEFORE worker dispatch, including scheduling
                // and joining; the client's own later clock cannot extend it.
                deadline: Deadline::new(deadline).map_err(|_| LOST)?,
            });
            request.check(&self.cancelled)?;
            let task = DebitTask {
                service: Some(service),
                request: request.clone(),
                cancelled: self.cancelled.clone(),
                _lease: self
                    .backing
                    .as_mut()
                    .map(|backing| backing.take_worker_lease().map_err(|_| LOST))
                    .transpose()?,
            };
            self.request = Some(request);
            self.worker = Some(
                thread::Builder::new()
                    .name("wbg-attempt".into())
                    .spawn(move || task.run())
                    .map_err(|_| LOST)?,
            );
            #[cfg(test)]
            COUNTS.with(|counts| {
                let (s, j, c) = counts.get();
                counts.set((s + 1, j, c));
            });
        }
        let request = self.request.as_ref().ok_or(LOST)?;
        request.check(&self.cancelled)?;
        if !request.matches(context, uid) {
            return Err(LOST);
        }
        if self.phase == Phase::Ready {
            return Ok(true);
        }
        let worker = self.worker.as_ref().ok_or(LOST)?;
        if !worker.is_finished() {
            return Ok(false);
        }
        // No blocking wait for running work. Completion is observed and taken
        // from the retained handle, never accepted from another caller or IPC.
        let joined = self.worker.take().ok_or(LOST)?.join();
        #[cfg(test)]
        COUNTS.with(|counts| {
            let (s, j, c) = counts.get();
            counts.set((s, j + 1, c));
        });
        let result = joined.map_err(|_| {
            self.join_failed = true;
            LOST
        })?;
        result?;
        self.request.as_ref().ok_or(LOST)?.check(&self.cancelled)?;
        self.phase = Phase::Ready;
        Ok(true)
    }
    pub(super) fn consume(&mut self, context: &[u8; 32], uid: u32) -> Result<()> {
        if self.check_backing().is_err() {
            self.failed = true;
            self.begin_cleanup();
            return Err(LOST);
        }
        let ready = self.phase == Phase::Ready;
        self.phase = Phase::Spent;
        let request = self.request.take().ok_or(LOST)?;
        if !ready
            || self.worker.is_some()
            || self.stopped_at.is_some()
            || self.failed
            || !request.matches(context, uid)
        {
            self.failed = true;
            self.begin_cleanup();
            return Err(LOST);
        }
        if request.check(&self.cancelled).is_err() || self.check_backing().is_err() {
            self.failed = true;
            self.begin_cleanup();
            return Err(LOST);
        }
        #[cfg(test)]
        COUNTS.with(|counts| {
            let (s, j, c) = counts.get();
            counts.set((s, j, c + 1));
        });
        Ok(())
    }
    pub(super) fn begin_cleanup(&mut self) {
        self.stopped_at.get_or_insert_with(Instant::now);
        self.cancelled.store(true, Ordering::Release);
        self.service = None;
        self.request = None;
        self.phase = Phase::Spent;
        if let Some(worker) = &self.worker {
            worker.thread().unpark();
        }
    }
    pub(super) fn poll_cleanup(&mut self) -> bool {
        let Some(stopped_at) = self.stopped_at else {
            return false;
        };
        let Some(worker) = &self.worker else {
            return true;
        };
        self.late |= stopped_at.elapsed() >= STOP_LIMIT;
        if !worker.is_finished() {
            return false;
        }
        // A normal cancellation/refusal is not a join failure. A panic is.
        if self.worker.take().expect("retained worker").join().is_err() {
            self.failed = true;
            self.join_failed = true;
        }
        #[cfg(test)]
        COUNTS.with(|counts| {
            let (s, j, c) = counts.get();
            counts.set((s, j + 1, c));
        });
        true
    }
    pub(super) fn is_pending(&self) -> bool {
        self.worker.is_some()
    }
    pub(super) fn failed(&self) -> bool {
        self.failed
    }
    pub(super) fn late(&self) -> bool {
        self.late
    }
}
impl Drop for AttemptOwner {
    fn drop(&mut self) {
        self.begin_cleanup();
        self.poll_cleanup();
        // Whole-owner abandonment can detach unfinished cooperative work. Its
        // late result has no receiver/authority and cannot start a prompt. The
        // supervisor's explicit retained cleanup is required for join evidence.
    }
}

#[cfg(test)]
thread_local! {
    static COUNTS: std::cell::Cell<(u32, u32, u32)> = const { std::cell::Cell::new((0, 0, 0)) };
}
#[cfg(all(test, feature = "native-linux-core-attempt-composition-tests"))]
pub(super) fn fixture_counts(reset: bool) -> (u32, u32, u32) {
    let counts = COUNTS.with(std::cell::Cell::get);
    if reset {
        COUNTS.with(|counts| counts.set((0, 0, 0)));
    }
    counts
}

#[cfg(test)]
#[path = "native_unlock_attempt_tests.rs"]
mod tests;
