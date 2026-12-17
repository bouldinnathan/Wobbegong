//! Actual pre-custody host ownership outside cancellable supervision borrows.
//! Pairing is a scheduling prerequisite, never account or mutation authority.
use super::logind::NativeLogindErrorV1;
use crate::integration_evidence::{
    NativeAuthenticationHostProgressV1 as Progress, NativeAuthenticationHostV1,
};
use std::{
    cell::RefCell,
    rc::Rc,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{
    CoreAuthenticationHostBackingV1, LinuxClientAttachmentV1, LinuxClientExecutableV1,
    TrustedDesktopWaylandV1,
};

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Active,
    Stopping,
    Joined,
}

struct State {
    host: NativeAuthenticationHostV1,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    request: Option<Rc<RefCell<super::abandonment_authentication::Request>>>,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    service: Option<crate::integration_evidence::NativeAuthenticationAttemptServiceV1>,
    failed: bool,
    late: bool,
    phase: Phase,
    // Must outlive actual host destruction, including failed/cancelled startup.
    backing: CoreAuthenticationHostBackingV1,
}

// An unconfigured supervisor allocates nothing. Only the supervisor and its
// concrete attached-profile driver share an already charged, fixed owner.
#[derive(Clone, Default)]
pub(super) struct HostOwner(Option<Rc<RefCell<State>>>);

impl HostOwner {
    #[cfg(all(
        test,
        feature = "native-linux-core-attempt-composition-tests",
        feature = "native-linux-authentication-host-tests",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    pub(super) fn fixture_request_alias(
        &self,
    ) -> Rc<RefCell<super::abandonment_authentication::Request>> {
        self.0
            .as_ref()
            .unwrap()
            .borrow()
            .request
            .as_ref()
            .unwrap()
            .clone()
    }

    #[allow(clippy::too_many_arguments)] // Fixed admitted executable tuple; no provider.
    pub(super) fn start(
        &mut self,
        attachment: &mut LinuxClientAttachmentV1,
        host: LinuxClientExecutableV1,
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: &TrustedDesktopWaylandV1,
        policy: ([u8; 32], [u8; 32]),
    ) -> Result<()> {
        if self.0.is_some() {
            return Err(LOST);
        }
        let backing = attachment
            .reserve_authentication_host_backing(desktop)
            .map_err(|_| LOST)?;
        let bound = NativeAuthenticationHostV1::application_backing_bound()
            .checked_add(std::mem::size_of::<State>() + 256)
            .ok_or(LOST)?;
        if bound > backing.backing_limit() {
            return Err(LOST);
        }
        attachment
            .check_authentication_host_backing(&backing)
            .map_err(|_| LOST)?;
        let host = NativeAuthenticationHostV1::spawn_authorized(
            host,
            prompt,
            worker,
            exec,
            desktop,
            policy,
            Instant::now() + Duration::from_secs(5),
        )
        .map_err(|_| LOST)?;
        // Retain before every fallible post-spawn check. The charge is last.
        self.0 = Some(Rc::new(RefCell::new(State {
            host,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            request: None,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            service: None,
            failed: false,
            late: false,
            phase: Phase::Active,
            backing,
        })));
        self.check(attachment).map(|_| ())
    }

    // Called inside the same actual source/child/selected-owner fences. Starting
    // permits protocol startup only; Ready permits scheduling selected work.
    // No public Boolean, caller receipt or arbitrary authentication work enters.
    pub(super) fn check(&self, attachment: &mut LinuxClientAttachmentV1) -> Result<bool> {
        let Some(owner) = &self.0 else {
            return Ok(true);
        };
        let mut state = owner.try_borrow_mut().map_err(|_| LOST)?;
        let result = (|| {
            if state.failed || state.phase != Phase::Active {
                return Err(LOST);
            }
            attachment
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            if let Some(request) = state.request.clone() {
                // Generic supervision cannot consume application records before
                // the exact request's actual source/account check in advance.
                request
                    .try_borrow_mut()
                    .map_err(|_| LOST)?
                    .check_scheduled()?;
                state.host.check_liveness().map_err(|_| LOST)?;
                attachment
                    .check_authentication_host_backing(&state.backing)
                    .map_err(|_| LOST)?;
                request
                    .try_borrow_mut()
                    .map_err(|_| LOST)?
                    .check_scheduled()?;
                return Ok(true);
            }
            let progress = state.host.poll_once().map_err(|_| LOST)?;
            attachment
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            match progress {
                Progress::Starting => Ok(false),
                Progress::Ready => Ok(true),
                // Pending without its exact retained request is never admitted.
                Progress::Pending | Progress::Finished => Err(LOST),
            }
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }

    pub(super) fn begin_cleanup(&self) {
        if let Some(owner) = &self.0 {
            let mut state = owner.borrow_mut();
            state.stop();
        }
    }

    pub(super) fn poll_cleanup(&self) -> bool {
        let Some(owner) = &self.0 else {
            return true;
        };
        let mut state = owner.borrow_mut();
        state.stop();
        #[cfg(not(feature = "native-linux-contact-ceremony-prompt-evidence"))]
        let worker_joined = true;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let mut worker_joined = true;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if let Some(request) = state.request.clone() {
            let mut request = request.borrow_mut();
            worker_joined = request.attempt.poll_cleanup();
            state.failed |= request.attempt.join_failed();
            state.late |= request.attempt.late();
        }
        if state.phase != Phase::Joined {
            match state.host.poll_cleanup() {
                Ok((joined, late)) => {
                    if joined {
                        state.phase = Phase::Joined;
                    }
                    state.late |= late;
                }
                Err(_) => state.failed = true,
            }
        }
        // Keep request backing through actual host and worker cleanup, then
        // destruction. A weak confirmation handle cannot prolong this lease.
        let joined = state.phase == Phase::Joined && worker_joined;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if joined {
            state.request = None;
        }
        joined
    }

    pub(super) fn failed(&self) -> bool {
        self.0.as_ref().is_some_and(|state| state.borrow().failed)
    }

    pub(super) fn late(&self) -> bool {
        self.0.as_ref().is_some_and(|state| state.borrow().late)
    }
}

impl State {
    fn stop(&mut self) {
        if self.phase == Phase::Active {
            self.phase = Phase::Stopping;
        }
        self.host.begin_cleanup();
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if let Some(request) = &self.request {
            request.borrow_mut().begin_cleanup();
        }
    }
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[derive(Clone, Default)]
pub(super) struct HostLink(std::rc::Weak<RefCell<State>>);

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
impl HostOwner {
    pub(super) fn link(&self) -> HostLink {
        HostLink(
            self.0
                .as_ref()
                .map_or_else(std::rc::Weak::new, Rc::downgrade),
        )
    }
    pub(super) fn has_request(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|owner| owner.borrow().request.is_some())
    }
    pub(super) fn configure_service(
        &self,
        service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
    ) -> Result<()> {
        let mut state = self
            .0
            .as_ref()
            .ok_or(LOST)?
            .try_borrow_mut()
            .map_err(|_| LOST)?;
        if state.phase != Phase::Active
            || state.failed
            || state.service.is_some()
            || state.request.is_some()
        {
            return Err(LOST);
        }
        state.service = Some(service);
        Ok(())
    }
}

#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
impl HostLink {
    // Consume the concrete finished native owner before releasing its original
    // request allocation. No replacement result, caller Boolean or generic work
    // provider can retire a job. All later operations need their own fresh debit.
    pub(super) fn finish_completed(
        &self,
        child: &mut LinuxClientAttachmentV1,
        completed: crate::integration_evidence::NativeProfileAbandonmentConfirmationV1,
    ) -> Result<()> {
        let owner = self.0.upgrade().ok_or(LOST)?;
        let mut state = owner.try_borrow_mut().map_err(|_| LOST)?;
        let result = (|| {
            if state.phase != Phase::Active || state.failed {
                return Err(LOST);
            }
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            let request = state.request.as_ref().ok_or(LOST)?;
            completed
                .check_finished_request(request)
                .map_err(|_| LOST)?;
            request
                .try_borrow_mut()
                .map_err(|_| LOST)?
                .finish_completed()?;
            // The original result/ACK/Ready exchange already joined the inner
            // prompt/worker. Require the actual same host's idle protocol now.
            if state.host.poll_once().map_err(|_| LOST)? != Progress::Ready {
                return Err(LOST);
            }
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            drop(completed);
            // Destroy every original native weak handle before its charged
            // request allocation. Any surviving alias keeps the job retained
            // for whole-host cleanup and makes this finish fail closed.
            if Rc::get_mut(state.request.as_mut().ok_or(LOST)?).is_none() {
                return Err(LOST);
            }
            state.request = None;
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            if state.host.poll_once().map_err(|_| LOST)? != Progress::Ready {
                return Err(LOST);
            }
            Ok(())
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }

    pub(super) fn begin(
        &self,
        child: &mut LinuxClientAttachmentV1,
        mut request: super::abandonment_authentication::Request,
        abandoned: Rc<std::cell::Cell<bool>>,
    ) -> Result<super::abandonment_authentication::Handle> {
        let owner = self.0.upgrade().ok_or(LOST)?;
        let mut state = owner.try_borrow_mut().map_err(|_| LOST)?;
        let result = (|| {
            if state.phase != Phase::Active || state.failed || state.request.is_some() {
                return Err(LOST);
            }
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            request.check()?;
            if state.host.poll_once().map_err(|_| LOST)? != Progress::Ready {
                return Err(LOST);
            }
            request.attempt.configure(
                state
                    .service
                    .as_ref()
                    .ok_or(LOST)?
                    .try_duplicate()
                    .map_err(|_| LOST)?,
            )?;
            request.check()?;
            // Retain before fallible post-install checks. No worker has started.
            let request = Rc::new(RefCell::new(request));
            let handle = super::abandonment_authentication::Handle::new(&request, abandoned);
            state.request = Some(request);
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            Ok(handle)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
    pub(super) fn advance(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &mut super::profiles::NativeProfileLifecycleV1,
        handle: &super::abandonment_authentication::Handle,
        work: &wobbegong_secure_client_session::CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<bool> {
        let owner = self.0.upgrade().ok_or(LOST)?;
        let mut state = owner.try_borrow_mut().map_err(|_| LOST)?;
        let result = (|| {
            if state.phase != Phase::Active || state.failed {
                return Err(LOST);
            }
            let request = state.request.clone().ok_or(LOST)?;
            if !handle.matches(&request) {
                return Err(LOST);
            }
            handle.check_work(work)?;
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            let ready = request.try_borrow_mut().map_err(|_| LOST)?.advance(
                &mut state.host,
                child,
                native,
            )?;
            child
                .check_authentication_host_backing(&state.backing)
                .map_err(|_| LOST)?;
            handle.check_work(work)?;
            Ok(ready)
        })();
        if result.is_err() {
            state.failed = true;
            state.stop();
        }
        result
    }
}

#[cfg(test)]
#[path = "native_credential_host_tests.rs"]
mod tests;
