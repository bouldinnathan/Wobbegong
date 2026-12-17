//! Concrete one-attempt prompt ownership, retained outside borrowed supervision.
//! Explicit repeated mode retains configuration, never a reusable account check.
//! No password, private-output admission, authentication permit or custody unlock.
use super::logind::NativeLogindErrorV1;
use crate::integration_evidence::native_authentication::{
    NativeAuthenticationProgressV1 as Progress,
    prompt::{NativeAuthenticationPromptProcessV1, NativePromptAccountCheckV1},
};
use std::{cell::RefCell, rc::Rc, time::Instant};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, TrustedDesktopWaylandV1};

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const LOST: NativeLogindErrorV1 = NativeLogindErrorV1::SourceLost;
const STOP_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

struct Configuration {
    prompt: LinuxClientExecutableV1,
    worker: LinuxClientExecutableV1,
    exec: LinuxClientExecutableV1,
    desktop: TrustedDesktopWaylandV1,
    policy: ([u8; 32], [u8; 32]),
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
impl Configuration {
    fn try_duplicate(&self) -> Result<Self> {
        Ok(Self {
            prompt: self.prompt.try_duplicate().map_err(|_| LOST)?,
            worker: self.worker.try_duplicate().map_err(|_| LOST)?,
            exec: self.exec.try_duplicate().map_err(|_| LOST)?,
            desktop: self.desktop.clone(),
            policy: self.policy,
        })
    }
}

#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
struct Repeated {
    configuration: Configuration,
    service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
    previous_scope: Option<zeroize::Zeroizing<[u8; 32]>>,
}

#[derive(Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Unused,
    Attempted,
    Checked,
}

#[derive(Default)]
struct State {
    configuration: Option<Configuration>,
    owner: Option<NativeAuthenticationPromptProcessV1>,
    phase: Phase,
    stopped_at: Option<Instant>,
    failed: bool,
    late: bool,
    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    attempt: super::unlock_attempt::AttemptOwner,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    repeated: Option<Repeated>,
}
impl Drop for State {
    fn drop(&mut self) {
        if let Some(owner) = &mut self.owner {
            owner.cancel();
        }
    }
}

// Only the supervisor and its concrete attached-profile driver share this one
// slot. Cancellation cannot drop a still-unobserved prompt into an async future.
#[derive(Clone, Default)]
pub(super) struct PromptOwner(Rc<RefCell<State>>);

pub(super) enum Start {
    NotConfigured,
    Spent,
    Started,
}

impl PromptOwner {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn configure_repeated(
        &self,
        service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: TrustedDesktopWaylandV1,
        policy: ([u8; 32], [u8; 32]),
    ) -> Result<()> {
        let configuration = Configuration {
            prompt,
            worker,
            exec,
            desktop,
            policy,
        };
        let first = configuration.try_duplicate()?;
        self.configure_service(service.try_duplicate().map_err(|_| LOST)?)?;
        self.configure(
            first.prompt,
            first.worker,
            first.exec,
            first.desktop,
            first.policy,
        )?;
        self.0.borrow_mut().repeated = Some(Repeated {
            configuration,
            service,
            previous_scope: None,
        });
        Ok(())
    }

    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    pub(super) fn configure_service(
        &self,
        service: crate::integration_evidence::NativeAuthenticationAttemptServiceV1,
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        if state.configuration.is_some()
            || state.phase != Phase::Unused
            || state.stopped_at.is_some()
        {
            return Err(LOST);
        }
        state.attempt.configure(service)
    }

    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    pub(super) fn advance_attempt(
        &self,
        scope: &[u8; 32],
        uid: u32,
        deadline: Instant,
    ) -> Result<bool> {
        let mut state = self.0.borrow_mut();
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if state.phase != Phase::Unused && state.repeated.is_some() {
            // Only a new checked retained-core request can reach this path.
            // No old child/thread may be abandoned, no sticky failure erased,
            // and the already-consumed request can never initiate another debit.
            if let Err(error) = state.prepare_next(scope, deadline) {
                state.failed = true;
                drop(state);
                self.begin_cleanup();
                return Err(error);
            }
        }
        // Preserve the existing one-attempt refusal path after normal prompt
        // retirement. This can only reach start's Spent branch: no second debit,
        // process, result or authentication authority is made available.
        if state.phase != Phase::Unused {
            return Ok(true);
        }
        if state.stopped_at.is_some() {
            return Err(LOST);
        }
        if state.configuration.is_none() {
            return Ok(false);
        }
        state.attempt.advance(scope, uid, deadline)
    }

    pub(super) fn configure(
        &self,
        prompt: LinuxClientExecutableV1,
        worker: LinuxClientExecutableV1,
        exec: LinuxClientExecutableV1,
        desktop: TrustedDesktopWaylandV1,
        policy: ([u8; 32], [u8; 32]),
    ) -> Result<()> {
        let mut state = self.0.borrow_mut();
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        if !state.attempt.configured() {
            return Err(LOST);
        }
        if state.configuration.is_some()
            || state.owner.is_some()
            || state.phase != Phase::Unused
            || state.stopped_at.is_some()
            || policy.0 == [0; 32]
            || policy.1 == [0; 32]
        {
            return Err(LOST);
        }
        state.configuration = Some(Configuration {
            prompt,
            worker,
            exec,
            desktop,
            policy,
        });
        Ok(())
    }

    // Inputs are accessible only to the retained context's checked caller, not
    // a public username/context/deadline callback or GUI request field.
    pub(super) fn start(
        &self,
        scope: [u8; 32],
        username: &str,
        account_uid: u32,
        deadline: Instant,
    ) -> Result<Start> {
        let mut state = self.0.borrow_mut();
        if state.phase != Phase::Unused || state.stopped_at.is_some() {
            return Ok(Start::Spent);
        }
        let Some(configuration) = state.configuration.take() else {
            return Ok(Start::NotConfigured);
        };
        // Spent before any fallible work; failure never reinstalls artifacts or
        // permits retries. This is per-supervisor, not persistent throttling.
        state.phase = Phase::Attempted;
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if let Some(repeated) = &mut state.repeated {
            repeated.previous_scope = Some(zeroize::Zeroizing::new(scope));
        }
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        state.attempt.consume(&scope, account_uid)?;
        #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
        let _ = account_uid;
        let owner = NativeAuthenticationPromptProcessV1::spawn_authorized(
            configuration.prompt,
            configuration.worker,
            configuration.exec,
            &configuration.desktop,
            scope,
            username,
            configuration.policy,
            deadline,
        )
        .map_err(|_| LOST)?;
        // Retain immediately, before any fallible post-spawn native fence.
        state.owner = Some(owner);
        #[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
        ACCOUNT_MATCH.with(|value| {
            value.set(
                state
                    .owner
                    .as_ref()
                    .is_some_and(|owner| owner.fixture_request_matches(&scope, "fixture")),
            );
        });
        #[cfg(test)]
        COUNTS.with(|counts| {
            let (started, reaped, killed) = counts.get();
            counts.set((started.saturating_add(1).min(64), reaped, killed));
        });
        Ok(Start::Started)
    }

    // Preserve the concrete once-taken check and its original clock. Neither
    // pending progress nor a spent attempt may become a checked credential.
    pub(super) fn advance(&self, scope: &[u8; 32]) -> Result<Option<NativePromptAccountCheckV1>> {
        let mut state = self.0.borrow_mut();
        if state.stopped_at.is_some() {
            return Err(LOST);
        }
        let owner = state.owner.as_mut().ok_or(LOST)?;
        if owner.poll_once().map_err(|_| LOST)? != Progress::Reaped {
            return Ok(None);
        }
        let checked = owner.take_check().map_err(|_| LOST)?.ok_or(LOST)?;
        if !checked.matches_context(scope) {
            return Err(LOST);
        }
        state.phase = Phase::Checked;
        #[cfg(test)]
        CHECKS.with(|value| value.set(value.get().saturating_add(1).min(64)));
        Ok(Some(checked))
    }

    // Normal retirement is distinct from cancellation. Only a concrete taken
    // check may keep configuration for a later, independently checked request.
    pub(super) fn retire_checked(&self) -> Result<()> {
        let mut state = self.0.borrow_mut();
        if state.phase != Phase::Checked || state.stopped_at.is_some() {
            return Err(LOST);
        }
        state.begin_retirement();
        Ok(())
    }

    pub(super) fn begin_cleanup(&self) {
        let mut state = self.0.borrow_mut();
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        {
            state.repeated = None;
        }
        if state.phase == Phase::Checked {
            state.phase = Phase::Attempted;
        }
        state.begin_retirement();
    }

    // No sleep/await and no renewed deadline; independent source joins keep
    // being polled even when the prompt's wait fails or has not completed.
    pub(super) fn poll_cleanup(&self) -> bool {
        let mut state = self.0.borrow_mut();
        let Some(stopped_at) = state.stopped_at else {
            return false;
        };
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        let attempt_joined = state.attempt.poll_cleanup();
        #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
        let attempt_joined = true;
        let Some(owner) = &mut state.owner else {
            return attempt_joined;
        };
        let exit = owner.poll_retirement();
        state.late |= stopped_at.elapsed() >= STOP_LIMIT;
        match exit {
            Ok((Some(status), parent_late)) => {
                state.late |= parent_late;
                #[cfg(not(test))]
                let _ = status;
                #[cfg(test)]
                COUNTS.with(|counts| {
                    use std::os::unix::process::ExitStatusExt;
                    let (started, reaped, killed) = counts.get();
                    counts.set((
                        started,
                        reaped.saturating_add(1).min(64),
                        killed
                            .saturating_add(u32::from(status.signal() == Some(9)))
                            .min(64),
                    ));
                });
                state.owner = None;
                attempt_joined
            }
            Ok((None, parent_late)) => {
                state.late |= parent_late;
                false
            }
            Err(_) => {
                state.failed = true;
                false
            }
        }
    }

    pub(super) fn poll_if_retiring(&self) -> Result<()> {
        if self.0.borrow().stopped_at.is_some() {
            self.poll_cleanup();
        }
        if self.failed() || self.late() {
            return Err(LOST);
        }
        Ok(())
    }
    pub(super) fn failed(&self) -> bool {
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        if self.0.borrow().attempt.failed() {
            return true;
        }
        self.0.borrow().failed
    }
    pub(super) fn is_pending(&self) -> bool {
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        if self.0.borrow().attempt.is_pending() {
            return true;
        }
        self.0.borrow().owner.is_some()
    }
    pub(super) fn late(&self) -> bool {
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        if self.0.borrow().attempt.late() {
            return true;
        }
        self.0.borrow().late
    }
}

impl State {
    fn begin_retirement(&mut self) {
        self.stopped_at.get_or_insert_with(Instant::now);
        self.configuration = None;
        #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
        self.attempt.begin_cleanup();
        if let Some(owner) = &mut self.owner {
            owner.cancel();
        }
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    fn check_next(
        &self,
        scope: &[u8; 32],
        deadline: Instant,
        previous: Option<&[u8; 32]>,
    ) -> Result<()> {
        if self.phase != Phase::Checked
            || self.stopped_at.is_none()
            || self.owner.is_some()
            || self.attempt.is_pending()
            || self.failed
            || self.late
            || self.attempt.failed()
            || self.attempt.late()
            || *scope == [0; 32]
            || deadline <= Instant::now()
            || previous.is_none_or(|previous| previous == scope)
        {
            return Err(LOST);
        }
        Ok(())
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    fn prepare_next(&mut self, scope: &[u8; 32], deadline: Instant) -> Result<()> {
        let repeated = self.repeated.as_ref().ok_or(LOST)?;
        self.check_next(scope, deadline, repeated.previous_scope.as_deref())?;
        let configuration = repeated.configuration.try_duplicate()?;
        let mut attempt = super::unlock_attempt::AttemptOwner::default();
        attempt.configure(repeated.service.try_duplicate().map_err(|_| LOST)?)?;
        // The old attempt was joined and fully retired, not reset/reused. The
        // new owner captures this new request's original deadline on dispatch.
        self.attempt = attempt;
        self.configuration = Some(configuration);
        self.phase = Phase::Unused;
        self.stopped_at = None;
        Ok(())
    }
}

#[cfg(test)]
thread_local! {
    static COUNTS: std::cell::Cell<(u32, u32, u32)> = const { std::cell::Cell::new((0, 0, 0)) };
    static CHECKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}
#[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
thread_local! {
    static ACCOUNT_MATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
#[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
pub(super) fn fixture_account_matches() -> bool {
    ACCOUNT_MATCH.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-credential-composition-tests"))]
pub(super) fn fixture_checks() -> u32 {
    CHECKS.with(std::cell::Cell::get)
}
#[cfg(all(test, feature = "native-linux-core-unlock-context-tests"))]
pub(super) fn fixture_counts(reset: bool) -> (u32, u32, u32) {
    let counts = COUNTS.with(std::cell::Cell::get);
    if reset {
        COUNTS.with(|value| value.set((0, 0, 0)));
        CHECKS.with(|value| value.set(0));
        ACCOUNT_MATCH.with(|value| value.set(false));
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn artifact(tag: u8) -> LinuxClientExecutableV1 {
        let mut file = std::fs::File::from(
            rustix::fs::memfd_create(
                c"public-prompt-shape-fixture",
                rustix::fs::MemfdFlags::CLOEXEC,
            )
            .unwrap(),
        );
        let mut bytes = [tag; 64];
        bytes[..4].copy_from_slice(b"\x7fELF");
        file.write_all(&bytes).unwrap();
        LinuxClientExecutableV1::stage_authorized_local_build(file, Sha256::digest(bytes).into())
            .unwrap()
    }
    fn configure(owner: &PromptOwner, policy: ([u8; 32], [u8; 32])) -> Result<()> {
        owner.configure(
            artifact(1),
            artifact(2),
            artifact(3),
            TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap(),
            policy,
        )
    }
    fn deadline() -> Instant {
        Instant::now() + std::time::Duration::from_secs(5)
    }

    #[test]
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    fn repeated_prompt_guard_never_renews_consumed_or_failed_work() {
        // Pure refusal guards only: no service, child or receipt is constructed.
        // Passing this guard alone cannot configure, debit or authenticate.
        for fault in 0..10 {
            let mut state = State::default();
            state.phase = Phase::Checked;
            state.stopped_at = Some(Instant::now());
            let mut scope = [8; 32];
            let mut end = deadline();
            let mut previous = Some(&[7; 32]);
            assert!(state.check_next(&scope, end, previous).is_ok());
            match fault {
                0 => state.phase = Phase::Unused,
                1 => state.phase = Phase::Attempted,
                2 => state.stopped_at = None,
                3 => state.failed = true,
                4 => state.late = true,
                5 => scope = [7; 32],
                6 => end = Instant::now(),
                7 => previous = None,
                8 => scope = [0; 32],
                9 => {
                    // Invalid account refuses before any worker is spawned.
                    assert!(state.attempt.advance(&scope, 0, end).is_err());
                    assert!(state.attempt.failed());
                }
                _ => unreachable!(),
            }
            assert!(state.check_next(&scope, end, previous).is_err());
            assert!(
                state.prepare_next(&[8; 32], deadline()).is_err(),
                "no factory can be synthesized"
            );
        }
        let owner = PromptOwner::default();
        assert!(owner.retire_checked().is_err());
        {
            let mut state = owner.0.borrow_mut();
            state.phase = Phase::Checked;
        }
        owner.retire_checked().unwrap();
        let first_stop = owner.0.borrow().stopped_at;
        owner.begin_cleanup();
        assert!(owner.0.borrow().phase == Phase::Attempted);
        assert!(owner.0.borrow().repeated.is_none());
        assert_eq!(owner.0.borrow().stopped_at, first_stop);
        assert!(owner.retire_checked().is_err());
    }

    #[test]
    fn unlock_prompt_unconfigured_owner_never_attempts_spawn() {
        let owner = PromptOwner::default();
        assert!(matches!(
            owner.start([7; 32], "fixture", 1000, deadline()),
            Ok(Start::NotConfigured)
        ));
        assert!(owner.0.borrow().phase == Phase::Unused);
        assert!(!owner.is_pending());
        assert!(!owner.poll_cleanup());
        owner.begin_cleanup();
        assert!(owner.poll_cleanup());
        assert!(!owner.failed() && !owner.late());
    }

    #[test]
    #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
    fn unlock_prompt_configuration_refuses_missing_pins_reuse_and_post_stop() {
        for policy in [([0; 32], [9; 32]), ([8; 32], [0; 32])] {
            let owner = PromptOwner::default();
            assert!(configure(&owner, policy).is_err());
            assert!(owner.0.borrow().configuration.is_none());
        }
        let owner = PromptOwner::default();
        configure(&owner, ([8; 32], [9; 32])).unwrap();
        assert!(configure(&owner, ([8; 32], [9; 32])).is_err());
        owner.begin_cleanup();
        assert!(configure(&owner, ([8; 32], [9; 32])).is_err());
        assert!(owner.0.borrow().configuration.is_none());
    }

    #[test]
    #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
    fn unlock_prompt_failed_setup_spends_the_attempt_and_cannot_be_replaced() {
        let owner = PromptOwner::default();
        configure(&owner, ([8; 32], [9; 32])).unwrap();
        // An expired deadline refuses before spawn, not a synthetic success.
        let expired = Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap();
        assert!(owner.start([7; 32], "fixture", 1000, expired).is_err());
        assert!(owner.0.borrow().phase == Phase::Attempted);
        assert!(owner.0.borrow().configuration.is_none());
        assert!(!owner.is_pending());
        assert!(matches!(
            owner.start([7; 32], "fixture", 1000, deadline()),
            Ok(Start::Spent)
        ));
        assert!(configure(&owner, ([8; 32], [9; 32])).is_err());
        owner.begin_cleanup();
        assert!(owner.poll_cleanup());
    }

    #[test]
    #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
    fn unlock_prompt_retained_stop_clock_and_failure_cannot_be_reset_by_borrows() {
        let owner = PromptOwner::default();
        configure(&owner, ([8; 32], [9; 32])).unwrap();
        let borrowed = owner.clone();
        borrowed.begin_cleanup();
        let first = owner.0.borrow().stopped_at.unwrap();
        drop(borrowed);
        owner.0.borrow_mut().failed = true;
        owner.begin_cleanup();
        assert!(owner.poll_cleanup());
        assert_eq!(owner.0.borrow().stopped_at, Some(first));
        assert!(owner.failed());
        assert!(owner.poll_if_retiring().is_err());
        assert!(matches!(
            owner.start([7; 32], "fixture", 1000, deadline()),
            Ok(Start::Spent)
        ));
    }

    #[test]
    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    fn unlock_prompt_requires_counter_configuration_with_no_legacy_fallback() {
        let owner = PromptOwner::default();
        assert!(configure(&owner, ([8; 32], [9; 32])).is_err());
        assert!(owner.0.borrow().configuration.is_none());
        assert!(!owner.is_pending());
        assert!(matches!(
            owner.start([7; 32], "fixture", 1000, deadline()),
            Ok(Start::NotConfigured)
        ));
        owner.begin_cleanup();
        assert!(owner.poll_cleanup());
    }

    #[test]
    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    fn unlock_prompt_spent_counter_slot_only_allows_repeat_refusal() {
        COUNTS.with(|counts| counts.set((0, 0, 0)));
        for retired in [false, true] {
            let owner = PromptOwner::default();
            // Private refusal-state injection only: no artifacts, service,
            // authentication result or public success constructor exists here.
            owner.0.borrow_mut().phase = Phase::Attempted;
            if retired {
                owner.begin_cleanup();
            }
            assert_eq!(owner.advance_attempt(&[7; 32], 1000, deadline()), Ok(true));
            assert!(matches!(
                owner.start([7; 32], "fixture", 1000, deadline()),
                Ok(Start::Spent)
            ));
            assert!(!owner.is_pending());
            assert!(!owner.0.borrow().attempt.configured());
            assert!(owner.0.borrow().configuration.is_none());
            owner.0.borrow_mut().failed = true;
            assert!(
                owner.poll_if_retiring().is_err(),
                "spent-slot refusal must not clear failures"
            );
        }
        let cancelled = PromptOwner::default();
        cancelled.begin_cleanup();
        assert!(
            cancelled
                .advance_attempt(&[7; 32], 1000, deadline())
                .is_err(),
            "cancellation before prompt startup must remain fenced"
        );
        assert_eq!(COUNTS.with(std::cell::Cell::get), (0, 0, 0));
    }

    #[test]
    #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
    #[ignore = "requires own-build held prompt and explicit private-login1 fixture opt-in"]
    fn unlock_prompt_internal_stop_deadline_precedes_later_supervisor_cleanup() {
        use std::io::Read;
        assert_eq!(
            std::env::var("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST").as_deref(),
            Ok("1")
        );
        let executable = std::env::current_exe().unwrap();
        let file = std::fs::File::open(
            executable
                .parent()
                .unwrap()
                .parent()
                .unwrap()
                .join("wobbegong-authentication-held-prompt-fixture"),
        )
        .unwrap();
        let mut bytes = Vec::new();
        let cap = wobbegong_secure_client_session::MAX_CLIENT_EXECUTABLE_BYTES_V1;
        file.try_clone()
            .unwrap()
            .take(cap + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() as u64 <= cap);
        let prompt = LinuxClientExecutableV1::stage_authorized_local_build(
            file,
            Sha256::digest(bytes).into(),
        )
        .unwrap();
        let owner = PromptOwner::default();
        owner
            .configure(
                prompt,
                artifact(2),
                artifact(3),
                TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap(),
                ([8; 32], [9; 32]),
            )
            .unwrap();
        assert!(matches!(
            owner.start([7; 32], "fixture", 1000, deadline()),
            Ok(Start::Started)
        ));
        // The concrete process cancels before its enclosing state sees the fault.
        // No bootstrap/credential/PAM/display action is driven in this test.
        owner.0.borrow_mut().owner.as_mut().unwrap().cancel();
        std::thread::sleep(STOP_LIMIT + std::time::Duration::from_millis(50));
        owner.begin_cleanup();
        assert!(
            owner.poll_cleanup(),
            "held direct child must actually be reaped"
        );
        assert!(
            owner.late(),
            "the earlier process deadline must not be renewed"
        );
        assert!(!owner.failed());
        owner.begin_cleanup();
        assert!(owner.poll_cleanup());
        assert!(owner.late());
        assert!(owner.poll_if_retiring().is_err());
    }
}
