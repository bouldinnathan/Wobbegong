//! Actual fixed-policy PAM checks, not fresh-human or native-operation authority.

use super::native_pam_policy::{NativePamPolicySnapshotV1, POLICY_NAME};
use pam_client2::{Context, Flag};
use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod conversation;
mod process;

const CEREMONY_LIMIT: Duration = Duration::from_secs(120);
const PASSWORD_LIMIT: usize = 511;
const FLAGS: Flag = Flag::DISALLOW_NULL_AUTHTOK.union(Flag::SILENT);
type Result<T> = std::result::Result<T, NativePamTransactionErrorV1>;
const REFUSED: NativePamTransactionErrorV1 = NativePamTransactionErrorV1;

/// Content-free refusal; no username, password, PAM message or raw error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativePamTransactionErrorV1;
impl fmt::Display for NativePamTransactionErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native authentication transaction unavailable")
    }
}
impl std::error::Error for NativePamTransactionErrorV1 {}
fn unavailable<T>(_: T) -> NativePamTransactionErrorV1 {
    REFUSED
}

/// Revocation only: clones share one irreversible cancellation bit.
///
/// This cannot interrupt a blocking PAM/NSS/filesystem call. An independently
/// admitted parent must enforce the original deadline and own kill/reaping.
#[derive(Clone)]
pub struct NativePamCancellationV1(Arc<AtomicBool>);
impl NativePamCancellationV1 {
    /// Permanently cancel this transaction; no reset or successful result exists.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Release);
    }
    fn check(&self) -> Result<()> {
        if self.0.load(Ordering::Acquire) {
            Err(REFUSED)
        } else {
            Ok(())
        }
    }
}
impl fmt::Debug for NativePamCancellationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePamCancellationV1([REDACTED])")
    }
}

/// Thread-bound, one-attempt PAM transaction owner for a dedicated worker.
///
/// This does not spawn/admit a process or a credential surface, and is never a
/// GUI command, authentication receipt or unlock permit. The embedding worker
/// must be an independently admitted, short-lived executable with trusted
/// loader/libraries, descriptor confinement, authenticated encrypted input and
/// output, and a supervisor that owns its original deadline and exact cleanup.
/// Neither a username argument nor password checking proves human presence.
///
/// Call `harden` before collecting or receiving any credential. It permanently
/// disables ordinary dumpability and lowers both core-file limits to zero;
/// neither failure nor Drop restores them. It refuses root/set-ID credentials,
/// active/inheritable/permitted/ambient capabilities, tracing and multiple
/// threads. These observations do not defeat a hostile kernel, privileged
/// tracer, already compromised executable, display stack or memory swap.
/// Inherited `no_new_privs` is never disabled: a PAM helper requiring set-ID may
/// consequently fail, without fallback or a request for elevated privilege.
///
/// The safe binding copies a password into `CString` and C response allocations;
/// not every copy is explicitly wiped. Only our owned buffer is zeroizing.
/// The worker MUST exit after either outcome; this library cannot enforce exit
/// or attest third-party cleanup. No full memory-erasure guarantee is made.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativePamWorkerV1;
/// let forged = NativePamWorkerV1 { process: None };
/// ```
pub struct NativePamWorkerV1 {
    process: Option<process::Process>,
    cancellation: NativePamCancellationV1,
    started: Instant,
}
impl NativePamWorkerV1 {
    /// Harden this dedicated process once, before credentials enter it.
    ///
    /// # Errors
    /// Refuses an unsafe process context, repeated entry, unsupported PAM ABI,
    /// failed hardening or failed post-hardening revalidation. Changes already
    /// applied are not rolled back; exit the worker after any refusal.
    pub fn harden() -> Result<Self> {
        let started = Instant::now();
        let process = process::Process::harden()?;
        let mut worker = Self {
            process: Some(process),
            cancellation: NativePamCancellationV1(Arc::new(AtomicBool::new(false))),
            started,
        };
        worker.check_environment()?;
        Ok(worker)
    }

    /// Obtain revocation-only ownership; this cannot manufacture a success.
    #[must_use]
    pub fn cancellation(&self) -> NativePamCancellationV1 {
        self.cancellation.clone()
    }

    /// Revalidate the same hardened process before credential collection.
    ///
    /// # Errors
    /// Refuses cancellation, age expiry, changed context or earlier failure.
    /// Refusal permanently retires this owner even if process settings recover.
    pub fn check_environment(&mut self) -> Result<()> {
        let result = (|| {
            bounded_observation(
                self.started,
                limit(self.started)?,
                &self.cancellation,
                || self.process.as_ref().ok_or(REFUSED)?.check(),
                Instant::now,
            )
        })();
        if result.is_err() {
            self.process = None;
            self.cancellation.cancel();
        }
        result
    }

    /// Consume one attempt against the fixed policy and actual current OS user.
    ///
    /// `admitted_username` must come from the independently admitted broker;
    /// current NSS resolution must match it before and after PAM work. Passwords
    /// must arrive from a separately admitted surface, never the chat renderer,
    /// argv, environment, a log or file. This API accepts no service, module,
    /// backend callback, injected result, timestamp of completion or receipt.
    ///
    /// Exactly one nonempty bounded echo-off response is permitted. Authentication
    /// and account management both run with `DISALLOW_NULL_AUTHTOK`. Unsupported,
    /// cached/no-prompt, changed-user, expired and asynchronous outcomes refuse;
    /// no session, credential refresh, password change or retry is attempted.
    /// Success means only these password/account checks, not user consent,
    /// private-output admission, child cleanup or permission for any operation.
    ///
    /// Calls and PAM Drop are synchronous and not preemptible here. Checks before
    /// and after them preserve the earlier original deadline; the external
    /// supervisor must enforce bounded process lifetime even during a stuck call.
    /// The binding's PAM-end return is not exposed; process-exit/reaping evidence
    /// is still required independently. Exit the worker after either outcome.
    ///
    /// # Errors
    /// Refuses invalid credentials/identity, unsafe or retired process/policy,
    /// cancellation/expiry, or any unexpected PAM/conversation/account result.
    pub fn check_password_and_account_once(
        mut self,
        mut policy: NativePamPolicySnapshotV1,
        admitted_username: &str,
        password: Zeroizing<Vec<u8>>,
        original_deadline: Instant,
    ) -> Result<()> {
        self.check_environment()?;
        validate_input(admitted_username, &password)?;
        let deadline = original_deadline.min(limit(self.started)?);
        let process = self.process.as_ref().ok_or(REFUSED)?;
        let mut guard = || {
            check_time(self.started, deadline, Instant::now())?;
            self.cancellation.check()?;
            process.check()?;
            policy.check_current().map_err(unavailable)?;
            process.check_username(admitted_username)?;
            self.cancellation.check()?;
            check_time(self.started, deadline, Instant::now())
        };
        transaction(admitted_username, password, &mut guard)
    }
}
impl Drop for NativePamWorkerV1 {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}
impl fmt::Debug for NativePamWorkerV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativePamWorkerV1([REDACTED])")
    }
}

fn limit(started: Instant) -> Result<Instant> {
    started.checked_add(CEREMONY_LIMIT).ok_or(REFUSED)
}
fn check_time(started: Instant, deadline: Instant, now: Instant) -> Result<()> {
    if now < started || now >= deadline || deadline <= started {
        Err(REFUSED)
    } else {
        Ok(())
    }
}
fn bounded_observation(
    started: Instant,
    deadline: Instant,
    cancellation: &NativePamCancellationV1,
    observe: impl FnOnce() -> Result<()>,
    mut now: impl FnMut() -> Instant,
) -> Result<()> {
    check_time(started, deadline, now())?;
    cancellation.check()?;
    observe()?;
    cancellation.check()?;
    check_time(started, deadline, now())
}
fn validate_input(username: &str, password: &[u8]) -> Result<()> {
    let user = username.as_bytes();
    if user.is_empty()
        || user.len() > 64
        || !(user[0].is_ascii_alphabetic() || user[0] == b'_')
        || !user
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || password.is_empty()
        || password.len() > PASSWORD_LIMIT
        || password.contains(&0)
    {
        return Err(REFUSED);
    }
    Ok(())
}

// Only this module's fixed implementation can invoke these checks in normal
// builds. Private guards permit adversarial tests, not caller-supplied authority.
fn transaction(
    username: &str,
    password: Zeroizing<Vec<u8>>,
    guard: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    validate_input(username, &password)?;
    guard()?;
    // The binding can leak its boxed handler on pam_start failure. Never give
    // that constructor a credential; arm only after successful initialization.
    let mut context = Context::new(
        POLICY_NAME,
        Some(username),
        conversation::Conversation::new(guard),
    )
    .map_err(unavailable)?;
    check_items(&context, username)?;
    context.conversation_mut().arm(password)?;
    context.authenticate(FLAGS).map_err(unavailable)?;
    context.conversation_mut().accepted()?;
    check_items(&context, username)?;
    context.acct_mgmt(FLAGS).map_err(unavailable)?;
    context.conversation_mut().accepted()?;
    check_items(&context, username)?;
    drop(context);
    guard()
}

fn check_items<T: pam_client2::ConversationHandler>(
    context: &Context<T>,
    username: &str,
) -> Result<()> {
    if context.user().map_err(unavailable)? != username
        || context.service().map_err(unavailable)? != POLICY_NAME
    {
        return Err(REFUSED);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
