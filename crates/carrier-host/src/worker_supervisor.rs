//! Trusted async ownership of one evidence worker, not journal recovery authority.
//! Protocol cancellation and semantic carrier cancellation are different actions.

use crate::worker_artifact::WorkerRuntimeV1;
use crate::{
    MAX_WORKER_FRAME_BYTES_V1, WorkerBootstrapV1, WorkerClientV1, WorkerReplyV1, WorkerRequestV1,
};
use std::fmt::{Debug, Display, Formatter};
use std::future::{Future, pending};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::time::{Instant, timeout_at};

/// Read-only, content-free observation available only to explicit test builds.
/// It grants no call, cleanup, receipt or journal authority.
#[cfg(feature = "worker-supervisor-test-fixture")]
#[derive(Clone)]
pub struct WorkerReplyWaitObservationV1(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[cfg(feature = "worker-supervisor-test-fixture")]
impl WorkerReplyWaitObservationV1 {
    /// True only after the accessor's bootstrap/request write and flush, while
    /// reading/authenticating that startup/request reply.
    /// A simultaneous Pending poll is needed to witness an outstanding read.
    /// This does not establish worker receipt or acceptance.
    #[must_use]
    pub fn is_waiting(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn set(&self, value: bool) {
        self.0.store(value, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Redacted launch, protocol, deadline or cleanup failure. Never no-effect proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerSupervisorError;
impl Display for WorkerSupervisorError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("carrier.worker_supervisor_rejected")
    }
}
impl std::error::Error for WorkerSupervisorError {}

/// Explicit wall-clock budgets. Error cleanup has its own additional budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkerDeadlinesV1 {
    startup: Duration,
    request: Duration,
    cleanup: Duration,
}
impl WorkerDeadlinesV1 {
    /// Validates nonzero budgets no greater than 60 seconds each.
    ///
    /// # Errors
    /// Zero or unbounded duration refuses construction.
    pub fn new(
        startup: Duration,
        request: Duration,
        cleanup: Duration,
    ) -> Result<Self, WorkerSupervisorError> {
        if [startup, request, cleanup]
            .iter()
            .any(|value| value.is_zero() || *value > Duration::from_secs(60))
        {
            return Err(WorkerSupervisorError);
        }
        Ok(Self {
            startup,
            request,
            cleanup,
        })
    }
}
impl Default for WorkerDeadlinesV1 {
    fn default() -> Self {
        Self {
            startup: Duration::from_secs(5),
            request: Duration::from_secs(10),
            cleanup: Duration::from_secs(2),
        }
    }
}

/// Observations of this direct child only. Neither variant is a quiescence permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkerStopObservationV1 {
    /// The direct child's exit was observed and reaped; descendants are unproven.
    DirectChildReaped,
    /// Termination/reaping is incomplete; this terminal owner must remain fenced.
    CleanupPending,
}

/// Evidence-only parent supervisor. No endpoint key, journal or repository access.
///
/// A dropped polled request immediately poisons the channel, closes its pipes
/// and requests direct-child termination. The owner retains the child for a
/// later bounded `shutdown`. Dropping the whole owner requests termination;
/// Tokio reaping is then best effort and depends on a live runtime. There is no
/// descendant-quiescence capability or native dispatch implementation here.
pub struct WorkerSupervisorV1 {
    child: Option<Child>,
    // The fresh process-group leader remains owned and has never been waited.
    // Consume before signaling or ANY wait attempt; never retain a stale PGID.
    unwaited_group: Option<rustix::process::Pid>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    client: WorkerClientV1,
    bootstrap: Option<WorkerBootstrapV1>,
    started: bool,
    startup_deadline: Instant,
    deadlines: WorkerDeadlinesV1,
    terminal: bool,
    _runtime: Option<WorkerRuntimeV1>,
    #[cfg(feature = "worker-supervisor-test-fixture")]
    reply_wait: WorkerReplyWaitObservationV1,
    #[cfg(feature = "worker-supervisor-test-fixture")]
    ready_wait: WorkerReplyWaitObservationV1,
    #[cfg(feature = "worker-supervisor-test-fixture")]
    ready_frame_exit_pending: bool,
    #[cfg(test)]
    test_artifact: Option<crate::worker_artifact::Executable>,
}

impl WorkerSupervisorV1 {
    /// Spawns only the fixed Linux namespace profile and returns its live owner.
    ///
    /// Expected artifacts must already be independently authorized and staged.
    /// Requires a Tokio runtime with I/O/time enabled and the declared Linux
    /// runtime profile. Kernel process creation itself is synchronous; this is
    /// not a real-time bound on an unresponsive operating system.
    /// Requires exclusive child-reaping ownership: no external waitpid(-1),
    /// SIGCHLD auto-reap/ignore policy, or foreign reaper for these children.
    ///
    /// Call `start(&mut self)` to authenticate readiness. Keeping the owner outside
    /// that future preserves the cleanup handle if startup is dropped or fails.
    /// The startup deadline begins here, not when `start` is eventually polled.
    ///
    /// # Errors
    /// Entropy, descriptor or process-creation failure refuses launch. Namespace
    /// and IPC acceptance are checked by `start`; no weaker fallback exists.
    pub fn spawn(
        runtime: WorkerRuntimeV1,
        deadlines: WorkerDeadlinesV1,
    ) -> Result<Self, WorkerSupervisorError> {
        let command = runtime.command()?;
        Self::spawn_command(command, Some(runtime), deadlines)
    }

    fn spawn_command(
        mut command: Command,
        runtime: Option<WorkerRuntimeV1>,
        deadlines: WorkerDeadlinesV1,
    ) -> Result<Self, WorkerSupervisorError> {
        let (client, bootstrap) = WorkerClientV1::generate().map_err(|_| WorkerSupervisorError)?;
        let startup_deadline = Instant::now() + deadlines.startup;
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .process_group(0);
        let mut child = command.spawn().map_err(|_| WorkerSupervisorError)?;
        let unwaited_group = owned_group_id(child.id());
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        Ok(Self {
            child: Some(child),
            unwaited_group,
            stdin,
            stdout,
            stderr,
            client,
            bootstrap: Some(bootstrap),
            started: false,
            startup_deadline,
            deadlines,
            terminal: false,
            _runtime: runtime,
            #[cfg(feature = "worker-supervisor-test-fixture")]
            reply_wait: WorkerReplyWaitObservationV1(std::sync::Arc::default()),
            #[cfg(feature = "worker-supervisor-test-fixture")]
            ready_wait: WorkerReplyWaitObservationV1(std::sync::Arc::default()),
            #[cfg(feature = "worker-supervisor-test-fixture")]
            ready_frame_exit_pending: false,
            #[cfg(test)]
            test_artifact: None,
        })
    }

    /// Authenticates the unique startup response while retaining caller ownership.
    ///
    /// # Errors
    /// Duplicate/late startup, namespace refusal, malformed IPC or a deadline is
    /// terminal. The caller keeps this owner even if bounded cleanup is incomplete
    /// or this polled future is dropped, and may continue observing `shutdown`.
    pub async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        if self.terminal || self.started {
            self.abort();
            return Err(WorkerSupervisorError);
        }
        let Some(bootstrap) = self.bootstrap.take() else {
            self.abort();
            return Err(WorkerSupervisorError);
        };
        self.initialize(bootstrap).await?;
        self.started = true;
        Ok(())
    }

    async fn initialize(
        &mut self,
        bootstrap: WorkerBootstrapV1,
    ) -> Result<(), WorkerSupervisorError> {
        #[cfg(feature = "worker-supervisor-test-fixture")]
        eprintln!("NATIVE_MANAGED_WORKER_START_BEGIN");
        let mut lease = CallLease::new(self)?;
        let deadline = lease.owner.startup_deadline;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        let ready_wait = lease.owner.ready_wait.clone();
        let Self {
            client,
            stdin,
            stdout,
            stderr,
            #[cfg(feature = "worker-supervisor-test-fixture")]
            ready_frame_exit_pending,
            ..
        } = &mut *lease.owner;
        let result = protect(deadline, stderr, async {
            let input = stdin.as_mut().ok_or(WorkerSupervisorError)?;
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_BOOTSTRAP_WRITE_START");
            if input.write_all(bootstrap.as_bytes()).await.is_err() {
                #[cfg(feature = "worker-supervisor-test-fixture")]
                eprintln!("NATIVE_MANAGED_WORKER_BOOTSTRAP_WRITE_REFUSED");
                return Err(WorkerSupervisorError);
            }
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_BOOTSTRAP_FLUSH_START");
            if input.flush().await.is_err() {
                #[cfg(feature = "worker-supervisor-test-fixture")]
                eprintln!("NATIVE_MANAGED_WORKER_BOOTSTRAP_FLUSH_REFUSED");
                return Err(WorkerSupervisorError);
            }
            drop(bootstrap);
            #[cfg(feature = "worker-supervisor-test-fixture")]
            ready_wait.set(true);
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_READY_FRAME_READ_START");
            #[cfg(feature = "worker-supervisor-test-fixture")]
            {
                *ready_frame_exit_pending = true;
            }
            let Ok(frame) = read_frame(stdout.as_mut().ok_or(WorkerSupervisorError)?).await else {
                #[cfg(feature = "worker-supervisor-test-fixture")]
                eprintln!("NATIVE_MANAGED_WORKER_READY_FRAME_READ_REFUSED");
                return Err(WorkerSupervisorError);
            };
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_READY_AUTHENTICATION_START");
            if client.accept_ready(&frame).is_err() {
                #[cfg(feature = "worker-supervisor-test-fixture")]
                eprintln!("NATIVE_MANAGED_WORKER_READY_AUTHENTICATION_REFUSED");
                return Err(WorkerSupervisorError);
            }
            #[cfg(feature = "worker-supervisor-test-fixture")]
            {
                *ready_frame_exit_pending = false;
            }
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_READY_ACCEPTED");
            Ok(())
        })
        .await;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        ready_wait.set(false);
        if result.is_err() {
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_START_REFUSED");
            let _ = lease.owner.shutdown().await;
            return Err(WorkerSupervisorError);
        }
        lease.completed = true;
        Ok(())
    }

    /// Performs one correlated encrypted carrier call; never automatically retries.
    ///
    /// Borrowing `&mut self` prevents overlapping calls. Dropping this future after
    /// its first poll terminates the IPC session, not the durable carrier operation.
    /// Typed carrier failures remain possible-effect results. A terminal-budget
    /// or close reply is exposed only after direct-child exit and output EOF.
    ///
    /// # Errors
    /// Terminal state, partial I/O, malformed replies, unexpected diagnostics or
    /// a deadline initiates terminal cleanup. Error cleanup may use its separate
    /// budget. No error permits blind redrive or abandoned-journal-claim recovery.
    pub async fn request(
        &mut self,
        request: &WorkerRequestV1,
    ) -> Result<WorkerReplyV1, WorkerSupervisorError> {
        if !self.started {
            self.abort();
            return Err(WorkerSupervisorError);
        }
        let mut lease = CallLease::new(self)?;
        let deadline = Instant::now() + lease.owner.deadlines.request;
        let result = lease.owner.exchange(request, deadline).await;
        let Ok(reply) = result else {
            let _ = lease.owner.shutdown().await;
            return Err(WorkerSupervisorError);
        };
        if lease.owner.client.is_closed() && lease.owner.finish_closed(deadline).await.is_err() {
            let _ = lease.owner.shutdown().await;
            return Err(WorkerSupervisorError);
        }
        lease.completed = true;
        Ok(reply)
    }

    async fn exchange(
        &mut self,
        request: &WorkerRequestV1,
        deadline: Instant,
    ) -> Result<WorkerReplyV1, WorkerSupervisorError> {
        let frame = self
            .client
            .request(request)
            .map_err(|_| WorkerSupervisorError)?;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        let reply_wait = self.reply_wait.clone();
        let Self {
            client,
            stdin,
            stdout,
            stderr,
            ..
        } = self;
        let result = protect(deadline, stderr, async {
            let input = stdin.as_mut().ok_or(WorkerSupervisorError)?;
            input
                .write_all(frame.as_bytes())
                .await
                .map_err(|_| WorkerSupervisorError)?;
            input.flush().await.map_err(|_| WorkerSupervisorError)?;
            #[cfg(feature = "worker-supervisor-test-fixture")]
            reply_wait.set(true);
            let response = read_frame(stdout.as_mut().ok_or(WorkerSupervisorError)?).await?;
            client
                .accept_reply(&response)
                .map_err(|_| WorkerSupervisorError)
        })
        .await;
        // Reset before the caller can await any error cleanup. Dropped work is
        // reset by its existing CallLease::drop -> abort path instead.
        #[cfg(feature = "worker-supervisor-test-fixture")]
        reply_wait.set(false);
        result
    }

    async fn finish_closed(
        &mut self,
        request_deadline: Instant,
    ) -> Result<(), WorkerSupervisorError> {
        self.terminal = true;
        self.stdin = None;
        self.unwaited_group = None;
        let deadline = request_deadline.min(Instant::now() + self.deadlines.cleanup);
        let child = self.child.as_mut().ok_or(WorkerSupervisorError)?;
        let output = self.stdout.as_mut().ok_or(WorkerSupervisorError)?;
        let errors = &mut self.stderr;
        let result = timeout_at(deadline, async {
            tokio::try_join!(
                async { child.wait().await.map_err(|_| WorkerSupervisorError) },
                eof(output),
                async {
                    if let Some(stream) = errors {
                        eof(stream).await
                    } else {
                        Ok(())
                    }
                },
            )
        })
        .await
        .map_err(|_| WorkerSupervisorError)??;
        if Instant::now() >= deadline || !result.0.success() {
            return Err(WorkerSupervisorError);
        }
        self.child = None;
        self.stdout = None;
        self.stderr = None;
        Ok(())
    }

    /// Poisons IPC, closes pipes and requests termination without waiting.
    /// Before any wait, also signals the fresh owned process group to cover
    /// launcher setup children. This still does not certify all descendants.
    /// This is not semantic carrier cancellation and does not clear any journal fence.
    pub fn abort(&mut self) {
        #[cfg(feature = "worker-supervisor-test-fixture")]
        self.reply_wait.set(false);
        #[cfg(feature = "worker-supervisor-test-fixture")]
        self.ready_wait.set(false);
        self.terminal = true;
        self.client.abort();
        self.bootstrap = None;
        self.stdin = None;
        self.stdout = None;
        self.stderr = None;
        if let Some(group) = self.unwaited_group.take() {
            // This token exists only for our freshly spawned, exclusively owned,
            // never-waited group leader. Its PID cannot be reused while unreaped.
            // The fixed launcher does not change its group. No PID is supplied by
            // a worker, caller, journal, reopened store or /proc discovery.
            let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
        }
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
    }

    /// Attempts direct-child termination and reaping within the cleanup budget.
    ///
    /// The owner remains terminal even after reaping. On timeout/wait failure it
    /// retains the child for another cleanup observation. Descendants are never
    /// certified; an unowned/reaped group is never signaled and no recovery permit
    /// is produced. Exclusive child-reaping ownership is a runtime prerequisite.
    pub async fn shutdown(&mut self) -> WorkerStopObservationV1 {
        #[cfg(feature = "worker-supervisor-test-fixture")]
        let report_fixture_exit = self.ready_frame_exit_pending;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        {
            self.ready_frame_exit_pending = false;
            eprintln!(
                "{}",
                if report_fixture_exit {
                    "NATIVE_MANAGED_WORKER_EXIT_REPORT_ARMED"
                } else {
                    "NATIVE_MANAGED_WORKER_EXIT_REPORT_NOT_ARMED"
                }
            );
        }
        self.abort();
        self.unwaited_group = None;
        let Some(child) = self.child.as_mut() else {
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_DIRECT_CHILD_ABSENT");
            return WorkerStopObservationV1::DirectChildReaped;
        };
        let deadline = Instant::now() + self.deadlines.cleanup;
        if let Ok(Ok(status)) = timeout_at(deadline, child.wait()).await {
            #[cfg(not(feature = "worker-supervisor-test-fixture"))]
            let _ = &status;
            #[cfg(feature = "worker-supervisor-test-fixture")]
            {
                if report_fixture_exit {
                    report_fixture_child_exit(status.code());
                }
            }
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_DIRECT_CHILD_REAPED");
            self.child = None;
            WorkerStopObservationV1::DirectChildReaped
        } else {
            #[cfg(feature = "worker-supervisor-test-fixture")]
            eprintln!("NATIVE_MANAGED_WORKER_CLEANUP_PENDING");
            WorkerStopObservationV1::CleanupPending
        }
    }

    /// Terminal protocol state only, never process/descendant quiescence.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        self.terminal
    }

    /// Whether this owner has observed and reaped its direct child, not descendants.
    #[must_use]
    pub const fn direct_child_reaped(&self) -> bool {
        self.child.is_none()
    }

    /// Returns a read-only test observation, never a process-control capability.
    #[cfg(feature = "worker-supervisor-test-fixture")]
    #[must_use]
    pub fn test_reply_wait_observer(&self) -> WorkerReplyWaitObservationV1 {
        self.reply_wait.clone()
    }

    /// Startup reply-read observation only, not authenticated readiness itself.
    #[cfg(feature = "worker-supervisor-test-fixture")]
    #[must_use]
    pub fn test_ready_wait_observer(&self) -> WorkerReplyWaitObservationV1 {
        self.ready_wait.clone()
    }

    // Integration fixtures compile this exact source as a test module. This
    // constructor does not exist in the normal library or production artifacts.
    #[cfg(test)]
    #[allow(dead_code)] // Called by the integration target that includes this exact source.
    pub(super) fn spawn_test_fixture(
        source: std::fs::File,
        digest: [u8; 32],
        mode: &str,
        deadlines: WorkerDeadlinesV1,
    ) -> Result<Self, WorkerSupervisorError> {
        let artifact = crate::worker_artifact::Executable::stage(source, digest)?;
        let mut command = artifact.command();
        command
            .args(["--supervisor-fixture", mode])
            .stderr(Stdio::piped());
        let mut owner = Self::spawn_command(command, None, deadlines)?;
        owner.test_artifact = Some(artifact);
        debug_assert!(owner.test_artifact.is_some());
        Ok(owner)
    }
}

fn owned_group_id(value: Option<u32>) -> Option<rustix::process::Pid> {
    let value = i32::try_from(value?).ok()?;
    // kill(-1, ...) has broad semantics, not group 1. Also refuse zero, negative
    // and overflowing values before calling Pid::from_raw (debug-only checks).
    (value > 1)
        .then(|| rustix::process::Pid::from_raw(value))
        .flatten()
}

#[cfg(feature = "worker-supervisor-test-fixture")]
fn report_fixture_child_exit(code: Option<i32>) {
    eprintln!(
        "{}",
        match code {
            Some(0) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_0",
            Some(60) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_60",
            Some(61) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_61",
            Some(62) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_62",
            Some(63) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_63",
            Some(64) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_64",
            Some(65) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_65",
            Some(66) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_66",
            Some(67) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_67",
            Some(70) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_70",
            Some(71) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_71",
            Some(72) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_72",
            Some(73) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_73",
            Some(74) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_74",
            Some(75) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_75",
            Some(76) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_76",
            Some(77) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_77",
            Some(78) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_78",
            Some(79) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_79",
            Some(80) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_80",
            Some(81) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_81",
            Some(82) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_82",
            Some(83) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_83",
            Some(84) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_84",
            Some(85) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_85",
            Some(86) => "NATIVE_MANAGED_WORKER_MOUNTINFO_READ_FAILED",
            Some(87) => "NATIVE_MANAGED_WORKER_MOUNTINFO_INVALID",
            Some(88) => "NATIVE_MANAGED_WORKER_MOUNTINFO_ENTRY_INVALID",
            Some(89) => "NATIVE_MANAGED_WORKER_MOUNTINFO_SUPER_OPTIONS_INVALID",
            Some(90) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_UNEXPECTED",
            Some(91) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_DUPLICATE",
            Some(92) => "NATIVE_MANAGED_WORKER_MOUNTINFO_MOUNT_OPTIONS_INVALID",
            Some(93) => "NATIVE_MANAGED_WORKER_MOUNTINFO_REQUIRED_READ_ONLY",
            Some(94) => "NATIVE_MANAGED_WORKER_MOUNTINFO_FILESYSTEM_MISMATCH",
            Some(95) => "NATIVE_MANAGED_WORKER_MOUNTINFO_REQUIRED_TARGET_MISSING",
            Some(96) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_ETC",
            Some(97) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_RUN",
            Some(98) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_SYS",
            Some(99) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_VAR",
            Some(100) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_HOME",
            Some(101) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_USR",
            Some(102) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_OPT",
            Some(103) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_ROOT",
            Some(104) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_TMP",
            Some(105) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_PROC",
            Some(106) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_MNT_MEDIA",
            Some(107) => "NATIVE_MANAGED_WORKER_MOUNTINFO_TARGET_CLASS_OTHER",
            Some(108) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_BIN",
            Some(109) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_LIB",
            Some(110) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_LIB64",
            Some(111) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_SHARE",
            Some(112) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_LOCAL",
            Some(113) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_INCLUDE",
            Some(114) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_LIBEXEC",
            Some(115) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_SRC",
            Some(116) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_SBIN",
            Some(117) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_CHILD_OTHER",
            Some(118) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_ROOT",
            Some(119) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_DESCENDANT",
            Some(120) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_CHILD_READ_ONLY",
            Some(121) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_CHILD_WRITABLE",
            Some(122) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_CHILD_OPTIONS_INVALID",
            Some(123) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_NESTED_READ_ONLY",
            Some(124) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_NESTED_WRITABLE",
            Some(125) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_NESTED_OPTIONS_INVALID",
            Some(126) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_CHILD_READ_ONLY_SAME_FS",
            Some(127) => "NATIVE_MANAGED_WORKER_MOUNTINFO_USR_BIN_CHILD_READ_ONLY_OTHER_FS",
            Some(_) => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_OTHER",
            None => "NATIVE_MANAGED_WORKER_FIXTURE_EXIT_SIGNAL",
        }
    );
}

impl Drop for WorkerSupervisorV1 {
    fn drop(&mut self) {
        self.abort();
    }
}
impl Debug for WorkerSupervisorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerSupervisorV1([REDACTED])")
    }
}

struct CallLease<'a> {
    owner: &'a mut WorkerSupervisorV1,
    completed: bool,
}
impl<'a> CallLease<'a> {
    fn new(owner: &'a mut WorkerSupervisorV1) -> Result<Self, WorkerSupervisorError> {
        if owner.terminal {
            return Err(WorkerSupervisorError);
        }
        Ok(Self {
            owner,
            completed: false,
        })
    }
}
impl Drop for CallLease<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.owner.abort();
        }
    }
}

async fn read_frame(
    input: &mut (impl AsyncRead + Unpin),
) -> Result<Vec<u8>, WorkerSupervisorError> {
    let mut length = [0; 4];
    if let Err(error) = input.read_exact(&mut length).await {
        #[cfg(not(feature = "worker-supervisor-test-fixture"))]
        let _ = &error;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        eprintln!(
            "{}",
            match error.kind() {
                std::io::ErrorKind::UnexpectedEof => "NATIVE_MANAGED_WORKER_FRAME_PREFIX_EOF",
                std::io::ErrorKind::TimedOut => "NATIVE_MANAGED_WORKER_FRAME_PREFIX_TIMEOUT",
                std::io::ErrorKind::Interrupted => "NATIVE_MANAGED_WORKER_FRAME_PREFIX_INTERRUPTED",
                _ => "NATIVE_MANAGED_WORKER_FRAME_PREFIX_IO_OTHER",
            }
        );
        return Err(WorkerSupervisorError);
    }
    let size = usize::try_from(u32::from_be_bytes(length)).map_err(|_| WorkerSupervisorError)?;
    // v1: 33 remaining header bytes + at least one payload byte + 16-byte tag.
    if !(50..=MAX_WORKER_FRAME_BYTES_V1 - 4).contains(&size) {
        #[cfg(feature = "worker-supervisor-test-fixture")]
        eprintln!("NATIVE_MANAGED_WORKER_FRAME_LENGTH_REFUSED");
        return Err(WorkerSupervisorError);
    }
    let mut frame = vec![0; size + 4];
    frame[..4].copy_from_slice(&length);
    if let Err(error) = input.read_exact(&mut frame[4..]).await {
        #[cfg(not(feature = "worker-supervisor-test-fixture"))]
        let _ = &error;
        #[cfg(feature = "worker-supervisor-test-fixture")]
        eprintln!(
            "{}",
            match error.kind() {
                std::io::ErrorKind::UnexpectedEof => "NATIVE_MANAGED_WORKER_FRAME_BODY_EOF",
                std::io::ErrorKind::TimedOut => "NATIVE_MANAGED_WORKER_FRAME_BODY_TIMEOUT",
                std::io::ErrorKind::Interrupted => "NATIVE_MANAGED_WORKER_FRAME_BODY_INTERRUPTED",
                _ => "NATIVE_MANAGED_WORKER_FRAME_BODY_IO_OTHER",
            }
        );
        return Err(WorkerSupervisorError);
    }
    Ok(frame)
}
async fn eof(stream: &mut (impl AsyncRead + Unpin)) -> Result<(), WorkerSupervisorError> {
    let mut byte = [0; 1];
    match stream.read(&mut byte).await {
        Ok(0) => Ok(()),
        _ => Err(WorkerSupervisorError),
    }
}
async fn stderr_fault(stream: &mut Option<ChildStderr>) {
    if let Some(stream) = stream {
        let mut byte = [0; 1];
        if !matches!(stream.read(&mut byte).await, Ok(0)) {
            return;
        }
    }
    // EOF is not itself a protocol fault: the last valid reply may still be buffered.
    pending::<()>().await;
}
async fn protect<T>(
    deadline: Instant,
    stderr: &mut Option<ChildStderr>,
    work: impl Future<Output = Result<T, WorkerSupervisorError>>,
) -> Result<T, WorkerSupervisorError> {
    if Instant::now() >= deadline {
        return Err(WorkerSupervisorError);
    }
    let result = tokio::select! {
        biased;
        () = stderr_fault(stderr) => Err(WorkerSupervisorError),
        result = timeout_at(deadline, work) => result.map_err(|_| WorkerSupervisorError)?,
    };
    if Instant::now() >= deadline {
        Err(WorkerSupervisorError)
    } else {
        result
    }
}

#[cfg(test)]
mod group_id_tests {
    #[test]
    fn group_id_never_admits_broad_or_overflowing_signal_targets() {
        for value in [None, Some(0), Some(1), Some(u32::MAX), Some(2_147_483_648)] {
            assert!(super::owned_group_id(value).is_none());
        }
        for value in [2, 2_147_483_647] {
            assert_eq!(
                super::owned_group_id(Some(value)).unwrap().as_raw_pid(),
                i32::try_from(value).unwrap()
            );
        }
    }
}
