//! Owned direct-child mechanics, never graphical-session or native admission.

use crate::LinuxClientExecutableV1;
use rustix::{
    fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd},
    net::{AddressFamily, SocketFlags, SocketType, UCred, socketpair},
    process::{
        Pid, PidfdFlags, Signal, getegid, geteuid, getgid, getpid, getuid, pidfd_open,
        pidfd_send_signal,
    },
};
use std::{
    fmt::{Debug, Display, Formatter},
    marker::PhantomData,
    process::{Child, Command, ExitStatus, Stdio},
    rc::Rc,
    thread,
    time::{Duration, Instant},
};

const CLEANUP: Duration = Duration::from_secs(2);

/// Content-free process/descriptor/context refusal, never proof of no effects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientChildErrorV1;
impl Display for ClientChildErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("client child ownership refused")
    }
}
impl std::error::Error for ClientChildErrorV1 {}

/// Direct-child cleanup observation, not descendant or native quiescence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientChildStopV1 {
    /// This owner's exclusive `Child` wait observed and reaped its direct child.
    DirectChildReaped,
    /// Cleanup is unconfirmed. Retain the owner and keep all admission fenced.
    CleanupPending,
}

struct Context {
    process: Pid,
    credentials: UCred,
}
impl Context {
    fn capture() -> Result<Self, ClientChildErrorV1> {
        let context = Self {
            process: getpid(),
            credentials: UCred {
                pid: getpid(),
                uid: getuid(),
                gid: getgid(),
            },
        };
        context.check()?;
        Ok(context)
    }
    fn check(&self) -> Result<(), ClientChildErrorV1> {
        if getpid() != self.process
            || getuid() != self.credentials.uid
            || getgid() != self.credentials.gid
            || geteuid() != self.credentials.uid
            || getegid() != self.credentials.gid
            || getuid().is_root()
        {
            return Err(ClientChildErrorV1);
        }
        Ok(())
    }
}

/// Thread-bound owner of one sealed executable's direct child.
///
/// Spawning is not readiness or authorization. The caller must independently
/// authorize the artifact and its no-argument entrypoint, trust the OS/loader,
/// and exclusively own reaping: no ignored SIGCHLD or `SA_NOCLDWAIT` policy, foreign
/// waiter, signal-handler reaper or `waitpid(-1)`. These embedding requirements
/// cannot be inferred from a PID or certificate. No GUI/session/profile permit
/// is produced, and no bootstrap bytes, application data or private key are sent.
/// The embedding context must be unprivileged: root UID and real/effective-ID
/// mismatches are refused, but ambient capabilities and supplementary-group
/// policy are not attested by this component.
///
/// Stdio is fixed and inherited environment cleared. Only the explicit trusted-
/// desktop method adds one validated display selector. All descriptors this owner creates
/// use CLOEXEC, but unrelated inheritable descriptors in the embedding process
/// are NOT atomically closed by stable Rust `Command`. The independently trusted
/// entrypoint must refuse surplus descriptors before protocol/key work. Such
/// post-exec refusal does not prove no descriptor reached the loader/entrypoint.
/// The separately opted-in confined method instead uses an independently trusted
/// helper before final-client exec. Its own loader still initially inherits fds;
/// confinement is conditional on authorizing the exact fixed helper contract.
///
/// Drive `poll_exit` while active and `shutdown` for checked cleanup. Drop closes
/// the bootstrap and attempts kill/reap for a bounded interval; OS calls/scheduling
/// are not preemptible and Drop is not a cleanup receipt. No descendant signaling,
/// process-group killing, shell, arbitrary caller argv/environment or mutable source fallback.
pub struct LinuxClientChildV1 {
    child: Child,
    pidfd: Option<OwnedFd>,
    bootstrap: Option<OwnedFd>,
    status: Option<ExitStatus>,
    failed: bool,
    stopping: bool,
    cleanup_started: Option<Instant>,
    context: Context,
    #[cfg(feature = "linux-client-attachment-evidence")]
    launch_desktop: Option<crate::TrustedDesktopWaylandV1>,
    _executable: LinuxClientExecutableV1,
    _trampoline: Option<LinuxClientExecutableV1>,
    _thread_bound: PhantomData<Rc<()>>,
}

impl LinuxClientChildV1 {
    /// Executes the retained authorized ELF with no command-line arguments.
    ///
    /// Creates a private nonblocking sequenced-packet bootstrap socket, inherited
    /// only as stdin; stdout/stderr are null, cwd `/`, environment empty. Public
    /// bootstrap trust/encoding and encrypted application channels are separate.
    /// The owner is returned before fallible pidfd acquisition/readiness, so an
    /// acquisition failure cannot discard the caller's cleanup handle. Staging
    /// and synchronous spawn must precede active native custody/deadlines.
    ///
    /// # Errors
    /// Refuses privileged/set-ID context, socket/credential setup or exec failure.
    /// Once a `Child` exists there is no further fallible step before returning
    /// its owner. First lifetime/descriptor access may still refuse; call shutdown.
    pub fn spawn_authorized_local_peer(
        executable: LinuxClientExecutableV1,
    ) -> Result<Self, ClientChildErrorV1> {
        Self::spawn_inner(executable, None, None)
    }

    /// Executes an independently authorized helper, then its sealed client peer.
    ///
    /// `trampoline` must be the independently authorized, unmodified no-argument
    /// `wobbegong-client-exec-evidence` contract, not an arbitrary ELF with a
    /// matching self-computed hash. Both artifacts and their loaders are trusted.
    /// The helper initially inherits surplus fds; it closes them in its dedicated
    /// single-thread process before direct `execveat` of `executable`, restoring
    /// null stderr. No parent fd flags are changed and no extra child is spawned.
    ///
    /// Spawn success establishes ONLY helper exec, not final-client readiness,
    /// successful confinement, graphical-session binding or native authorization.
    /// Keep polling/owning this same direct child through helper refusal/peer exit.
    /// Neither bootstrap bytes nor keys are sent here. Parent ownership and
    /// exclusive-reaper requirements of the direct method remain unchanged.
    ///
    /// # Errors
    /// Refuses context, retained descriptor duplication, socket setup or initial
    /// helper exec failure. Later helper/final exec refusal is a child exit, not
    /// a discarded cleanup owner. There is no direct-launch fallback.
    #[cfg(feature = "linux-client-exec-evidence")]
    pub fn spawn_authorized_confined_local_peer(
        executable: LinuxClientExecutableV1,
        trampoline: LinuxClientExecutableV1,
    ) -> Result<Self, ClientChildErrorV1> {
        Self::spawn_inner(executable, Some(trampoline), None)
    }

    /// Launch an authorized dedicated renderer on an explicitly trusted desktop.
    ///
    /// Clears all inherited environment, then supplies ONLY a validated absolute
    /// `WAYLAND_DISPLAY`. No argv, PATH search, backend/renderer injection or helper
    /// fallback is permitted. This is a separate entry profile, not compositor
    /// authentication, fresh-human admission or a change to the four-FIFO wire.
    /// The renderer must claim `from_inherited_trusted_desktop_bootstrap` before
    /// GTK initialization. Surplus inherited descriptors still cause refusal;
    /// this direct path is not descriptor confinement. Existing exact-child,
    /// artifact authorization and exclusive-reaper obligations still apply.
    /// # Errors
    /// Refuses the same context/socket/exec failures as the empty-env direct path.
    pub fn spawn_authorized_trusted_desktop_peer(
        executable: LinuxClientExecutableV1,
        desktop: &crate::TrustedDesktopWaylandV1,
    ) -> Result<Self, ClientChildErrorV1> {
        Self::spawn_inner(executable, None, Some(desktop))
    }

    fn spawn_inner(
        executable: LinuxClientExecutableV1,
        trampoline: Option<LinuxClientExecutableV1>,
        desktop: Option<&crate::TrustedDesktopWaylandV1>,
    ) -> Result<Self, ClientChildErrorV1> {
        let context = Context::capture()?;
        let stderr = if trampoline.is_some() {
            Stdio::from(
                rustix::io::fcntl_dupfd_cloexec(executable.executable_fd(), 3)
                    .map_err(|_| ClientChildErrorV1)?,
            )
        } else {
            Stdio::null()
        };
        let (parent, child_socket) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| ClientChildErrorV1)?;
        for fd in [&parent, &child_socket] {
            rustix::net::sockopt::set_socket_passcred(fd, true).map_err(|_| ClientChildErrorV1)?;
        }
        // Retain the exact selection before exec. Do not add an allocation or
        // other fallible work between successful spawn and returning its owner.
        #[cfg(feature = "linux-client-attachment-evidence")]
        let launch_desktop = desktop.cloned();
        context.check()?;
        let mut command = Command::new(std::format!(
            "/proc/self/fd/{}",
            trampoline
                .as_ref()
                .unwrap_or(&executable)
                .executable_fd()
                .as_raw_fd()
        ));
        command.env_clear();
        if let Some(desktop) = desktop {
            command.env(
                crate::trusted_desktop::DISPLAY_VARIABLE,
                desktop.socket_path(),
            );
        }
        let child = command
            .current_dir("/")
            .stdin(Stdio::from(child_socket))
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .map_err(|_| ClientChildErrorV1)?;
        Ok(Self {
            child,
            pidfd: None,
            bootstrap: Some(parent),
            status: None,
            failed: false,
            stopping: false,
            cleanup_started: None,
            context,
            #[cfg(feature = "linux-client-attachment-evidence")]
            launch_desktop,
            _executable: executable,
            _trampoline: trampoline,
            _thread_bound: PhantomData,
        })
    }

    fn acquire_pidfd(&mut self) -> Result<(), ClientChildErrorV1> {
        if self.pidfd.is_none() && self.status.is_none() {
            self.pidfd = Some(
                pidfd_open(Pid::from_child(&self.child), PidfdFlags::NONBLOCK)
                    .map_err(|_| ClientChildErrorV1)?,
            );
        }
        Ok(())
    }
    fn try_reap(&mut self) -> Result<Option<ExitStatus>, ClientChildErrorV1> {
        if self.status.is_none() {
            self.status = self.child.try_wait().map_err(|_| ClientChildErrorV1)?;
        }
        if self.status.is_some() {
            self.bootstrap = None;
        }
        Ok(self.status)
    }
    fn fence(&mut self) {
        self.failed = true;
        self.bootstrap = None;
    }

    /// Observes this exclusively owned child; a running observation is not a permit.
    /// Exits are cached and close the bootstrap. Calls do not send protocol data.
    ///
    /// # Errors
    /// Changed creator credentials/process, pidfd acquisition or wait uncertainty
    /// closes bootstrap access permanently. The owner still retains cleanup state;
    /// `ECHILD` is an error, never reaping success.
    pub fn poll_exit(&mut self) -> Result<Option<ExitStatus>, ClientChildErrorV1> {
        let result = self
            .context
            .check()
            .and_then(|()| self.acquire_pidfd())
            .and_then(|()| self.try_reap());
        if result.is_err() {
            self.fence();
        }
        result
    }

    fn live_access(&mut self) -> Result<(), ClientChildErrorV1> {
        if self.failed || self.stopping || self.poll_exit()?.is_some() {
            return Err(ClientChildErrorV1);
        }
        Ok(())
    }

    /// Borrows private bootstrap I/O only after a successful child-lifetime check.
    /// No trust protocol is implemented. Do not serialize keys/application data
    /// here or duplicate/detach the fd from its owner; use the encrypted channel.
    /// # Errors
    /// Refuses stopped, exited, uncertain or retired bootstrap ownership.
    pub fn bootstrap_fd(&mut self) -> Result<BorrowedFd<'_>, ClientChildErrorV1> {
        self.live_access()?;
        self.bootstrap
            .as_ref()
            .map(AsFd::as_fd)
            .ok_or(ClientChildErrorV1)
    }

    /// Expected kernel sender credentials from the owned child, not caller PID input.
    /// This is not graphical-session, executable or fresh-human authentication.
    /// # Errors
    /// Refuses stopped, exited or uncertain ownership. Never log these credentials.
    pub fn peer_credentials(&mut self) -> Result<UCred, ClientChildErrorV1> {
        self.live_access()?;
        Ok(UCred {
            pid: Pid::from_child(&self.child),
            ..self.context.credentials
        })
    }

    // Selection consistency for the retained live child, never display or human
    // authentication. Keep this below the attachment's clock/storage fences.
    #[cfg(feature = "linux-client-attachment-evidence")]
    pub(crate) fn check_launch_desktop(
        &mut self,
        expected: &crate::TrustedDesktopWaylandV1,
    ) -> Result<(), ClientChildErrorV1> {
        let result = self
            .live_access()
            .map_err(|_| {
                #[cfg(feature = "linux-client-attachment-evidence")]
                std::eprintln!("native-client-child-launch-desktop-refusal=liveness");
                ClientChildErrorV1
            })
            .and_then(|()| {
                if self.launch_desktop.as_ref() == Some(expected) {
                    Ok(())
                } else {
                    #[cfg(feature = "linux-client-attachment-evidence")]
                    std::eprintln!("native-client-child-launch-desktop-refusal=selection");
                    Err(ClientChildErrorV1)
                }
            });
        if result.is_err() {
            self.fence();
        }
        result
    }

    /// Borrows the owned process-lifetime fd for event polling only.
    /// Do not externally reap, signal, replace or detach this descriptor.
    /// # Errors
    /// Refuses stopped, exited or uncertain ownership.
    pub fn process_event_fd(&mut self) -> Result<BorrowedFd<'_>, ClientChildErrorV1> {
        self.live_access()?;
        self.pidfd
            .as_ref()
            .map(AsFd::as_fd)
            .ok_or(ClientChildErrorV1)
    }

    /// Permanently closes bootstrap I/O after handoff; leaves process observation live.
    pub fn retire_bootstrap(&mut self) {
        self.bootstrap = None;
    }

    /// Permanently retires bootstrap access before requesting direct-child SIGKILL.
    /// Requests are idempotent; repeated calls do not renew the cleanup interval.
    /// # Errors
    /// Refuses changed creator process or unconfirmed signal/wait operations.
    /// Ownership is retained on error; no other PID or process group is targeted.
    pub fn request_stop(&mut self) -> Result<(), ClientChildErrorV1> {
        self.bootstrap = None;
        self.stopping = true;
        self.cleanup_started.get_or_insert_with(Instant::now);
        if getpid() != self.context.process {
            self.fence();
            return Err(ClientChildErrorV1);
        }
        if self.try_reap()?.is_some() {
            return Ok(());
        }
        if self.acquire_pidfd().is_ok() {
            pidfd_send_signal(self.pidfd.as_ref().ok_or(ClientChildErrorV1)?, Signal::KILL)
                .map_err(|_| ClientChildErrorV1)
        } else {
            // Failure before pidfd acquisition still retains the exact unreaped
            // std Child under the exclusive-reaping embedding contract above.
            self.child.kill().map_err(|_| ClientChildErrorV1)
        }
    }

    /// Attempts direct-child kill/reap for up to the original two-second interval.
    /// The monotonic wait budget is not an authentication clock or hard real-time
    /// OS bound. On pending cleanup retain this owner; later polls may observe exit
    /// but repeated shutdown cannot extend this wait interval. Descendants and
    /// native custody are outside this observation's scope.
    #[must_use]
    pub fn shutdown(&mut self) -> ClientChildStopV1 {
        let _ = self.request_stop();
        if getpid() != self.context.process {
            return ClientChildStopV1::CleanupPending;
        }
        loop {
            match self.try_reap() {
                Ok(Some(_)) => return ClientChildStopV1::DirectChildReaped,
                Err(_) => {
                    self.fence();
                    return ClientChildStopV1::CleanupPending;
                }
                Ok(None) => {}
            }
            if self
                .cleanup_started
                .is_none_or(|started| started.elapsed() >= CLEANUP)
            {
                return ClientChildStopV1::CleanupPending;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
}
impl Debug for LinuxClientChildV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("LinuxClientChildV1([REDACTED])")
    }
}
impl Drop for LinuxClientChildV1 {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
#[path = "child_tests.rs"]
mod tests;
