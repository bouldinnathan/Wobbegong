//! Dedicated ignored-test topology. Never a production subreaper or launcher.
use rustix::{
    fd::{AsFd, OwnedFd},
    io::Errno,
    net::{
        AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags,
        SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType, UCred,
        recvmsg, sendmsg, socketpair, sockopt,
    },
    process::{
        Pid, Signal, WaitId, WaitIdOptions, WaitIdStatus, WaitOptions, child_subreaper, getgid,
        getuid, kill_process_group, set_child_subreaper, waitid, waitpgid,
    },
};
use session::{
    ClientAttachmentProgressV1, LinuxClientAttachmentV1, LinuxClientChildV1, StoragePoolV1,
};
use std::{
    fs::OpenOptions,
    io::{IoSlice, IoSliceMut},
    mem::MaybeUninit,
    os::unix::{
        fs::OpenOptionsExt,
        process::{CommandExt, ExitStatusExt},
    },
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const WORKER: &str = "parent_loss::core_worker";
const CLEANUP_WORKER: &str = "parent_loss::cleanup_worker";
const OFFER: &[u8] = b"WBGPAR01";
const OBSERVE: WaitIdOptions = WaitIdOptions::EXITED
    .union(WaitIdOptions::NOHANG)
    .union(WaitIdOptions::NOWAIT);
type Result<T> = std::result::Result<T, ()>;

fn pause(deadline: Instant) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(());
    }
    thread::sleep(Duration::from_millis(1));
    Ok(())
}
fn marker(runtime: &Path, name: &str) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime.join(name))
        .map(drop)
        .map_err(|_| ())
}
fn observe(fd: &OwnedFd) -> Result<Option<WaitIdStatus>> {
    waitid(WaitId::PidFd(fd.as_fd()), OBSERVE).map_err(|_| ())
}
fn exact_entry(name: &str) -> Result<()> {
    let actual: Vec<_> = std::env::args_os().skip(1).collect();
    let expected = ["--ignored", "--exact", name, "--test-threads=1"];
    if actual.iter().map(|s| s.to_str()).eq(expected.map(Some)) {
        Ok(())
    } else {
        Err(())
    }
}

/// Keeps the group leader unreaped until all signaling is finished. The core
/// and its single renderer inherit this separately allocated process group.
/// A pidfd from the core is observation only until kernel-confirmed adoption.
struct Topology {
    core: Option<Child>,
    socket: OwnedFd,
    peer: Option<OwnedFd>,
    cleanup_signaled: bool,
    core_reaped: bool,
}
impl Topology {
    fn start(worker: &str) -> Result<Self> {
        let (socket, child_socket) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .map_err(|_| ())?;
        sockopt::set_socket_passcred(&socket, true).map_err(|_| ())?;
        let core = Command::new(std::env::current_exe().map_err(|_| ())?)
            .args(["--ignored", "--exact", worker, "--test-threads=1"])
            .env_clear()
            .current_dir("/")
            .process_group(0)
            .stdin(Stdio::from(child_socket))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ())?;
        Ok(Self {
            core: Some(core),
            socket,
            peer: None,
            cleanup_signaled: false,
            core_reaped: false,
        })
    }
    fn core_status(&self) -> Result<Option<WaitIdStatus>> {
        waitid(
            WaitId::Pid(Pid::from_child(self.core.as_ref().ok_or(())?)),
            OBSERVE,
        )
        .map_err(|_| ())
    }
    fn receive_peer(&mut self) -> Result<bool> {
        let mut bytes = [0; OFFER.len() + 1];
        let mut space =
            [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1), ScmCredentials(1))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut space);
        let received = match recvmsg(
            &self.socket,
            &mut [IoSliceMut::new(&mut bytes)],
            &mut ancillary,
            RecvFlags::DONTWAIT | RecvFlags::CMSG_CLOEXEC,
        ) {
            Ok(value) => value,
            Err(Errno::AGAIN) => return Ok(false),
            Err(_) => return Err(()),
        };
        if received.bytes != OFFER.len()
            || received
                .flags
                .intersects(ReturnFlags::TRUNC | ReturnFlags::CTRUNC)
            || bytes[..OFFER.len()] != *OFFER
        {
            return Err(());
        }
        let expected = UCred {
            pid: Pid::from_child(self.core.as_ref().ok_or(())?),
            uid: getuid(),
            gid: getgid(),
        };
        let mut credentials = false;
        let mut descriptor = None;
        for message in ancillary.drain() {
            match message {
                RecvAncillaryMessage::ScmCredentials(actual)
                    if !credentials && actual == expected =>
                {
                    credentials = true;
                }
                RecvAncillaryMessage::ScmRights(rights) => {
                    for fd in rights {
                        if descriptor.replace(fd).is_some() {
                            return Err(());
                        }
                    }
                }
                _ => return Err(()),
            }
        }
        if !credentials || descriptor.is_none() || self.peer.is_some() {
            return Err(());
        }
        self.peer = descriptor;
        // Before parent death this must be a grandchild, not a waitable child.
        if !matches!(
            waitid(
                WaitId::PidFd(self.peer.as_ref().ok_or(())?.as_fd()),
                OBSERVE
            ),
            Err(Errno::CHILD)
        ) {
            return Err(());
        }
        Ok(true)
    }
    fn kill_core_and_adopt(&mut self, deadline: Instant) -> Result<()> {
        if self.core_status()?.is_some() {
            return Err(());
        }
        self.core.as_mut().ok_or(())?.kill().map_err(|_| ())?;
        loop {
            if let Some(status) = self.core_status()? {
                if !status.killed() || status.terminating_signal() != Some(9) {
                    return Err(());
                }
                break;
            }
            pause(deadline)?;
        }
        // Successful waitid returning no exit is kernel evidence that the exact
        // pidfd is now our live child. Never signal it using observation authority.
        if observe(self.peer.as_ref().ok_or(())?)?.is_some() {
            return Err(());
        }
        Ok(())
    }
    fn finish(&mut self, deadline: Instant) -> Result<()> {
        let fd = self.peer.as_ref().ok_or(())?;
        loop {
            if let Some(status) = observe(fd)? {
                if status.exit_status() != Some(0) {
                    return Err(());
                }
                break;
            }
            pause(deadline)?;
        }
        let status = waitid(
            WaitId::PidFd(fd.as_fd()),
            WaitIdOptions::EXITED | WaitIdOptions::NOHANG,
        )
        .map_err(|_| ())?
        .ok_or(())?;
        if status.exit_status() != Some(0)
            || !matches!(
                waitid(WaitId::PidFd(fd.as_fd()), OBSERVE),
                Err(Errno::CHILD)
            )
        {
            return Err(());
        }
        self.peer.take();
        loop {
            if let Some(status) = self.core.as_mut().ok_or(())?.try_wait().map_err(|_| ())? {
                self.core_reaped = true;
                self.cleanup_signaled = true;
                self.core.take();
                if status.signal() != Some(9) {
                    return Err(());
                }
                return Ok(());
            }
            pause(deadline)?;
        }
    }
    fn cleanup(&mut self) -> Result<()> {
        self.cleanup_until(Instant::now() + Duration::from_secs(5), false)
    }
    fn cleanup_until(&mut self, deadline: Instant, interrupt_after_reap: bool) -> Result<()> {
        let Some(core) = self.core.as_ref() else {
            return Ok(());
        };
        let group = Pid::from_child(core);
        // The leader has not been reaped on any prior path. Signal this owned
        // group once, then only wait, including retries after a timeout/error.
        // Keep ownership until all waits complete; ECHILD before signaling is
        // lost ownership, never permission to kill a potentially recycled group.
        if !self.cleanup_signaled {
            self.core_status()?;
            match kill_process_group(group, Signal::KILL) {
                Ok(()) | Err(Errno::SRCH) => (),
                Err(_) => return Err(()),
            }
            self.cleanup_signaled = true;
        }
        loop {
            if Instant::now() >= deadline {
                return Err(());
            }
            match waitpgid(group, WaitOptions::NOHANG) {
                Ok(Some((pid, _))) => {
                    self.core_reaped |= pid == group;
                    if interrupt_after_reap {
                        return Err(());
                    }
                }
                Ok(None) => pause(deadline)?,
                Err(Errno::CHILD) if self.core_reaped => break,
                Err(_) => return Err(()),
            }
        }
        self.peer.take();
        self.core.take();
        Ok(())
    }
}
impl Drop for Topology {
    fn drop(&mut self) {
        let _ = self.cleanup();
    }
}

pub(super) fn run(runtime: &Path) -> Result<()> {
    exact_entry("actual_wayland_window_completes_encrypted_diagnostics_and_teardown")?;
    if child_subreaper().map_err(|_| ())?.is_some() {
        return Err(());
    }
    // rustix 1.1.4 represents prctl's nonzero/zero switch as Option<Pid>.
    set_child_subreaper(Some(Pid::INIT)).map_err(|_| ())?;
    let result = run_subreaper(runtime);
    let reset = set_child_subreaper(None).map_err(|_| ());
    result.and(reset)
}
fn run_subreaper(runtime: &Path) -> Result<()> {
    cleanup_regression()?;
    marker(runtime, "parent-cleanup-checked")?;
    let mut topology = Topology::start(WORKER)?;
    let deadline = Instant::now() + Duration::from_secs(20);
    let result = (|| {
        while !topology.receive_peer()? {
            if topology.core_status()?.is_some() {
                return Err(());
            }
            pause(deadline)?;
        }
        while !super::marker(&runtime.join("parent-ready")) {
            if topology.core_status()?.is_some() {
                return Err(());
            }
            pause(deadline)?;
        }
        if ![
            "phase-encrypted",
            "phase-mapped",
            "phase-cycles",
            "retire-ready",
        ]
        .iter()
        .all(|name| super::marker(&runtime.join(name)))
        {
            return Err(());
        }
        topology.kill_core_and_adopt(deadline)?;
        marker(runtime, "parent-stopped")?;
        topology.finish(deadline)?;
        if ![
            "phase-parent-observed",
            "phase-parent-refused",
            "phase-retired",
            "complete",
        ]
        .iter()
        .all(|name| super::marker(&runtime.join(name)))
        {
            return Err(());
        }
        marker(runtime, "parent-reaped")
    })();
    let cleanup = topology.cleanup();
    result.and(cleanup)
}

fn cleanup_regression() -> Result<()> {
    let mut topology = Topology::start(CLEANUP_WORKER)?;
    // Expire after the checked signal but before any wait. Retain the exact
    // unreaped group owner, then exercise a second interruption after reaping
    // its leader. Retry must only wait; the PID can no longer authorize a kill.
    if topology.cleanup_until(Instant::now(), false).is_ok()
        || topology.core.is_none()
        || !topology.cleanup_signaled
        || topology.core_reaped
    {
        return Err(());
    }
    if topology
        .cleanup_until(Instant::now() + Duration::from_secs(5), true)
        .is_ok()
        || topology.core.is_none()
        || !topology.cleanup_signaled
        || !topology.core_reaped
    {
        return Err(());
    }
    topology.cleanup()?;
    if topology.core.is_some() {
        return Err(());
    }
    Ok(())
}

#[test]
#[ignore = "internal owned-process cleanup fixture only"]
fn cleanup_worker() {
    assert!(exact_entry(CLEANUP_WORKER).is_ok());
    thread::sleep(Duration::from_secs(30));
}

#[test]
#[ignore = "internal source-only core worker; dedicated parent-loss supervisor only"]
fn core_worker() {
    assert!(worker().is_ok(), "parent-loss core fixture refused");
}
fn worker() -> Result<()> {
    exact_entry(WORKER)?;
    if super::fixture_case() != "parent-exit" || child_subreaper().map_err(|_| ())?.is_some() {
        return Err(());
    }
    let runtime = Path::new(option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET").ok_or(())?)
        .parent()
        .ok_or(())?;
    let stdin = std::io::stdin();
    if sockopt::socket_domain(stdin.as_fd()).map_err(|_| ())? != AddressFamily::UNIX
        || sockopt::socket_type(stdin.as_fd()).map_err(|_| ())? != SocketType::SEQPACKET
    {
        return Err(());
    }
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let child =
        LinuxClientChildV1::spawn_authorized_local_peer(super::artifact()).map_err(|_| ())?;
    let mut owner = LinuxClientAttachmentV1::start(child, pool.attach().map_err(|_| ())?);
    let (_, fd) = owner.process_observation().map_err(|_| ())?;
    let refs = [fd.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(&refs)) {
        return Err(());
    }
    if sendmsg(
        stdin.as_fd(),
        &[IoSlice::new(OFFER)],
        &mut ancillary,
        SendFlags::DONTWAIT | SendFlags::NOSIGNAL,
    )
    .map_err(|_| ())?
        != OFFER.len()
    {
        return Err(());
    }
    drop(fd);
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut encrypted = false;
    let mut retiring = false;
    loop {
        if owner.poll_exit().map_err(|_| ())?.is_some() {
            return Err(());
        }
        if !retiring && super::marker(&runtime.join("retiring")) {
            if !encrypted {
                return Err(());
            }
            marker(runtime, "retire-ready")?;
            retiring = true;
        }
        if !retiring {
            match owner.poll_once().map_err(|_| ())? {
                ClientAttachmentProgressV1::Encrypted => encrypted = true,
                ClientAttachmentProgressV1::Starting => (),
            }
        }
        // The success path ends only in supervisor SIGKILL, never owner Drop.
        pause(deadline)?;
    }
}
