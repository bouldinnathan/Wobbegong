#![forbid(unsafe_code)]

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fd::AsFd;
use rustix::io::{FdFlags, IoSlice, fcntl_getfd, write};
use rustix::net::{
    AddressFamily, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, SocketFlags, SocketType,
    sendmsg, socket_with, socketpair,
};
use rustix::process::{Resource, Rlimit, getgid, getrlimit, getuid, setrlimit};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write as _};
use std::mem::MaybeUninit;
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;
use wobbegong_linux_pidfd_ancillary::{AncillaryError, ConfiguredSeqpacketReceiver, peer_pidfd};

type Result<T = ()> = std::result::Result<T, String>;

fn main() {
    let result = match std::env::args().nth(1).as_deref() {
        Some("--negative-pidfd-child") => negative_pidfd_child(),
        Some("--fd-inventory-child") => fd_inventory_child(),
        Some("--pidns-library-child") => pidns_library_child(),
        Some("--pid-reuse-orchestrator") => pid_reuse_orchestrator(),
        Some("--send-and-hold-child") => send_and_hold_child(),
        Some("--park-child") => {
            park_child();
            Ok(())
        }
        Some(_) => Err("unknown harness mode".to_owned()),
        None => run_all(),
    };
    match result {
        Ok(()) => println!("pidfd-ancillary-native: PASS"),
        Err(error) => {
            eprintln!("pidfd-ancillary-native: FAIL: {error}");
            std::process::exit(1);
        }
    }
}

fn run_all() -> Result {
    happy_path_and_peer_pidfd()?;
    invalid_socket_refusal_restores_fd_count()?;
    would_block_is_non_authoritative()?;
    targeted_short_payload_is_not_preconsumed()?;
    payload_truncation_restores_fd_count()?;
    rights_refusal_restores_fd_count(1, true)?;
    rights_refusal_restores_fd_count(253, true)?;
    forwarded_sender_and_exit_are_bound_to_actual_process()?;
    forwarding_before_consume_distinguishes_peer_and_sender()?;
    concurrent_exec_rights_census()?;
    cross_pid_namespace_invisible_sender_is_refused()?;
    run_pid_reuse_subprocess()?;
    run_negative_pidfd_subprocess()?;
    Ok(())
}

fn socket_pair(flags: SocketFlags) -> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)> {
    socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        flags | SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| "socketpair failed".to_owned())
}

fn configured_pair(
    flags: SocketFlags,
) -> Result<(ConfiguredSeqpacketReceiver, std::os::fd::OwnedFd)> {
    let (receiver, sender) = socket_pair(flags)?;
    let receiver = ConfiguredSeqpacketReceiver::configure(receiver)
        .map_err(|error| format!("receiver configure failed: {error}"))?;
    Ok((receiver, sender))
}

fn send_bytes(sender: &std::os::fd::OwnedFd, bytes: &[u8]) -> Result {
    let count = write(sender, bytes).map_err(|_| "send failed".to_owned())?;
    if count != bytes.len() {
        return Err("partial seqpacket send".to_owned());
    }
    Ok(())
}

fn happy_path_and_peer_pidfd() -> Result {
    let baseline = fd_count()?;
    let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
    let peer = peer_pidfd(sender.as_fd()).map_err(|error| format!("peer pidfd: {error}"))?;
    require_cloexec(&peer)?;
    let pid = i32::try_from(std::process::id()).map_err(|_| "pid overflow".to_owned())?;
    verify_fdinfo_pid(&peer, pid)?;
    drop(peer);

    send_bytes(&sender, b"native-happy")?;
    let mut payload = [0_u8; 64];
    let packet = receiver
        .recv_sender_packet(&mut payload)
        .map_err(|error| format!("happy receive: {error}"))?;
    if &payload[..packet.payload_len()] != b"native-happy" {
        return Err("happy payload mismatch".to_owned());
    }
    let credentials = packet.credentials();
    if credentials.pid().get() != pid
        || credentials.uid() != getuid().as_raw()
        || credentials.gid() != getgid().as_raw()
    {
        return Err("kernel credentials mismatch".to_owned());
    }
    require_cloexec(packet.sender_pidfd())?;
    verify_fdinfo_pid(packet.sender_pidfd(), pid)?;
    drop(packet);
    drop(receiver);
    drop(sender);
    if fd_count()? != baseline {
        return Err("happy-path fd census changed".to_owned());
    }
    Ok(())
}

fn invalid_socket_refusal_restores_fd_count() -> Result {
    let baseline = fd_count()?;
    let inet = socket_with(
        AddressFamily::INET,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(|_| "create invalid receiver control".to_owned())?;
    if ConfiguredSeqpacketReceiver::configure(inet).err() != Some(AncillaryError::InvalidSocket) {
        return Err("invalid socket was not categorically refused".to_owned());
    }
    if fd_count()? != baseline {
        return Err("invalid socket refusal changed fd census".to_owned());
    }
    Ok(())
}

fn would_block_is_non_authoritative() -> Result {
    let (mut receiver, _sender) = configured_pair(SocketFlags::NONBLOCK)?;
    let baseline = fd_count()?;
    let mut payload = [0_u8; 1];
    if receiver.recv_sender_packet(&mut payload).err() != Some(AncillaryError::WouldBlock) {
        return Err("nonblocking empty receive did not return WouldBlock".to_owned());
    }
    if fd_count()? != baseline {
        return Err("nonblocking refusal changed fd census".to_owned());
    }
    Ok(())
}

fn targeted_short_payload_is_not_preconsumed() -> Result {
    let total_baseline = fd_count()?;
    {
        let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
        let configured_baseline = fd_count()?;
        send_bytes(&sender, &[0x41])?;
        let mut empty = [];
        if receiver.recv_sender_packet(&mut empty).err() != Some(AncillaryError::EmptyPayloadBuffer)
        {
            return Err("empty payload buffer was not refused".to_owned());
        }
        if fd_count()? != configured_baseline {
            return Err("empty payload refusal changed fd census".to_owned());
        }
        let mut payload = [0_u8; 1];
        let packet = receiver
            .recv_sender_packet(&mut payload)
            .map_err(|error| format!("short payload receive: {error}"))?;
        if packet.payload_len() != 1 {
            return Err("short payload length mismatch".to_owned());
        }
        drop(packet);
        if fd_count()? != configured_baseline {
            return Err("short payload receive changed fd census".to_owned());
        }
        println!("native-short-payload: empty-refusal-then-single-byte-consume");
    }
    if fd_count()? != total_baseline {
        return Err("short payload control changed terminal fd census".to_owned());
    }
    Ok(())
}

fn payload_truncation_restores_fd_count() -> Result {
    let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
    let baseline = fd_count()?;
    send_bytes(&sender, &[0x41; 128])?;
    let mut payload = [0_u8; 1];
    if receiver.recv_sender_packet(&mut payload).err() != Some(AncillaryError::PayloadTruncated) {
        return Err("payload truncation was not refused".to_owned());
    }
    if fd_count()? != baseline {
        return Err("payload truncation leaked an attached pidfd".to_owned());
    }
    Ok(())
}

fn rights_refusal_restores_fd_count(count: usize, exact_intermediate_census: bool) -> Result {
    let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
    let source = File::open("/dev/null").map_err(|_| "open rights source".to_owned())?;
    let borrowed: Vec<_> = (0..count).map(|_| source.as_fd()).collect();
    let baseline = fd_count()?;
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(253))];
    let mut ancillary = SendAncillaryBuffer::new(&mut space);
    if !ancillary.push(SendAncillaryMessage::ScmRights(&borrowed)) {
        return Err("rights did not fit send control buffer".to_owned());
    }
    let sent = sendmsg(
        &sender,
        &[IoSlice::new(b"rights")],
        &mut ancillary,
        SendFlags::NOSIGNAL,
    )
    .map_err(|_| "rights sendmsg failed".to_owned())?;
    if sent != 6 {
        return Err("partial rights send".to_owned());
    }
    let mut payload = [0_u8; 16];
    if receiver.recv_sender_packet(&mut payload).err() != Some(AncillaryError::RightsForbidden) {
        return Err(format!("{count} rights were not refused"));
    }
    if exact_intermediate_census && fd_count()? != baseline {
        return Err(format!("{count} rights changed fd census"));
    }
    Ok(())
}

fn forwarded_sender_and_exit_are_bound_to_actual_process() -> Result {
    let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
    send_bytes(&sender, b"parent")?;
    let mut payload = [0_u8; 16];
    let parent_packet = receiver
        .recv_sender_packet(&mut payload)
        .map_err(|error| format!("parent forwarding receive: {error}"))?;
    let parent_pid = i32::try_from(std::process::id()).map_err(|_| "pid overflow".to_owned())?;
    if parent_packet.credentials().pid().get() != parent_pid {
        return Err("pre-forward sender was not parent".to_owned());
    }
    drop(parent_packet);

    let mut child = Command::new("python3")
        .args([
            "-c",
            "import socket; s=socket.socket(fileno=0); s.send(b'child')",
        ])
        .stdin(Stdio::from(sender))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "spawn forwarding child".to_owned())?;
    let child_pid = i32::try_from(child.id()).map_err(|_| "child pid overflow".to_owned())?;
    let child_packet = receiver
        .recv_sender_packet(&mut payload)
        .map_err(|error| format!("child forwarding receive: {error}"))?;
    if child_packet.credentials().pid().get() != child_pid {
        return Err("forwarded endpoint did not bind actual child sender".to_owned());
    }
    let status = child
        .wait()
        .map_err(|_| "wait forwarding child".to_owned())?;
    if !status.success() {
        return Err("forwarding child failed".to_owned());
    }
    let mut pollfds = [PollFd::new(child_packet.sender_pidfd(), PollFlags::IN)];
    let ready = poll(
        &mut pollfds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| "poll exited sender pidfd".to_owned())?;
    if ready != 1 || !pollfds[0].revents().contains(PollFlags::IN) {
        return Err("exited sender pidfd was not readable".to_owned());
    }
    Ok(())
}

fn forwarding_before_consume_distinguishes_peer_and_sender() -> Result {
    let total_baseline = fd_count()?;
    {
        let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
        let retained_peer =
            peer_pidfd(sender.as_fd()).map_err(|error| format!("retained peer pidfd: {error}"))?;
        let parent_pid = i32::try_from(std::process::id())
            .map_err(|_| "process identity overflow".to_owned())?;
        verify_fdinfo_pid(&retained_peer, parent_pid)?;
        send_bytes(&sender, b"queued-before-forward")?;

        let mut child = Command::new("python3")
            .args([
                "-c",
                "import socket; s=socket.socket(fileno=0); s.send(b'forwarded-child')",
            ])
            .stdin(Stdio::from(sender))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "spawn pre-consume forwarding child".to_owned())?;
        let child_pid =
            i32::try_from(child.id()).map_err(|_| "child identity overflow".to_owned())?;
        if child_pid == parent_pid {
            return Err("forwarded child identity was not distinct".to_owned());
        }

        let mut payload = [0_u8; 32];
        let queued = receiver
            .recv_sender_packet(&mut payload)
            .map_err(|error| format!("queued pre-forward receive: {error}"))?;
        if queued.credentials().pid().get() != parent_pid
            || &payload[..queued.payload_len()] != b"queued-before-forward"
        {
            return Err("queued pre-forward sender binding mismatch".to_owned());
        }
        verify_fdinfo_pid(queued.sender_pidfd(), parent_pid)?;
        drop(queued);

        let forwarded = receiver
            .recv_sender_packet(&mut payload)
            .map_err(|error| format!("forwarded child receive: {error}"))?;
        if forwarded.credentials().pid().get() != child_pid
            || &payload[..forwarded.payload_len()] != b"forwarded-child"
        {
            return Err("forwarded per-message sender binding mismatch".to_owned());
        }
        verify_fdinfo_pid(forwarded.sender_pidfd(), child_pid)?;
        verify_fdinfo_pid(&retained_peer, parent_pid)?;

        let status = child
            .wait()
            .map_err(|_| "wait pre-consume forwarding child".to_owned())?;
        if !status.success() {
            return Err("pre-consume forwarding child failed".to_owned());
        }
        require_pidfd_ready(forwarded.sender_pidfd(), "forwarded sender")?;
        drop(forwarded);
        drop(retained_peer);
        println!("native-forwarding: pre-consume-queue-and-peer-distinction-pass");
    }
    if fd_count()? != total_baseline {
        return Err("pre-consume forwarding changed terminal fd census".to_owned());
    }
    Ok(())
}

fn concurrent_exec_rights_census() -> Result {
    let baseline = fd_count()?;
    let executor = thread::spawn(|| -> Result {
        let executable = std::env::current_exe().map_err(|_| "current executable".to_owned())?;
        for _ in 0..64 {
            let status = Command::new(&executable)
                .arg("--fd-inventory-child")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map_err(|_| "concurrent exec failed".to_owned())?;
            if !status.success() {
                return Err("concurrent executable failed".to_owned());
            }
        }
        Ok(())
    });
    for _ in 0..64 {
        rights_refusal_restores_fd_count(4, false)?;
    }
    executor
        .join()
        .map_err(|_| "concurrent exec thread panicked".to_owned())??;
    if fd_count()? != baseline {
        return Err("concurrent exec changed terminal fd census".to_owned());
    }
    println!("native-concurrent-exec: 64 post-exec inventories clean");
    Ok(())
}

fn fd_inventory_child() -> Result {
    let candidates: Vec<i32> = std::fs::read_dir("/proc/self/fd")
        .map_err(|_| "post-exec fd inventory unavailable".to_owned())?
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<i32>().ok())
        .filter(|raw| *raw > 2)
        .collect();
    let inherited_count = candidates
        .into_iter()
        .filter(|raw| std::fs::read_link(format!("/proc/self/fd/{raw}")).is_ok())
        .count();
    if inherited_count != 0 {
        return Err("post-exec descriptor inheritance detected".to_owned());
    }
    Ok(())
}

fn spawn_pid_namespace(
    receiver: std::os::fd::OwnedFd,
    program: &str,
    arguments: &[&str],
) -> Result<Child> {
    Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--mount-proc",
            program,
        ])
        .args(arguments)
        .stdin(Stdio::from(receiver))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "spawn PID namespace probe failed".to_owned())
}

fn ready_stdout(child: &mut Child) -> Result<BufReader<std::process::ChildStdout>> {
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "PID namespace probe stdout missing".to_owned())?;
    let mut stdout = BufReader::new(stdout);
    let mut ready = String::new();
    stdout
        .read_line(&mut ready)
        .map_err(|_| "read PID namespace readiness failed".to_owned())?;
    if ready.trim() != "READY" {
        if let Some(mut stderr) = child.stderr.take() {
            let mut discarded = String::new();
            let _ = stderr.read_to_string(&mut discarded);
        }
        let _ = child.wait();
        return Err("PID namespace probe was not ready".to_owned());
    }
    Ok(stdout)
}

fn finish_probe_child(
    mut child: Child,
    mut stdout: BufReader<std::process::ChildStdout>,
) -> Result<String> {
    let mut output = String::new();
    stdout
        .read_to_string(&mut output)
        .map_err(|_| "read PID namespace probe output failed".to_owned())?;
    let mut discarded = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        stderr
            .read_to_string(&mut discarded)
            .map_err(|_| "read PID namespace probe errors failed".to_owned())?;
    }
    let status = child
        .wait()
        .map_err(|_| "wait PID namespace probe failed".to_owned())?;
    if !status.success() {
        return Err("PID namespace probe failed".to_owned());
    }
    let retained = output
        .lines()
        .filter(|line| line.starts_with("native-") || *line == "pidfd-ancillary-native: PASS")
        .collect::<Vec<_>>()
        .join("\n");
    Ok(if retained.is_empty() {
        retained
    } else {
        format!("{retained}\n")
    })
}

fn cross_pid_namespace_invisible_sender_is_refused() -> Result {
    const CREDENTIAL_PROBE: &str = r#"
import socket, struct, sys
s = socket.socket(fileno=0)
s.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
print("READY", flush=True)
data, ancillary, flags, address = s.recvmsg(32, socket.CMSG_SPACE(struct.calcsize("3i")))
creds = [struct.unpack("3i", value[:struct.calcsize("3i")]) for level, kind, value in ancillary if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS]
if data != b"pidns-credential" or len(creds) != 1 or creds[0][0] != 0:
    print("credential probe mismatch", file=sys.stderr)
    sys.exit(1)
print("native-pidns-credential: invisible-sender-observed", flush=True)
"#;

    let (receiver, sender) = socket_pair(SocketFlags::empty())?;
    let mut child = spawn_pid_namespace(receiver, "python3", &["-c", CREDENTIAL_PROBE])?;
    let stdout = ready_stdout(&mut child)?;
    send_bytes(&sender, b"pidns-credential")?;
    drop(sender);
    let credential_receipt = finish_probe_child(child, stdout)?;
    print!("{credential_receipt}");

    let executable = std::env::current_exe().map_err(|_| "current executable".to_owned())?;
    let executable = executable
        .to_str()
        .ok_or_else(|| "non-UTF8 executable path".to_owned())?;
    let (receiver, sender) = socket_pair(SocketFlags::empty())?;
    let mut child = spawn_pid_namespace(receiver, executable, &["--pidns-library-child"])?;
    let stdout = ready_stdout(&mut child)?;
    send_bytes(&sender, b"pidns-library")?;
    drop(sender);
    let library_receipt = finish_probe_child(child, stdout)?;
    print!("{library_receipt}");
    Ok(())
}

fn pidns_library_child() -> Result {
    let stdin = std::io::stdin();
    let socket = rustix::io::fcntl_dupfd_cloexec(stdin.lock().as_fd(), 3)
        .map_err(|_| "duplicate PID namespace receiver".to_owned())?;
    let mut receiver = ConfiguredSeqpacketReceiver::configure(socket)
        .map_err(|error| format!("configure PID namespace receiver: {error}"))?;
    println!("READY");
    std::io::stdout()
        .flush()
        .map_err(|_| "flush PID namespace readiness".to_owned())?;
    let mut payload = [0_u8; 32];
    let refusal = receiver.recv_sender_packet(&mut payload).err();
    if !matches!(
        refusal,
        Some(AncillaryError::InvalidCredentials | AncillaryError::PidfdUnavailable)
    ) {
        return Err(format!(
            "cross-PID-namespace sender was not safely refused: {refusal:?}"
        ));
    }
    println!("native-pidns-library-refusal: invalid-credentials");
    Ok(())
}

fn run_pid_reuse_subprocess() -> Result {
    let executable = std::env::current_exe().map_err(|_| "current executable".to_owned())?;
    let output = Command::new("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--pid",
            "--fork",
            "--mount-proc",
        ])
        .arg(executable)
        .arg("--pid-reuse-orchestrator")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| "spawn PID reuse namespace failed".to_owned())?;
    if !output.status.success() {
        return Err("PID reuse namespace failed".to_owned());
    }
    print!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

fn pid_reuse_orchestrator() -> Result {
    let baseline = fd_count()?;
    {
        let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
        let executable = std::env::current_exe().map_err(|_| "current executable".to_owned())?;
        let mut original = Command::new(&executable)
            .arg("--send-and-hold-child")
            .stdin(Stdio::from(sender))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "spawn original PID reuse sender".to_owned())?;
        let original_pid =
            i32::try_from(original.id()).map_err(|_| "original child PID overflow".to_owned())?;
        let mut payload = [0_u8; 32];
        let packet = receiver
            .recv_sender_packet(&mut payload)
            .map_err(|error| format!("receive original PID reuse sender: {error}"))?;
        if packet.credentials().pid().get() != original_pid {
            return Err("original PID reuse credentials mismatch".to_owned());
        }
        verify_fdinfo_pid(packet.sender_pidfd(), original_pid)?;
        let status = original
            .wait()
            .map_err(|_| "wait original PID reuse sender".to_owned())?;
        if !status.success() {
            return Err("original PID reuse sender failed".to_owned());
        }
        require_pidfd_ready(packet.sender_pidfd(), "exited original sender")?;

        let previous = original_pid
            .checked_sub(1)
            .ok_or_else(|| "original PID underflow".to_owned())?;
        std::fs::write("/proc/sys/kernel/ns_last_pid", previous.to_string())
            .map_err(|_| "write namespace-local identity control failed".to_owned())?;
        let mut replacement = Command::new(&executable)
            .arg("--park-child")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "spawn replacement PID reuse child".to_owned())?;
        let replacement_pid = i32::try_from(replacement.id())
            .map_err(|_| "replacement child PID overflow".to_owned())?;
        if replacement_pid != original_pid {
            let _ = replacement.kill();
            let _ = replacement.wait();
            return Err("namespace did not force numeric identity reuse".to_owned());
        }
        if replacement
            .try_wait()
            .map_err(|_| "probe replacement PID reuse child".to_owned())?
            .is_some()
        {
            return Err("replacement PID reuse child exited early".to_owned());
        }
        require_pidfd_ready(packet.sender_pidfd(), "stale pidfd after numeric PID reuse")?;
        println!("native-pid-reuse: stale-handle-distinct-after-numeric-reuse");
        drop(packet);
        replacement
            .kill()
            .map_err(|_| "kill replacement PID reuse child".to_owned())?;
        replacement
            .wait()
            .map_err(|_| "wait replacement PID reuse child".to_owned())?;
    }
    if fd_count()? != baseline {
        return Err("PID reuse control changed fd census".to_owned());
    }
    Ok(())
}

fn send_and_hold_child() -> Result {
    let stdin = std::io::stdin();
    let sent = write(stdin.lock().as_fd(), b"pid-reuse")
        .map_err(|_| "send PID reuse message".to_owned())?;
    if sent != 9 {
        return Err("partial PID reuse message".to_owned());
    }
    thread::sleep(Duration::from_millis(250));
    Ok(())
}

fn park_child() {
    thread::sleep(Duration::from_secs(30));
}

fn require_pidfd_ready(descriptor: &impl AsFd, label: &str) -> Result {
    let mut pollfds = [PollFd::new(descriptor, PollFlags::IN)];
    let ready = poll(
        &mut pollfds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| format!("poll {label}"))?;
    if ready != 1 || !pollfds[0].revents().contains(PollFlags::IN) {
        return Err(format!("{label} was not readable"));
    }
    Ok(())
}

fn run_negative_pidfd_subprocess() -> Result {
    let status = Command::new(std::env::current_exe().map_err(|_| "current exe".to_owned())?)
        .arg("--negative-pidfd-child")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "spawn negative pidfd child".to_owned())?;
    if !status.success() {
        return Err("negative pidfd child failed".to_owned());
    }
    Ok(())
}

fn negative_pidfd_child() -> Result {
    let (mut receiver, sender) = configured_pair(SocketFlags::empty())?;
    send_bytes(&sender, b"exhausted")?;
    let maximum_open = max_open_fd()?;
    let old_limit = getrlimit(Resource::Nofile);
    let target = u64::try_from(maximum_open.saturating_add(16))
        .map_err(|_| "fd limit overflow".to_owned())?;
    let current = old_limit.current.map_or(target, |old| old.min(target));
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(current),
            maximum: old_limit.maximum,
        },
    )
    .map_err(|_| "lower fd limit".to_owned())?;

    let mut fillers = Vec::new();
    loop {
        match File::open("/dev/null") {
            Ok(file) => fillers.push(file),
            Err(error) if error.raw_os_error() == Some(24) => break,
            Err(_) => return Err("unexpected descriptor exhaustion error".to_owned()),
        }
    }
    let mut payload = [0_u8; 32];
    let result = receiver.recv_sender_packet(&mut payload).err();
    drop(fillers);
    if result != Some(AncillaryError::PidfdUnavailable) {
        return Err(format!("expected negative pidfd refusal, got {result:?}"));
    }
    Ok(())
}

fn max_open_fd() -> Result<usize> {
    std::fs::read_dir("/proc/self/fd")
        .map_err(|_| "read fd directory".to_owned())?
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| entry.file_name().to_string_lossy().parse::<usize>().ok())
        .max()
        .ok_or_else(|| "no open descriptors".to_owned())
}

fn fd_count() -> Result<usize> {
    Ok(std::fs::read_dir("/proc/self/fd")
        .map_err(|_| "read fd directory".to_owned())?
        .count())
}

fn require_cloexec(descriptor: &impl AsFd) -> Result {
    let flags = fcntl_getfd(descriptor).map_err(|_| "F_GETFD failed".to_owned())?;
    if !flags.contains(FdFlags::CLOEXEC) {
        return Err("descriptor lacks CLOEXEC".to_owned());
    }
    Ok(())
}

fn verify_fdinfo_pid(descriptor: &impl AsFd, expected: i32) -> Result {
    let raw = descriptor.as_fd().as_raw_fd();
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{raw}"))
        .map_err(|_| "read pidfd fdinfo".to_owned())?;
    if !fdinfo
        .lines()
        .any(|line| line == format!("Pid:\t{expected}"))
    {
        return Err("pidfd fdinfo PID mismatch".to_owned());
    }
    Ok(())
}
