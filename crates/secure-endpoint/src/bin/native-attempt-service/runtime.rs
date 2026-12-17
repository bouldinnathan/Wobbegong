//! Single-process listener ownership. No installation or privilege elevation.
use super::Action;
use nix::{
    sys::{
        signal::{SigSet, Signal},
        signalfd::{SfdFlags, SignalFd},
    },
    unistd::{getresgid, getresuid},
};
use rustix::{
    event::{PollFd, PollFlags, poll},
    fd::{AsRawFd, OwnedFd},
    fs::{self, AtFlags, FileType, FlockOperation, Mode, OFlags, Stat},
    io::Errno,
    net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt},
    process::{self, DumpableBehavior, Resource, Rlimit},
};
use std::{
    ffi::CStr,
    fs::File,
    io::Read,
    time::{Duration, Instant},
};
use wobbegong_secure_endpoint::integration_evidence::{
    NativeAuthenticationAttemptChannelV1 as Channel, NativeAuthenticationAttemptLedgerV1 as Ledger,
};

type Result<T> = std::result::Result<T, ()>;
pub(super) const SOCKET: &CStr = c"attempt.sock";
pub(super) const RUNTIME: &[&CStr] = &[c"run", c"wobbegong-attempts-v1"];
pub(super) const STORAGE: &[&CStr] = &[c"var", c"lib", c"wobbegong-attempts-v1"];
const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const CORE: Rlimit = Rlimit {
    current: Some(0),
    maximum: Some(0),
};
const FILES: Rlimit = Rlimit {
    current: Some(128),
    maximum: Some(128),
};
const MAX_PEERS: usize = 8;
fn checked<T, E>(value: std::result::Result<T, E>) -> Result<T> {
    value.map_err(|_| ())
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn root_ids() -> Result<()> {
    let uid = checked(getresuid())?;
    let gid = checked(getresgid())?;
    if !uid.real.is_root()
        || !uid.effective.is_root()
        || !uid.saved.is_root()
        || gid.real.as_raw() != 0
        || gid.effective.as_raw() != 0
        || gid.saved.as_raw() != 0
    {
        return Err(());
    }
    Ok(())
}
fn single_process() -> Result<()> {
    root_ids()?;
    let fd = checked(fs::open(
        c"/proc/self/status",
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    ))?;
    if checked(fs::fstatfs(&fd))?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(());
    }
    let mut bytes = Vec::new();
    checked(File::from(fd).take(16 * 1024 + 1).read_to_end(&mut bytes))?;
    if bytes.len() > 16 * 1024 {
        return Err(());
    }
    let text = checked(std::str::from_utf8(&bytes))?;
    for (name, expected) in [("Threads:", "1"), ("TracerPid:", "0")] {
        let mut values = text.lines().filter_map(|line| line.strip_prefix(name));
        if values.next().map(str::trim) != Some(expected) || values.next().is_some() {
            return Err(());
        }
    }
    Ok(())
}
fn inherited_fds() -> Result<()> {
    let fd = checked(fs::open(c"/proc/self/fd", DIRECTORY, Mode::empty()))?;
    if checked(fs::fstatfs(&fd))?.f_type != fs::PROC_SUPER_MAGIC {
        return Err(());
    }
    let scan_fd = fd.as_raw_fd();
    let directory = checked(fs::Dir::new(fd))?;
    let mut seen = [false; 3];
    for item in directory.take(7) {
        let item = checked(item)?;
        let name = item.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        let number: i32 = checked(checked(std::str::from_utf8(name))?.parse())?;
        if number == scan_fd {
            continue;
        }
        if !(0..=2).contains(&number) {
            return Err(());
        }
        seen[checked(usize::try_from(number))?] = true;
    }
    if seen != [true; 3] {
        return Err(());
    }
    Ok(())
}
fn harden() -> Result<SignalFd> {
    single_process()?;
    inherited_fds()?;
    checked(process::set_dumpable_behavior(
        DumpableBehavior::NotDumpable,
    ))?;
    checked(process::setrlimit(Resource::Core, CORE))?;
    checked(process::setrlimit(Resource::Nofile, FILES))?;
    checked(rustix::thread::set_no_new_privs(true))?;
    process::umask(Mode::from_raw_mode(0o177));
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGTERM);
    mask.add(Signal::SIGINT);
    checked(mask.thread_block())?;
    checked(SignalFd::with_flags(
        &mask,
        SfdFlags::SFD_CLOEXEC | SfdFlags::SFD_NONBLOCK,
    ))
}
fn process_check() -> Result<()> {
    single_process()?;
    if checked(process::dumpable_behavior())? != DumpableBehavior::NotDumpable
        || process::getrlimit(Resource::Core) != CORE
        || process::getrlimit(Resource::Nofile) != FILES
        || !checked(rustix::thread::no_new_privs())?
    {
        return Err(());
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Stamp {
    device: u64,
    inode: u64,
    mode: u32,
}
impl Stamp {
    fn new(info: Stat, kind: FileType) -> Result<Self> {
        if FileType::from_raw_mode(info.st_mode) != kind
            || info.st_uid != 0
            || info.st_gid != 0
            || info.st_nlink == 0
            || info.st_mode & 0o7000 != 0
            || (kind == FileType::Directory && info.st_mode & 0o022 != 0)
            || (kind == FileType::Socket && (info.st_nlink != 1 || info.st_mode & 0o777 != 0o666))
        {
            return Err(());
        }
        Ok(Self {
            device: info.st_dev,
            inode: info.st_ino,
            mode: info.st_mode,
        })
    }
}
struct Directory {
    file: File,
    stamp: Stamp,
}
pub(super) struct Tree {
    directories: Vec<Directory>,
    names: &'static [&'static CStr],
}
impl Tree {
    fn open(names: &'static [&'static CStr], mode: u32) -> Result<Self> {
        let root = File::from(checked(fs::open(c"/", DIRECTORY, Mode::empty()))?);
        let mut directories = vec![Directory {
            stamp: Stamp::new(checked(fs::fstat(&root))?, FileType::Directory)?,
            file: root,
        }];
        for name in names {
            let file = File::from(checked(fs::openat(
                &directories.last().ok_or(())?.file,
                *name,
                DIRECTORY,
                Mode::empty(),
            ))?);
            directories.push(Directory {
                stamp: Stamp::new(checked(fs::fstat(&file))?, FileType::Directory)?,
                file,
            });
        }
        if directories.last().ok_or(())?.stamp.mode & 0o777 != mode {
            return Err(());
        }
        let tree = Self { directories, names };
        tree.check()?;
        Ok(tree)
    }
    fn leaf(&self) -> &File {
        &self.directories[self.directories.len() - 1].file
    }
    fn check(&self) -> Result<()> {
        for (index, directory) in self.directories.iter().enumerate() {
            if Stamp::new(checked(fs::fstat(&directory.file))?, FileType::Directory)?
                != directory.stamp
            {
                return Err(());
            }
            if index > 0 {
                let info = checked(fs::statat(
                    &self.directories[index - 1].file,
                    self.names[index - 1],
                    AtFlags::SYMLINK_NOFOLLOW,
                ))?;
                if Stamp::new(info, FileType::Directory)? != directory.stamp {
                    return Err(());
                }
            }
        }
        Ok(())
    }
}
struct Listener {
    paths: Tree,
    socket: OwnedFd,
    stamp: Stamp,
}
impl Listener {
    fn bind() -> Result<Self> {
        let paths = Tree::open(RUNTIME, 0o755)?;
        checked(fs::flock(
            paths.leaf(),
            FlockOperation::NonBlockingLockExclusive,
        ))?;
        let socket = checked(net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        ))?;
        let address = checked(SocketAddrUnix::new(format!(
            "/proc/self/fd/{}/attempt.sock",
            paths.leaf().as_raw_fd()
        )))?;
        // Exclusive bind: an existing name is never removed or repaired here.
        // The pinned rustix chmodat does not implement Linux NOFOLLOW. Create
        // the socket atomically at 0666 instead of following a mutable name to
        // chmod it. This executable is single-threaded; restore the restrictive
        // mask even when exclusive bind fails. No unrelated object is created.
        let previous_mask = process::umask(Mode::from_raw_mode(0o111));
        let bound = net::bind(&socket, &address);
        process::umask(previous_mask);
        checked(bound)?;
        let stamp = Stamp::new(
            checked(fs::statat(paths.leaf(), SOCKET, AtFlags::SYMLINK_NOFOLLOW))?,
            FileType::Socket,
        )?;
        checked(net::listen(&socket, 8))?;
        let listener = Self {
            paths,
            socket,
            stamp,
        };
        listener.check()?;
        Ok(listener)
    }
    fn check(&self) -> Result<()> {
        self.paths.check()?;
        if Stamp::new(
            checked(fs::statat(
                self.paths.leaf(),
                SOCKET,
                AtFlags::SYMLINK_NOFOLLOW,
            ))?,
            FileType::Socket,
        )? != self.stamp
            || !checked(sockopt::socket_acceptconn(&self.socket))?
        {
            return Err(());
        }
        Ok(())
    }
    fn retire(self) -> Result<()> {
        self.check()?;
        // Only this exact owned socket, after fresh protected-parent checks.
        // Crashes/replacement leave evidence for the operator, never auto-delete.
        checked(fs::unlinkat(self.paths.leaf(), SOCKET, AtFlags::empty()))
    }
}
struct Peer {
    uid: u32,
    channel: Channel,
}
fn accept(listener: &Listener, ledger: &Ledger, peers: &mut Vec<Peer>) -> Result<()> {
    let socket = match net::accept_with(
        &listener.socket,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
    ) {
        Ok(socket) => socket,
        Err(Errno::AGAIN | Errno::INTR) => return Ok(()),
        Err(_) => return Err(()),
    };
    let uid = checked(sockopt::socket_peercred(&socket))?.uid.as_raw();
    if peers.len() >= MAX_PEERS || peers.iter().any(|peer| peer.uid == uid) {
        return Ok(());
    }
    // Account/sender/namespace authentication remains in the concrete channel.
    if let Ok(channel) = ledger.begin_encrypted_peer_debit(socket, deadline()) {
        peers.push(Peer { uid, channel });
    }
    Ok(())
}
fn serve(signals: &SignalFd, paths: &Tree, ledger: &mut Ledger, listener: &Listener) -> Result<()> {
    let mut peers: Vec<Peer> = Vec::with_capacity(MAX_PEERS);
    loop {
        process_check()?;
        paths.check()?;
        listener.check()?;
        checked(ledger.check_health(deadline()))?;
        if checked(signals.read_signal())?.is_some() {
            return Ok(());
        }
        accept(listener, ledger, &mut peers)?;
        let mut index = 0;
        while index < peers.len() {
            if checked(signals.read_signal())?.is_some() {
                return Ok(());
            }
            paths.check()?;
            listener.check()?;
            if peers[index].channel.poll_debit(ledger) == Ok(false) {
                index += 1;
            } else {
                peers.swap_remove(index);
            }
            checked(ledger.check_health(deadline()))?;
        }
        if peers.is_empty() {
            let mut events = [
                PollFd::new(&listener.socket, PollFlags::IN),
                PollFd::new(signals, PollFlags::IN),
            ];
            match poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 250_000_000,
                }),
            ) {
                Ok(_) | Err(Errno::INTR) => (),
                Err(_) => return Err(()),
            }
        } else {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
pub(super) fn run(action: Action) -> Result<()> {
    let signals = harden()?;
    let paths = Tree::open(STORAGE, 0o700)?;
    let mut ledger = checked(Ledger::open(checked(paths.leaf().try_clone())?))?;
    match action {
        Action::Provision(uid) => {
            paths.check()?;
            process_check()?;
            checked(ledger.provision(uid, deadline()))?;
            paths.check()?;
            process_check()
        }
        Action::Serve => {
            let listener = Listener::bind()?;
            let result = serve(&signals, &paths, &mut ledger, &listener);
            // Always attempt exact owned cleanup, including fatal storage loss.
            let retired = listener.retire();
            result.and(retired)
        }
        Action::Help => Err(()),
    }
}
