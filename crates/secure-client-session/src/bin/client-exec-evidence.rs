//! Independently trusted, opt-in pre-client-exec descriptor confinement.
//! Not a sandbox or a native admission/production bootstrap implementation.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod linux {
    use nix::{
        errno::Errno,
        fcntl::{AtFlags, FcntlArg, fcntl},
        unistd::{close, dup2, execveat},
    };
    use rustix::{
        fd::{AsFd, AsRawFd},
        fs::{FileType, OFlags, SealFlags, fcntl_get_seals, fcntl_getfl, fstat, makedev},
        io::{FdFlags, fcntl_dupfd_cloexec, fcntl_getfd},
        net::{AddressFamily, SocketType, sockopt},
        process::{getegid, geteuid, getgid, getuid},
    };
    use std::{ffi::CStr, fs::File, os::unix::fs::FileExt};
    use wobbegong_secure_client_session::MAX_CLIENT_EXECUTABLE_BYTES_V1;

    // Includes stdio, retained ELF and the temporary procfs directory descriptor.
    // Excess is refusal before any descriptor is closed; no partial allowlist.
    const MAX_FD_ENTRIES: usize = 256;
    type Result<T> = std::result::Result<T, ()>;

    fn single_thread() -> Result<()> {
        let tasks = std::fs::read_dir("/proc/self/task")
            .map_err(|_| ())?
            .take(2)
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| ())?;
        if tasks.len() != 1 {
            return Err(());
        }
        Ok(())
    }

    fn descriptors() -> Result<Vec<i32>> {
        // Materialize only numeric names. Drop ReadDir/DirEntry and their fd
        // owners before closing anything, including the now-stale directory fd.
        std::fs::read_dir("/proc/self/fd")
            .map_err(|_| ())?
            .take(MAX_FD_ENTRIES + 1)
            .map(|entry| {
                let name = entry.map_err(|_| ())?.file_name();
                let bytes = name.to_str().ok_or(())?;
                if bytes.is_empty() || !bytes.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(());
                }
                bytes.parse::<i32>().map_err(|_| ())
            })
            .collect()
    }

    fn confine(peer: &File) -> Result<()> {
        let retained = peer.as_raw_fd();
        let fds = descriptors()?;
        if fds.len() > MAX_FD_ENTRIES {
            return Err(());
        }
        for fd in fds {
            if fd > 2 && fd != retained {
                // This fixed single-thread helper owns only `peer` above stdio
                // here. All other live entries were inherited raw descriptors,
                // not Rust OwnedFd/File values. Never reuse this routine in a
                // library, parent process, multithreaded or callback context.
                // EBADF is the dropped enumeration directory; Linux close errors
                // are not retried, avoiding a possible reused-fd double close.
                match close(fd) {
                    Ok(()) | Err(Errno::EBADF) => {}
                    Err(_) => return Err(()),
                }
            }
        }
        let remaining = descriptors()?;
        if remaining.len() > 5 {
            return Err(());
        }
        for fd in remaining {
            if fd > 2 && fd != retained && fcntl(fd, FcntlArg::F_GETFD) != Err(Errno::EBADF) {
                return Err(());
            }
        }
        if fcntl_getfd(peer).map_err(|_| ())? != FdFlags::CLOEXEC {
            return Err(());
        }
        Ok(())
    }

    pub(super) fn run() -> Result<()> {
        if std::env::args_os().take(2).count() != 1
            || std::env::vars_os().next().is_some()
            || std::env::current_dir().map_err(|_| ())? != std::path::Path::new("/")
            || getuid().is_root()
            || getuid() != geteuid()
            || getgid() != getegid()
        {
            return Err(());
        }
        single_thread()?;
        let stdin = std::io::stdin();
        if sockopt::socket_type(&stdin).map_err(|_| ())? != SocketType::SEQPACKET
            || sockopt::socket_domain(&stdin).map_err(|_| ())? != AddressFamily::UNIX
            || !sockopt::socket_passcred(&stdin).map_err(|_| ())?
            || !fcntl_getfl(&stdin)
                .map_err(|_| ())?
                .contains(OFlags::NONBLOCK)
        {
            return Err(());
        }
        let stdout = std::io::stdout();
        let null = fstat(&stdout).map_err(|_| ())?;
        if FileType::from_raw_mode(null.st_mode) != FileType::CharacterDevice
            || null.st_rdev != makedev(1, 3)
            || !matches!(
                fcntl_getfl(&stdout).map_err(|_| ())? & OFlags::ACCMODE,
                OFlags::WRONLY | OFlags::RDWR
            )
        {
            return Err(());
        }
        let peer = File::from(fcntl_dupfd_cloexec(std::io::stderr().as_fd(), 3).map_err(|_| ())?);
        let metadata = peer.metadata().map_err(|_| ())?;
        let required = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
        let mut magic = [0; 4];
        if !metadata.is_file()
            || !(64..=MAX_CLIENT_EXECUTABLE_BYTES_V1).contains(&metadata.len())
            || fcntl_getfl(&peer).map_err(|_| ())? & OFlags::ACCMODE != OFlags::RDONLY
            || !fcntl_get_seals(&peer).map_err(|_| ())?.contains(required)
        {
            return Err(());
        }
        peer.read_exact_at(&mut magic, 0).map_err(|_| ())?;
        if magic != *b"\x7fELF" {
            return Err(());
        }
        // Only fixed stdio is replaced in this dedicated process. No parent fd
        // flags/status/offsets are modified. No secret bytes or bootstrap reads.
        dup2(1, 2).map_err(|_| ())?;
        single_thread()?;
        confine(&peer)?;
        // Direct syscall, no pathname/PATH search, shell or ENOSYS fallback.
        // CLOEXEC retires the retained ELF before the final client's loader.
        // The helper and its loader have already seen inherited descriptors.
        let _ = execveat::<&CStr, &CStr>(
            Some(peer.as_raw_fd()),
            c"",
            &[c"wobbegong-client-peer"],
            &[],
            AtFlags::AT_EMPTY_PATH,
        );
        Err(())
    }
}

fn main() {
    #[cfg(target_os = "linux")]
    let _ = linux::run();
    // Fixed, content-free refusal. Successful exec never returns. This target
    // installs no application signal handlers, threads or callbacks; the Rust
    // startup/runtime and loader remain trusted, not bypassed by this entrypoint.
    std::process::exit(78);
}
