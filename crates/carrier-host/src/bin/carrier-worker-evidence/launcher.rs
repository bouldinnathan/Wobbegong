//! Fixed single-thread executable-descriptor handoff. No IPC bootstrap is read.
//! This branch exists only in supervisor evidence builds, never ordinary builds.

use rustix::fs::{FileType, SealFlags, fcntl_get_seals, fstat};
use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};
use std::fs::{self, File};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitCode, Stdio};
use wobbegong_carrier_host::MAX_WORKER_EXECUTABLE_BYTES_V1;

fn admit_initial_descriptors() -> Result<(), ()> {
    // Only stdin/stdout private pipes and the fd2 public executable are admitted.
    // Bubblewrap intentionally passes other inheritable fds to its application.
    // Reject them here, before bootstrap reads or starting any sandbox worker.
    for fd in [rustix::stdio::stdin(), rustix::stdio::stdout()] {
        if FileType::from_raw_mode(fstat(fd).map_err(|_| ())?.st_mode) != FileType::Fifo {
            return Err(());
        }
    }
    // This exact branch is single-threaded. Close the iterator before checking
    // its listed fd, and bound enumeration even for an inadmissible parent.
    let names: Vec<_> = fs::read_dir("/proc/self/fd")
        .map_err(|_| ())?
        .take(8)
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<_, _>>()
        .map_err(|_| ())?;
    if names.len() >= 8 {
        return Err(());
    }
    for name in names {
        let fd = name.to_str().ok_or(())?.parse::<u32>().map_err(|_| ())?;
        if fd <= 2 {
            continue;
        }
        match fs::symlink_metadata(std::path::Path::new("/proc/self/fd").join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(()),
        }
    }
    Ok(())
}

fn duplicate_sealed(fd: impl AsFd) -> Result<File, ()> {
    let copy = File::from(fcntl_dupfd_cloexec(fd, 3).map_err(|_| ())?);
    let metadata = copy.metadata().map_err(|_| ())?;
    let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    if !metadata.is_file()
        || !(64..=MAX_WORKER_EXECUTABLE_BYTES_V1).contains(&metadata.len())
        || !fcntl_get_seals(&copy).map_err(|_| ())?.contains(seals)
    {
        return Err(());
    }
    let mut magic = [0; 4];
    copy.read_exact_at(&mut magic, 0).map_err(|_| ())?;
    if &magic != b"\x7fELF" {
        return Err(());
    }
    Ok(copy)
}

fn exec() -> Result<(), ()> {
    admit_initial_descriptors()?;
    // These exact sealed bytes were authorized/staged by the trusted parent.
    // This verifies descriptor shape/seals, not a new release authorization.
    let launcher = duplicate_sealed(rustix::stdio::stderr())?;
    let current = File::open("/proc/self/exe").map_err(|_| ())?;
    let worker = duplicate_sealed(&current)?;
    drop(current);
    // Only this dedicated process changes inheritability. Never perform this
    // operation in the long-lived multithreaded native endpoint process.
    fcntl_setfd(&worker, FdFlags::empty()).map_err(|_| ())?;
    let worker_fd = worker.as_raw_fd().to_string();
    // Keep the distribution's lib64 layout inside the read-only /usr tree.
    // Ubuntu stores its loader link in /usr/lib64; Arch aliases that to lib.
    // Pointing /lib64 directly at /usr/lib breaks Ubuntu's ELF interpreter.
    let mut command = Command::new(format!("/proc/self/fd/{}", launcher.as_raw_fd()));
    command
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::null())
        .args([
            "--die-with-parent",
            "--unshare-all",
            "--unshare-user",
            "--disable-userns",
            "--assert-userns-disabled",
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib64",
            "/lib64",
            "--perms",
            "0500",
            "--ro-bind-data",
            &worker_fd,
            "/worker",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--chdir",
            "/",
            "--",
            "/worker",
            "--worker-v1",
        ]);
    // exec consumes the launcher fd only after opening its ELF image. The
    // worker fd survives explicitly, is copied into private read-only storage
    // by Bubblewrap, and is closed there; stdio descriptors remain occupied.
    let _ = command.exec();
    Err(())
}

pub(super) fn run() -> ExitCode {
    let _ = exec();
    ExitCode::FAILURE
}
