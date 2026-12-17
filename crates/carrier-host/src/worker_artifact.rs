//! Caller-authorized evidence artifacts, pinned in sealed Linux memfds.
//! Hash equality establishes integrity relative to the caller's authorization;
//! this module has no release/download/signature authorization policy.

use crate::worker_supervisor::WorkerSupervisorError;
use rustix::fs::{
    MemfdFlags, Mode, SealFlags, fchmod, fcntl_add_seals, fcntl_get_seals, memfd_create,
};
use sha2::{Digest, Sha256};
use std::fmt::{Debug, Formatter};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::process::Stdio;
use tokio::process::Command;

/// Bounded local executable staging; not a downloaded-release allowance.
pub const MAX_WORKER_EXECUTABLE_BYTES_V1: u64 = 64 * 1024 * 1024;

pub(super) struct Executable {
    file: File,
}
impl Executable {
    pub(super) fn stage(
        mut source: File,
        authorized_sha256: [u8; 32],
    ) -> Result<Self, WorkerSupervisorError> {
        let rejected = || WorkerSupervisorError;
        let metadata = source.metadata().map_err(|_| rejected())?;
        if !metadata.is_file() || !(64..=MAX_WORKER_EXECUTABLE_BYTES_V1).contains(&metadata.len()) {
            return Err(rejected());
        }
        source.rewind().map_err(|_| rejected())?;
        let descriptor = memfd_create(
            "wobbegong-worker-code",
            MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
        )
        .map_err(|_| rejected())?;
        let mut staged = File::from(descriptor);
        let mut digest = Sha256::new();
        let mut buffer = [0_u8; 16 * 1024];
        let mut length = 0_u64;
        loop {
            let count = source.read(&mut buffer).map_err(|_| rejected())?;
            if count == 0 {
                break;
            }
            if length == 0 && (count < 64 || &buffer[..4] != b"\x7fELF") {
                return Err(rejected());
            }
            length = length
                .checked_add(u64::try_from(count).map_err(|_| rejected())?)
                .ok_or_else(rejected)?;
            if length > metadata.len() || length > MAX_WORKER_EXECUTABLE_BYTES_V1 {
                return Err(rejected());
            }
            digest.update(&buffer[..count]);
            staged.write_all(&buffer[..count]).map_err(|_| rejected())?;
        }
        let actual: [u8; 32] = digest.finalize().into();
        if length != metadata.len() || actual != authorized_sha256 {
            return Err(rejected());
        }
        fchmod(&staged, Mode::RUSR | Mode::XUSR).map_err(|_| rejected())?;
        let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
        fcntl_add_seals(&staged, seals).map_err(|_| rejected())?;
        if !fcntl_get_seals(&staged)
            .map_err(|_| rejected())?
            .contains(seals)
        {
            return Err(rejected());
        }
        // Reopen our own still-owned descriptor read-only. No mutable source
        // path is used after staging, and the kernel seals prevent content edits.
        let readonly =
            File::open(format!("/proc/self/fd/{}", staged.as_raw_fd())).map_err(|_| rejected())?;
        // Parent stdio may be closed. The executable fd must not be overwritten
        // by child stdin/stdout/stderr remapping before /proc/self/fd execution.
        let retained = rustix::io::fcntl_dupfd_cloexec(&readonly, 3).map_err(|_| rejected())?;
        Ok(Self {
            file: File::from(retained),
        })
    }
    pub(super) fn command(&self) -> Command {
        // Linux opens this exact ELF before successful exec closes CLOEXEC fds.
        // Scripts are rejected during staging; no pathname lookup of source code.
        Command::new(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
    }
}

/// Admitted own-build worker and authorized Bubblewrap executable snapshots.
///
/// Evidence only. Callers must independently authorize both expected digests;
/// computing a digest from an untrusted download is not authorization. Runtime
/// libraries under `/usr`, the operating system and the authorization caller
/// remain trusted. This is not production release or sandbox admission approval.
pub struct WorkerRuntimeV1 {
    pub(super) worker: Executable,
    launcher: Executable,
}
impl WorkerRuntimeV1 {
    /// Stages regular, bounded ELF-magic candidates with immutable content seals.
    /// Full executable-format admission occurs at kernel exec, not in this parser.
    ///
    /// This synchronous local file I/O must run before holding native custody or
    /// on a caller-owned blocking task, never as adapter work on an async executor.
    /// The source files are consumed; no secret/key/state path is accepted.
    ///
    /// # Errors
    /// Refuses nonregular/oversized/bad-magic/mismatched files, unavailable memfd
    /// creation/sealing, or any file/descriptor error. Execution is checked later
    /// by spawn/start. No fallback or downloads.
    pub fn stage_authorized_local_build(
        worker: File,
        worker_sha256: [u8; 32],
        bubblewrap: File,
        bubblewrap_sha256: [u8; 32],
    ) -> Result<Self, WorkerSupervisorError> {
        Ok(Self {
            worker: Executable::stage(worker, worker_sha256)?,
            launcher: Executable::stage(bubblewrap, bubblewrap_sha256)?,
        })
    }
    pub(super) fn command(&self) -> Result<Command, WorkerSupervisorError> {
        let mut command = self.worker.command();
        command.arg("--sandbox-launch-v1");
        // A dedicated single-thread branch copies the authorized launcher fd
        // above stdio and resets fd2 to /dev/null before executing Bubblewrap.
        // No inheritable descriptor is created in this multithreaded parent.
        // Only public executable bytes cross fd2; private IPC remains on 0/1.
        command.stderr(Stdio::from(
            self.launcher
                .file
                .try_clone()
                .map_err(|_| WorkerSupervisorError)?,
        ));
        Ok(command)
    }
}
impl Debug for WorkerRuntimeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("WorkerRuntimeV1([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileExt, PermissionsExt};

    fn source(bytes: &[u8]) -> File {
        let mut file = File::from(memfd_create("wbg-artifact-test", MemfdFlags::CLOEXEC).unwrap());
        file.write_all(bytes).unwrap();
        file.rewind().unwrap();
        file
    }
    fn candidate() -> Vec<u8> {
        let mut bytes = vec![0x5a; 512];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes
    }

    #[test]
    fn staged_bytes_are_sealed_and_independent_of_the_mutable_source() {
        // Synthetic ELF-magic bytes are never executed. Kernel ELF admission is
        // separate from this content-integrity/sealing test.
        let bytes = candidate();
        let input = source(&bytes);
        let mutable = input.try_clone().unwrap();
        let staged = Executable::stage(input, Sha256::digest(&bytes).into()).unwrap();
        assert!(staged.file.as_raw_fd() >= 3);
        mutable.write_all_at(&[0; 32], 0).unwrap();
        let mut retained = vec![0; bytes.len()];
        staged.file.read_exact_at(&mut retained, 0).unwrap();
        assert_eq!(retained, bytes);
        assert_eq!(
            staged.file.metadata().unwrap().permissions().mode() & 0o777,
            0o500
        );
        let seals = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
        assert!(fcntl_get_seals(&staged.file).unwrap().contains(seals));
        // Permission changes are not claimed sealed. Granting our synthetic
        // inode write permission still cannot defeat the kernel content seals.
        staged
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let mut writable = File::options()
            .read(true)
            .write(true)
            .open(format!("/proc/self/fd/{}", staged.file.as_raw_fd()))
            .unwrap();
        assert!(writable.write_all(&[1]).is_err());
        assert!(writable.set_len(1).is_err());
        assert!(writable.set_len(1024).is_err());
        assert!(fcntl_add_seals(&writable, SealFlags::EXEC).is_err());
        writable.read_exact_at(&mut retained, 0).unwrap();
        assert_eq!(retained, bytes);
    }

    #[test]
    fn artifact_shape_size_and_independent_digest_mismatches_refuse() {
        let valid = candidate();
        assert!(Executable::stage(source(&valid), [0; 32]).is_err());
        for bytes in [vec![0; 63], vec![0; 512], b"#!/bin/sh\nexit 0\n".to_vec()] {
            let digest = Sha256::digest(&bytes).into();
            assert!(Executable::stage(source(&bytes), digest).is_err());
        }
        let oversized = source(&valid);
        oversized
            .set_len(MAX_WORKER_EXECUTABLE_BYTES_V1 + 1)
            .unwrap();
        assert!(Executable::stage(oversized, [0; 32]).is_err());
        assert!(Executable::stage(File::open("/").unwrap(), [0; 32]).is_err());
    }
}
