//! Linux-only new-file diagnostics publication; no overwrite or path logging.
//! Stage on a worker. Keep the original UI owner until publication completes.
//! An unnamed staging inode disappears on cancellation, drop, or process death.
use core_api::{DiagnosticsExport, MAX_DIAGNOSTICS_EXPORT_BYTES};
use rustix::fs::{AtFlags, CWD, Mode, OFlags, fsync, linkat, open, openat};
use std::{
    ffi::OsString,
    fs::File,
    io::Write,
    os::fd::{AsRawFd, OwnedFd},
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};

#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    InvalidDestination,
    Unavailable,
    Refused,
    DestinationExists,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Durability {
    Durable,
    DurabilityUnknown,
}

pub struct Published {
    parent: OwnedFd,
}

impl Published {
    /// Run off the UI thread. Publication already occurred; a lost/failed
    /// durability result must never be presented as "nothing was saved".
    #[must_use]
    pub fn sync(self) -> Durability {
        if fsync(&self.parent).is_ok() {
            Durability::Durable
        } else {
            Durability::DurabilityUnknown
        }
    }
}

pub struct Staged {
    parent: OwnedFd,
    file: File,
    name: OsString,
}

impl Staged {
    /// Stage bounded redacted bytes in an unnamed private inode.
    ///
    /// # Errors
    /// Refuses invalid paths, symlink ancestors, unsupported staging or I/O failure.
    pub fn prepare(path: &Path, export: &DiagnosticsExport) -> Result<Self, Failure> {
        // Reject normalized-away traversal as well as embedded NULs before I/O.
        let raw = path.as_os_str().as_bytes();
        if !path.is_absolute()
            || raw.len() > 4096
            || raw.contains(&0)
            || raw.ends_with(b"/")
            || raw.split(|b| *b == b'/').any(|s| s == b"." || s == b"..")
            || export.as_bytes().is_empty()
            || export.as_bytes().len() > MAX_DIAGNOSTICS_EXPORT_BYTES
        {
            return Err(Failure::InvalidDestination);
        }
        let mut names = path.components().skip(1).collect::<Vec<_>>();
        let Some(Component::Normal(name)) = names.pop() else {
            return Err(Failure::InvalidDestination);
        };
        let directory_flags =
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut parent =
            open("/", directory_flags, Mode::empty()).map_err(|_| Failure::Unavailable)?;
        for component in names {
            let Component::Normal(name) = component else {
                return Err(Failure::InvalidDestination);
            };
            parent = openat(&parent, name, directory_flags, Mode::empty())
                .map_err(|_| Failure::InvalidDestination)?;
        }
        // O_TMPFILE is deliberately required: no visible temporary name can be
        // replaced between a source-inode check and atomic publication.
        let fd = openat(
            &parent,
            ".",
            OFlags::TMPFILE | OFlags::RDWR | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|_| Failure::Unavailable)?;
        let mut file = File::from(fd);
        file.write_all(export.as_bytes())
            .map_err(|_| Failure::Unavailable)?;
        file.sync_all().map_err(|_| Failure::Unavailable)?;
        Ok(Self {
            parent,
            file,
            name: name.to_owned(),
        })
    }

    /// `current` must check the original owner, session, clock and cancellation.
    /// The check is adjacent to the single publication syscall; it is not a
    /// cached permission. No callback or async yield occurs after the check.
    ///
    /// # Errors
    /// Refuses stale authorization, an existing destination or failed publication.
    pub fn publish(self, current: impl FnOnce() -> bool) -> Result<Published, Failure> {
        let source = format!("/proc/self/fd/{}", self.file.as_raw_fd());
        if !current() {
            return Err(Failure::Refused);
        }
        // Following this process-owned FD avoids AT_EMPTY_PATH's capability
        // requirement. The FD stays open throughout linkat, and the target is
        // anchored to the already opened directory. linkat never overwrites.
        linkat(
            CWD,
            source.as_str(),
            &self.parent,
            &self.name,
            AtFlags::SYMLINK_FOLLOW,
        )
        .map_err(|e| {
            if e == rustix::io::Errno::EXIST {
                Failure::DestinationExists
            } else {
                Failure::Unavailable
            }
        })?;
        // Separate potentially blocking directory sync from publication so the
        // UI can retain truthful state while a worker finishes durability.
        Ok(Published {
            parent: self.parent,
        })
    }
}

#[cfg(test)]
#[path = "diagnostics_file_tests.rs"]
mod tests;
