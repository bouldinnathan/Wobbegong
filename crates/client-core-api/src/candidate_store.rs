//! Core-owned Linux storage for the synthetic comparison fixture only.
//!
//! Not encrypted or authenticated storage. Never use for real identities or
//! messages. Owns one private directory and serializes cooperating processes
//! with a directory flock. A same-UID malicious process is outside this fixture's
//! threat model. All traversal is no-follow; paths and data never enter errors.
use crate::candidate_restart::{RestartError, Restored, SNAPSHOT_BYTES, Snapshot, restore};
use rustix::fs::{
    AtFlags, FlockOperation, Mode, OFlags, flock, fsync, mkdirat, open, openat, renameat, unlinkat,
};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Component, Path, PathBuf},
};

const CURRENT: &str = "snapshot.db";
const STAGED: &str = ".snapshot-next";
const PRIVATE: Mode = Mode::RUSR.union(Mode::WUSR);

/// Fixed store failure; no paths or file contents are disclosed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreError {
    /// Unsupported or failed filesystem operation before publication.
    Io,
    /// Another cooperating process owns the directory.
    Busy,
    /// Nonprivate directory, symlink, special file or invalid path.
    UnsafePath,
    /// Directory or committed state changed outside this store owner.
    Changed,
    /// Invalid or unsupported snapshot; original bytes are preserved.
    Snapshot(RestartError),
}

/// Publication already occurred for either outcome; never report either as rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Commit {
    /// File and containing directory sync completed, with path identity intact.
    Durable,
    /// Rename committed, but directory durability or path identity is uncertain.
    PublishedUncertain,
}

/// One exclusive, descriptor-anchored synthetic store. Drop releases ownership.
pub struct Store {
    root: File,
    path: PathBuf,
    baseline: Option<Vec<u8>>,
    recovered: bool,
    #[cfg(test)]
    checkpoint: Option<Box<dyn Fn(bool)>>,
}

fn directory(path: &Path, create: bool, parents: bool) -> Result<File, StoreError> {
    let raw = path.as_os_str().as_bytes();
    if !path.is_absolute()
        || raw.len() > 4096
        || raw.contains(&0)
        || raw.split(|b| *b == b'/').any(|s| s == b"." || s == b"..")
    {
        return Err(StoreError::UnsafePath);
    }
    let names: Vec<_> = path.components().skip(1).collect();
    if names.is_empty() {
        return Err(StoreError::UnsafePath);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = open("/", flags, Mode::empty()).map_err(|_| StoreError::Io)?;
    for (index, name) in names.iter().enumerate() {
        let Component::Normal(name) = name else {
            return Err(StoreError::UnsafePath);
        };
        if create && (parents || index + 1 == names.len()) {
            match mkdirat(&fd, *name, PRIVATE | Mode::XUSR) {
                Ok(()) | Err(rustix::io::Errno::EXIST) => (),
                Err(_) => return Err(StoreError::Io),
            }
            // Also covers reopening after a prior mkdir succeeded but its
            // parent sync failed. Existing does not imply durably reachable.
            fsync(&fd).map_err(|_| StoreError::Io)?;
        }
        fd = openat(&fd, *name, flags, Mode::empty()).map_err(|_| StoreError::UnsafePath)?;
    }
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| StoreError::Io)?;
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
        return Err(StoreError::UnsafePath);
    }
    Ok(file)
}

fn read_file(root: &File, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
    let fd = match openat(
        root,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(_) => return Err(StoreError::UnsafePath),
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|_| StoreError::Io)?;
    if !meta.is_file()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
        || meta.len() > SNAPSHOT_BYTES as u64
    {
        return Err(StoreError::UnsafePath);
    }
    let mut bytes = Vec::with_capacity(SNAPSHOT_BYTES + 1);
    file.take(SNAPSHOT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StoreError::Io)?;
    if bytes.len() > SNAPSHOT_BYTES {
        return Err(StoreError::UnsafePath);
    }
    Ok(Some(bytes))
}

impl Store {
    /// Opens or creates only the final directory beneath existing parents.
    /// Validates committed state before removing any interrupted staging file.
    /// # Errors
    /// Refuses unsafe paths/files, a live owner, bad snapshot or failed sync.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        Self::open_inner(path, false)
    }

    /// Opens a synthetic store, creating absent parent directories privately.
    /// Existing parents keep their permissions; every component is no-follow.
    /// # Errors
    /// Same refusals as `open`, including a nonprivate final store directory.
    pub fn open_with_parents(path: &Path) -> Result<Self, StoreError> {
        Self::open_inner(path, true)
    }

    fn open_inner(path: &Path, parents: bool) -> Result<Self, StoreError> {
        let root = directory(path, true, parents)?;
        flock(&root, FlockOperation::NonBlockingLockExclusive).map_err(|error| {
            if error == rustix::io::Errno::WOULDBLOCK {
                StoreError::Busy
            } else {
                StoreError::Io
            }
        })?;
        let baseline = read_file(&root, CURRENT)?;
        if let Some(bytes) = &baseline {
            restore(bytes).map_err(StoreError::Snapshot)?;
        }
        let recovered = read_file(&root, STAGED)?.is_some();
        if recovered {
            unlinkat(&root, STAGED, AtFlags::empty()).map_err(|_| StoreError::Io)?;
            fsync(&root).map_err(|_| StoreError::Io)?;
        }
        let store = Self {
            root,
            path: path.to_owned(),
            baseline,
            recovered,
            #[cfg(test)]
            checkpoint: None,
        };
        store.check_current()?;
        Ok(store)
    }

    /// True when an interrupted, uncommitted staging file was discarded on open.
    #[must_use]
    pub fn recovered_staging(&self) -> bool {
        self.recovered
    }

    fn check_current(&self) -> Result<(), StoreError> {
        let current = directory(&self.path, false, false)?;
        let a = current.metadata().map_err(|_| StoreError::Io)?;
        let b = self.root.metadata().map_err(|_| StoreError::Io)?;
        if (a.dev(), a.ino()) != (b.dev(), b.ino())
            || read_file(&self.root, CURRENT)? != self.baseline
        {
            return Err(StoreError::Changed);
        }
        Ok(())
    }

    /// Returns a fresh locked restoration, or empty for a genuinely new store.
    /// Legacy migration is reported by the returned core; save explicitly to commit it.
    /// # Errors
    /// Refuses external changes or malformed/unsupported state; never silently resets.
    pub fn load(&self) -> Result<Option<Restored>, StoreError> {
        self.check_current()?;
        self.baseline
            .as_deref()
            .map(restore)
            .transpose()
            .map_err(StoreError::Snapshot)
    }

    /// Writes, syncs and atomically replaces the committed synthetic snapshot.
    /// Interrupted staging is recovered only after dropping and reopening the store.
    /// # Errors
    /// An error means publication did not occur. After rename, uncertainty is
    /// returned as `Commit::PublishedUncertain`, never as a precommit failure.
    pub fn save(&mut self, snapshot: &Snapshot) -> Result<Commit, StoreError> {
        self.check_current()?;
        let fd = openat(
            &self.root,
            STAGED,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            PRIVATE,
        )
        .map_err(|_| StoreError::Io)?;
        let mut file = File::from(fd);
        file.write_all(snapshot.as_bytes())
            .map_err(|_| StoreError::Io)?;
        file.sync_all().map_err(|_| StoreError::Io)?;
        #[cfg(test)]
        if let Some(checkpoint) = &self.checkpoint {
            checkpoint(false);
        }
        self.check_current()?;
        // Only this owner writes the private directory; rename is the commit point.
        renameat(&self.root, STAGED, &self.root, CURRENT).map_err(|_| StoreError::Io)?;
        self.baseline = Some(snapshot.as_bytes().to_vec());
        #[cfg(test)]
        if let Some(checkpoint) = &self.checkpoint {
            checkpoint(true);
        }
        Ok(
            if fsync(&self.root).is_ok() && self.check_current().is_ok() {
                Commit::Durable
            } else {
                Commit::PublishedUncertain
            },
        )
    }
}

#[cfg(test)]
#[path = "candidate_store_tests.rs"]
mod tests;
