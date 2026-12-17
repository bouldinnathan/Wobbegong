//! Fixed-path read-only traversal. No path, FD or configurable root is public.

use super::{Kind, REFUSED, Result, layout::Layout, unavailable};
use rustix::fs::{self, Mode, OFlags};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt};

const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);
const FILE_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(super) fn root() -> Result<File> {
    fs::open("/", DIRECTORY_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(unavailable)
}

pub(super) fn open_file(directory: &File, name: &str) -> Result<File> {
    fs::openat(directory, name, FILE_FLAGS, Mode::empty())
        .map(File::from)
        .map_err(unavailable)
}

// Excludes access time: our reads can legitimately change it. Includes ctime
// as well as length/mtime so ordinary same-byte replacements/permission changes
// are not silently accepted. This is not a defense against privileged ABA.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Stamp {
    pub(super) device: u64,
    pub(super) inode: u64,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) mode: u32,
    pub(super) links: u64,
    pub(super) length: u64,
    pub(super) modified: (i64, i64),
    pub(super) changed: (i64, i64),
}

impl Stamp {
    pub(super) fn of(file: &File) -> Result<Self> {
        let metadata = file.metadata().map_err(unavailable)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            links: metadata.nlink(),
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }

    pub(super) fn artifact(self, kind: Kind) -> bool {
        self.mode & 0o170_000 == 0o100_000
            && self.uid == 0
            && self.gid == kind.group()
            && self.links == 1
            && kind.mode(self.mode & 0o7777)
            && kind.length(self.length)
    }

    fn directory(self) -> bool {
        self.mode & 0o170_000 == 0o040_000
            && self.uid == 0
            && self.gid == 0
            && self.mode & 0o7022 == 0
    }

    // Directory child creation/access changes nlink/length/timestamps. Those
    // do not change the held directory's identity or trusted permissions.
    fn same_directory(self, other: Self) -> bool {
        self.directory()
            && other.directory()
            && (self.device, self.inode, self.uid, self.gid, self.mode)
                == (other.device, other.inode, other.uid, other.gid, other.mode)
    }
}

// Entry zero is /. Remaining entries are a fixed parent-index/name graph.
// There is no /lib symlink traversal, PATH lookup, configurable service or
// arbitrary path normalization. All parents remain open for the full lifetime.
const POLICY_DIRECTORY: usize = 2;

struct Directory {
    file: File,
    stamp: Stamp,
}

impl Directory {
    fn new(file: File) -> Result<Self> {
        let stamp = Stamp::of(&file)?;
        if !stamp.directory() {
            return Err(REFUSED);
        }
        Ok(Self { file, stamp })
    }
}

pub(super) struct Directories {
    entries: Vec<Directory>,
    layout: Layout,
}

impl Directories {
    pub(super) fn open(root: File) -> Result<Self> {
        let mut entries = Vec::with_capacity(8);
        entries.push(Directory::new(root)?);
        // Read only the protected dedicated policy before choosing one of two
        // fixed graphs. No trial of another layout after an admission failure.
        for (parent, name) in [(0, "etc"), (1, "pam.d")] {
            let file = fs::openat(&entries[parent].file, name, DIRECTORY_FLAGS, Mode::empty())
                .map(File::from)
                .map_err(unavailable)?;
            entries.push(Directory::new(file)?);
        }
        let file = open_file(&entries[POLICY_DIRECTORY].file, super::POLICY_NAME)?;
        let stamp = Stamp::of(&file)?;
        if !stamp.artifact(Kind::Policy) && !stamp.artifact(Kind::DebianPolicy) {
            return Err(REFUSED);
        }
        let mut bytes = Vec::new();
        file.take((super::layout::DEBIAN_POLICY.len() + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        let layout = Layout::from_policy(&bytes)?;
        for &(parent, name) in &layout.edges()[2..] {
            let file = fs::openat(&entries[parent].file, name, DIRECTORY_FLAGS, Mode::empty())
                .map(File::from)
                .map_err(unavailable)?;
            entries.push(Directory::new(file)?);
        }
        Ok(Self { entries, layout })
    }

    pub(super) fn check(&self, current_root: &File) -> Result<()> {
        if !self.entries[0]
            .stamp
            .same_directory(Stamp::of(current_root)?)
        {
            return Err(REFUSED);
        }
        for directory in &self.entries {
            if !directory.stamp.same_directory(Stamp::of(&directory.file)?) {
                return Err(REFUSED);
            }
        }
        for (index, (parent, name)) in self.layout.edges().iter().enumerate() {
            let current = fs::openat(
                &self.entries[*parent].file,
                *name,
                DIRECTORY_FLAGS,
                Mode::empty(),
            )
            .map(File::from)
            .map_err(unavailable)?;
            if !self.entries[index + 1]
                .stamp
                .same_directory(Stamp::of(&current)?)
            {
                return Err(REFUSED);
            }
        }
        Ok(())
    }

    pub(super) fn policy(&self) -> &File {
        &self.entries[POLICY_DIRECTORY].file
    }
    pub(super) fn module(&self) -> &File {
        &self.entries[self.layout.module_index()].file
    }
    pub(super) fn helper(&self) -> &File {
        &self.entries[self.layout.helper_index()].file
    }
    pub(super) fn layout(&self) -> Layout {
        self.layout
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn original() -> Stamp {
        Stamp {
            device: 1,
            inode: 2,
            uid: 0,
            gid: 0,
            mode: 0o040_755,
            links: 2,
            length: 4096,
            modified: (3, 4),
            changed: (5, 6),
        }
    }

    #[test]
    fn directory_metadata_refuses_foreign_owners_special_modes_and_types() {
        let original = original();
        assert!(original.directory());
        for changed in [
            Stamp { uid: 1, ..original },
            Stamp { gid: 1, ..original },
            Stamp {
                mode: 0o100_755,
                ..original
            },
            Stamp {
                mode: 0o120_755,
                ..original
            },
        ] {
            assert!(!changed.directory());
            assert!(!original.same_directory(changed));
        }
        for bit in [0o002, 0o020, 0o1000, 0o2000, 0o4000] {
            assert!(
                !Stamp {
                    mode: original.mode | bit,
                    ..original
                }
                .directory()
            );
        }
    }

    #[test]
    fn directory_identity_is_pinned_without_unrelated_child_timestamps() {
        let original = original();
        assert!(original.same_directory(Stamp {
            links: 3,
            length: 8192,
            modified: (7, 8),
            changed: (9, 10),
            ..original
        }));
        for changed in [
            Stamp {
                device: 3,
                ..original
            },
            Stamp {
                inode: 3,
                ..original
            },
            Stamp {
                mode: 0o040_555,
                ..original
            },
        ] {
            assert!(!original.same_directory(changed));
        }
    }
}
