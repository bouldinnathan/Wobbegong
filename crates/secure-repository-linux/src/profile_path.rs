//! Descriptor-held topology observations, not ciphertext/custody authentication.
use super::{ProfileRegistryErrorV1, ProfileSlotIntentV1, Result};
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FileType, Mode, OFlags, Stat},
    io::{Errno, fcntl_dupfd_cloexec},
};
#[cfg(feature = "profile-creation-evidence")]
use std::fs::File;
use std::{
    os::unix::ffi::OsStrExt,
    path::{Component, Path},
};

const NSFS: rustix::fs::FsWord = 0x6e73_6673;
const COMPONENTS: usize = 64;
const PATH_BYTES: usize = 4096;
const SUFFIXES: [&[u8]; 5] = [b"", b".lock", b"-wal", b"-shm", b"-journal"];
const DIRECTORY_FLAGS: OFlags = OFlags::PATH
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

fn failed<T>(_: T) -> ProfileRegistryErrorV1 {
    ProfileRegistryErrorV1::Unavailable
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Identity {
    device: u64,
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}
impl Identity {
    fn of(stat: &Stat) -> Self {
        Self {
            device: stat.st_dev,
            inode: stat.st_ino,
            mode: stat.st_mode,
            uid: stat.st_uid,
            gid: stat.st_gid,
        }
    }
}

struct Namespace {
    _fd: OwnedFd,
    identity: (u64, u64),
}
impl Namespace {
    fn current_identity(directory: &OwnedFd, name: &std::ffi::CStr) -> Result<(u64, u64)> {
        // The original NSFS-validated descriptor stays open, pinning its inode.
        // Observe the fixed trusted-procfs link afresh on every check; matching
        // its device/inode does not create a new pin or cache a validity result.
        let current = fs::statat(directory, name, AtFlags::empty()).map_err(failed)?;
        Ok((current.st_dev, current.st_ino))
    }

    fn open(path: &std::ffi::CStr) -> Result<Self> {
        // Fixed kernel namespace link, not a caller path. Trusted procfs is an
        // admission prerequisite; this does not defend against privileged spoofing.
        let fd = fs::open(
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(failed)?;
        if fs::fstatfs(&fd).map_err(failed)?.f_type != NSFS {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let stat = fs::fstat(&fd).map_err(failed)?;
        Ok(Self {
            _fd: fd,
            identity: (stat.st_dev, stat.st_ino),
        })
    }
}

pub(super) struct Scope {
    process: u32,
    thread: std::thread::ThreadId,
    namespace_directory: OwnedFd,
    credentials: [u32; 4],
    mount: Namespace,
    user: Namespace,
    root: OwnedFd,
    root_identity: Identity,
}
fn credentials() -> Result<[u32; 4]> {
    // Read each real/effective pair in one syscall. The saved IDs are not part
    // of the admitted scope; preserve the existing equality checks at callers.
    let uid = nix::unistd::getresuid().map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
    let gid = nix::unistd::getresgid().map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
    Ok([
        uid.real.as_raw(),
        uid.effective.as_raw(),
        gid.real.as_raw(),
        gid.effective.as_raw(),
    ])
}
impl Scope {
    pub(super) fn new() -> Result<Self> {
        let credentials = credentials()?;
        if credentials[0] != credentials[1] || credentials[2] != credentials[3] {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        // This is a live procfs directory for the owning task, not a snapshot
        // of its namespaces. Each check follows its current namespace entries.
        // Scope is private to the Rc-owned registry; the explicit thread fence
        // also prevents a moved Scope from consulting a different task's entries.
        let namespace_directory =
            fs::open(c"/proc/thread-self/ns", DIRECTORY_FLAGS, Mode::empty()).map_err(failed)?;
        let mount = Namespace::open(c"/proc/thread-self/ns/mnt")?;
        let user = Namespace::open(c"/proc/thread-self/ns/user")?;
        let root = fs::open(c"/", DIRECTORY_FLAGS, Mode::empty()).map_err(failed)?;
        let stat = fs::fstat(&root).map_err(failed)?;
        if !ancestor(&stat, credentials[1]) {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let scope = Self {
            process: std::process::id(),
            thread: std::thread::current().id(),
            namespace_directory,
            credentials,
            mount,
            user,
            root,
            root_identity: Identity::of(&stat),
        };
        scope.check()?;
        Ok(scope)
    }
    pub(super) fn check(&self) -> Result<()> {
        if self.process != std::process::id()
            || self.thread != std::thread::current().id()
            || self.credentials != credentials()?
            || Namespace::current_identity(&self.namespace_directory, c"mnt")?
                != self.mount.identity
            || Namespace::current_identity(&self.namespace_directory, c"user")?
                != self.user.identity
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        // Observe the current root afresh without allocating a transient fd.
        // The original descriptor remains pinned and is checked separately.
        // The fixed absolute root cannot be a symlink; its complete identity
        // (including directory type/mode and ownership) must still match.
        if Identity::of(&fs::stat(c"/").map_err(failed)?) != self.root_identity
            || Identity::of(&fs::fstat(&self.root).map_err(failed)?) != self.root_identity
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        Ok(())
    }
}

fn ancestor(stat: &Stat, uid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_nlink > 0
        && (stat.st_uid == 0 || stat.st_uid == uid)
        && (stat.st_mode & 0o022 == 0 || (stat.st_uid == 0 && stat.st_mode & 0o1000 != 0))
}

fn parent(stat: &Stat, uid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        && stat.st_nlink > 0
        && stat.st_uid == uid
        && stat.st_mode & 0o7777 == 0o700
}
fn database(stat: &Stat, uid: u32) -> bool {
    FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
        && stat.st_nlink == 1
        && stat.st_uid == uid
        && stat.st_mode & 0o7777 == 0o600
}
fn shape(path: &Path) -> Result<()> {
    let bytes = path.as_os_str().as_bytes();
    if !path.is_absolute()
        || bytes.len() > PATH_BYTES
        || bytes.contains(&0)
        || bytes
            .split(|b| *b == b'/')
            .skip(1)
            .any(|part| part.is_empty() || part == b"." || part == b"..")
        || path.components().count() > COMPONENTS
        || path.file_name().is_none()
    {
        return Err(ProfileRegistryErrorV1::Unavailable);
    }
    Ok(())
}

struct Ancestor {
    fd: OwnedFd,
    identity: Identity,
}
pub(super) struct Pin {
    parent: OwnedFd,
    file: Option<OwnedFd>,
    parent_identity: Identity,
    file_identity: Option<Identity>,
    ancestors: [Option<Ancestor>; COMPONENTS],
}
impl Pin {
    #[cfg(feature = "profile-creation-evidence")]
    pub(super) fn is_present(&self) -> bool {
        self.file.is_some()
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) fn check_existing(&self, scope: &Scope, path: &Path, file: &File) -> Result<()> {
        self.check(scope, path, ProfileSlotIntentV1::OpenExisting)?;
        let held = fs::fstat(file).map_err(failed)?;
        if !database(&held, scope.credentials[1]) || self.file_identity != Some(Identity::of(&held))
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        Ok(())
    }

    #[cfg(feature = "profile-creation-evidence")]
    pub(super) fn bind_created(&self, scope: &Scope, path: &Path, file: &File) -> Result<Self> {
        // Only the storage backend's still-held, exclusively created descriptor
        // may replace an absence pin. No pathname-only refresh or caller receipt.
        if self.file.is_some() || self.file_identity.is_some() {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        scope.check()?;
        self.check_held(scope)?;
        let created = fs::fstat(file).map_err(failed)?;
        if !database(&created, scope.credentials[1]) {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let current = Self::new(scope, path, ProfileSlotIntentV1::OpenExisting)?;
        if !self.same_topology(&current)
            || current.file_identity != Some(Identity::of(&created))
            || Identity::of(&fs::fstat(file).map_err(failed)?) != Identity::of(&created)
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        self.check_held(scope)?;
        current.check(scope, path, ProfileSlotIntentV1::OpenExisting)?;
        Ok(current)
    }

    pub(super) fn new(scope: &Scope, path: &Path, intent: ProfileSlotIntentV1) -> Result<Self> {
        shape(path)?;
        scope.check()?;
        let directory_path = path.parent().ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let name = path
            .file_name()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let mut ancestors: [Option<Ancestor>; COMPONENTS] = std::array::from_fn(|_| None);
        let mut previous: Option<usize> = None;
        for (i, part) in directory_path.components().enumerate() {
            let directory = match part {
                Component::RootDir => {
                    fs::openat(&scope.root, c".", DIRECTORY_FLAGS, Mode::empty()).map_err(failed)?
                }
                Component::Normal(name) => {
                    let held = previous
                        .and_then(|index| ancestors[index].as_ref())
                        .ok_or(ProfileRegistryErrorV1::Unavailable)?;
                    fs::openat(&held.fd, name, DIRECTORY_FLAGS, Mode::empty()).map_err(failed)?
                }
                _ => return Err(ProfileRegistryErrorV1::Unavailable),
            };
            let stat = fs::fstat(&directory).map_err(failed)?;
            if !ancestor(&stat, scope.credentials[1]) {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            // Retain each ancestor, not just its inode number: an unlinked
            // intermediate directory must not be recycled into an apparent match.
            ancestors[i] = Some(Ancestor {
                fd: directory,
                identity: Identity::of(&stat),
            });
            previous = Some(i);
        }
        // Keep the opened descriptors themselves as ancestor pins. Only the
        // final directory needs a second owner for the separate parent field.
        let held = previous
            .and_then(|index| ancestors[index].as_ref())
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let directory = fcntl_dupfd_cloexec(&held.fd, 0).map_err(failed)?;
        let stat = fs::fstat(&directory).map_err(failed)?;
        if !parent(&stat, scope.credentials[1]) {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let parent_identity = Identity::of(&stat);
        let file = match fs::openat(
            &directory,
            name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(_) if intent == ProfileSlotIntentV1::CreateNew => {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            Ok(fd) => Some(fd),
            Err(Errno::NOENT) if intent != ProfileSlotIntentV1::OpenExisting => None,
            Err(_) => return Err(ProfileRegistryErrorV1::Unavailable),
        };
        let file_identity = if let Some(file) = &file {
            let stat = fs::fstat(file).map_err(failed)?;
            let named = fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
            if !database(&stat, scope.credentials[1])
                || !database(&named, scope.credentials[1])
                || Identity::of(&stat) != Identity::of(&named)
            {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            Some(Identity::of(&stat))
        } else {
            match fs::statat(&directory, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => {}
                _ => return Err(ProfileRegistryErrorV1::Unavailable),
            }
            None
        };
        if Identity::of(&fs::fstat(&directory).map_err(failed)?) != parent_identity {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        scope.check()?;
        Ok(Self {
            parent: directory,
            file,
            parent_identity,
            file_identity,
            ancestors,
        })
    }
    pub(super) fn check(
        &self,
        scope: &Scope,
        path: &Path,
        intent: ProfileSlotIntentV1,
    ) -> Result<()> {
        self.check_held(scope)?;
        shape(path)?;
        scope.check()?;
        let directory = path.parent().ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let mut previous = &scope.root;
        let mut count = 0;
        for (index, part) in directory.components().enumerate() {
            let name = match part {
                Component::RootDir => std::ffi::OsStr::new("."),
                Component::Normal(name) => name,
                _ => return Err(ProfileRegistryErrorV1::Unavailable),
            };
            let held = self.ancestors[index]
                .as_ref()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            // Resolve every edge afresh without following a substituted symlink.
            // The matching object is already pinned by held.fd, so no temporary
            // descriptor is needed to prevent inode reuse during this walk.
            let named = fs::statat(previous, name, AtFlags::SYMLINK_NOFOLLOW).map_err(failed)?;
            if !ancestor(&named, scope.credentials[1]) || Identity::of(&named) != held.identity {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            previous = &held.fd;
            count = index + 1;
        }
        if self.ancestors[count..].iter().any(Option::is_some)
            || Identity::of(&fs::fstat(previous).map_err(failed)?) != self.parent_identity
        {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let name = path
            .file_name()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        // Keep both fresh name observations from admission; disappearance or
        // replacement must never turn an existing pin into an absence pin.
        for _ in 0..2 {
            match fs::statat(previous, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => {
                    if intent == ProfileSlotIntentV1::CreateNew
                        || !database(&stat, scope.credentials[1])
                        || Some(Identity::of(&stat)) != self.file_identity
                    {
                        return Err(ProfileRegistryErrorV1::Unavailable);
                    }
                }
                Err(Errno::NOENT)
                    if intent != ProfileSlotIntentV1::OpenExisting
                        && self.file_identity.is_none() => {}
                Err(_) => return Err(ProfileRegistryErrorV1::Unavailable),
            }
        }
        if Identity::of(&fs::fstat(previous).map_err(failed)?) != self.parent_identity {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        scope.check()
    }

    #[cfg(any(test, feature = "profile-creation-evidence"))]
    fn same_topology(&self, current: &Self) -> bool {
        current.parent_identity == self.parent_identity
            && current
                .ancestors
                .iter()
                .zip(&self.ancestors)
                .all(|(a, b)| a.as_ref().map(|a| a.identity) == b.as_ref().map(|b| b.identity))
    }

    fn check_held(&self, scope: &Scope) -> Result<()> {
        for held in self.ancestors.iter().flatten() {
            let stat = fs::fstat(&held.fd).map_err(failed)?;
            if !ancestor(&stat, scope.credentials[1]) || Identity::of(&stat) != held.identity {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
        }
        let held = fs::fstat(&self.parent).map_err(failed)?;
        if !parent(&held, scope.credentials[1]) || Identity::of(&held) != self.parent_identity {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        if let Some(file) = &self.file {
            let held = fs::fstat(file).map_err(failed)?;
            if !database(&held, scope.credentials[1])
                || Some(Identity::of(&held)) != self.file_identity
            {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
        }
        Ok(())
    }
    pub(super) fn aliases(&self, other: &Self, path: &Path, other_path: &Path) -> bool {
        if self.file_identity.is_some() && self.file_identity == other.file_identity {
            return true;
        }
        if self.parent_identity != other.parent_identity {
            return false;
        }
        let Some(left) = path.file_name() else {
            return true;
        };
        let Some(right) = other_path.file_name() else {
            return true;
        };
        // Native lock/SQLite sidecars may not alias a second configured database
        // or its reserved sidecars, including when both database names are absent.
        SUFFIXES.iter().any(|a| {
            SUFFIXES.iter().any(|b| {
                left.as_bytes()
                    .iter()
                    .chain(a.iter())
                    .eq(right.as_bytes().iter().chain(b.iter()))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TopologyScratch(std::path::PathBuf);
    impl TopologyScratch {
        fn new() -> Self {
            use std::fmt::Write;
            use std::os::unix::fs::DirBuilderExt;
            let mut random = [0_u8; 16];
            getrandom::fill(&mut random).unwrap();
            let mut suffix = String::with_capacity(32);
            for byte in random {
                write!(suffix, "{byte:02x}").unwrap();
            }
            let root = std::env::temp_dir().join(format!("wbg-pin-topology-{suffix}"));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap();
            Self(root)
        }
    }
    impl Drop for TopologyScratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn private_directory(path: &Path) {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn private_file(path: &Path) {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
    }

    fn reconstructed_check(
        pin: &Pin,
        scope: &Scope,
        path: &Path,
        intent: ProfileSlotIntentV1,
    ) -> Result<()> {
        pin.check_held(scope)?;
        let current = Pin::new(scope, path, intent)?;
        if pin.same_topology(&current) && pin.file_identity == current.file_identity {
            Ok(())
        } else {
            Err(ProfileRegistryErrorV1::Unavailable)
        }
    }

    fn check_changed_pin(pin: &Pin, scope: &Scope, path: &Path, present: bool, change: &str) {
        for intent in [
            ProfileSlotIntentV1::CreateNew,
            ProfileSlotIntentV1::ResumeInitialization,
            ProfileSlotIntentV1::OpenExisting,
        ] {
            let actual = pin.check(scope, path, intent);
            assert_eq!(
                actual,
                reconstructed_check(pin, scope, path, intent),
                "{present} {change} {intent:?}"
            );
            if change != "unchanged" && (change != "file-removed" || present) {
                assert!(actual.is_err(), "substitution accepted: {present} {change}");
            } else {
                let accepted = match intent {
                    ProfileSlotIntentV1::CreateNew => !present,
                    ProfileSlotIntentV1::ResumeInitialization => true,
                    ProfileSlotIntentV1::OpenExisting => present,
                };
                assert_eq!(actual.is_ok(), accepted, "{present} {change} {intent:?}");
            }
        }
    }

    #[test]
    fn named_edges_match_reconstruction_for_all_intents_and_substitutions() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        for present in [false, true] {
            for change in [
                "unchanged",
                "file-replaced",
                "file-symlink",
                "file-hardlink",
                "file-mode",
                "file-removed",
                "parent-replaced",
                "parent-symlink",
                "parent-mode",
                "ancestor-replaced",
                "ancestor-symlink",
                "ancestor-mode",
            ] {
                let scratch = TopologyScratch::new();
                let ancestor_path = scratch.0.join("a");
                let parent_path = ancestor_path.join("b");
                let path = parent_path.join("store");
                private_directory(&ancestor_path);
                private_directory(&parent_path);
                if present {
                    private_file(&path);
                }
                let scope = Scope::new().unwrap();
                let pin =
                    Pin::new(&scope, &path, ProfileSlotIntentV1::ResumeInitialization).unwrap();
                match change {
                    "unchanged" => {}
                    "file-removed" => {
                        if present {
                            std::fs::remove_file(&path).unwrap();
                        }
                    }
                    "file-replaced" | "file-symlink" | "file-hardlink" | "file-mode" => {
                        if present {
                            std::fs::rename(&path, parent_path.join("old")).unwrap();
                        }
                        match change {
                            "file-symlink" => symlink("old", &path).unwrap(),
                            "file-hardlink" => {
                                private_file(&parent_path.join("other"));
                                std::fs::hard_link(parent_path.join("other"), &path).unwrap();
                            }
                            _ => private_file(&path),
                        }
                        if change == "file-mode" {
                            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640))
                                .unwrap();
                        }
                    }
                    "parent-mode" | "ancestor-mode" => {
                        let directory = if change == "parent-mode" {
                            &parent_path
                        } else {
                            &ancestor_path
                        };
                        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o770))
                            .unwrap();
                    }
                    _ => {
                        let replace_parent = change.starts_with("parent-");
                        let target = if replace_parent {
                            &parent_path
                        } else {
                            &ancestor_path
                        };
                        let moved = scratch.0.join("moved");
                        std::fs::rename(target, &moved).unwrap();
                        if change.ends_with("symlink") {
                            symlink(&moved, target).unwrap();
                        } else {
                            private_directory(target);
                            if !replace_parent {
                                private_directory(&parent_path);
                            }
                            if present {
                                private_file(&path);
                            }
                        }
                    }
                }
                check_changed_pin(&pin, &scope, &path, present, change);
            }
        }
    }

    #[test]
    fn credential_snapshot_matches_all_real_and_effective_ids() {
        assert_eq!(
            credentials().unwrap(),
            [
                rustix::process::getuid().as_raw(),
                rustix::process::geteuid().as_raw(),
                rustix::process::getgid().as_raw(),
                rustix::process::getegid().as_raw(),
            ]
        );
    }

    // Synthetic metadata isolates the admission predicates; it is not proof of
    // another UID, kernel namespace transition, or privileged fault execution.
    fn metadata(kind: FileType, mode: u32) -> Stat {
        let fd = fs::open(c"/", DIRECTORY_FLAGS, Mode::empty()).unwrap();
        let mut stat = fs::fstat(fd).unwrap();
        stat.st_mode = kind.as_raw_mode() | mode;
        stat.st_uid = 1000;
        stat.st_gid = 1000;
        stat.st_nlink = 1;
        stat
    }

    #[test]
    fn all_permission_and_special_bits_require_exact_private_modes() {
        for mode in 0..=0o7777 {
            let directory = metadata(FileType::Directory, mode);
            let file = metadata(FileType::RegularFile, mode);
            assert_eq!(parent(&directory, 1000), mode == 0o700);
            assert_eq!(database(&file, 1000), mode == 0o600);
            assert!(!parent(&file, 1000));
            assert!(!database(&directory, 1000));
        }
    }

    #[test]
    fn foreign_overflow_owners_and_unlinked_or_multilink_files_refuse() {
        for owner in [0, 1001, 65534] {
            let mut directory = metadata(FileType::Directory, 0o700);
            directory.st_uid = owner;
            assert!(!parent(&directory, 1000));
            let mut file = metadata(FileType::RegularFile, 0o600);
            file.st_uid = owner;
            assert!(!database(&file, 1000));
        }
        let mut directory = metadata(FileType::Directory, 0o700);
        directory.st_nlink = 0;
        assert!(!parent(&directory, 1000));
        assert!(!ancestor(&directory, 1000));
        for links in [0, 2, 3] {
            let mut file = metadata(FileType::RegularFile, 0o600);
            file.st_nlink = links;
            assert!(!database(&file, 1000));
        }
        for kind in [FileType::Symlink, FileType::Fifo, FileType::Socket] {
            let stat = metadata(kind, 0o600);
            assert!(!database(&stat, 1000));
            assert!(!parent(&stat, 1000));
            assert!(!ancestor(&stat, 1000));
        }
    }

    #[test]
    fn only_root_owned_sticky_ancestors_allow_other_writers() {
        for owner in [0, 1000, 1001, 65534] {
            for mode in [0o755, 0o775, 0o777, 0o1755, 0o1775, 0o1777] {
                let mut stat = metadata(FileType::Directory, mode);
                stat.st_uid = owner;
                let allowed = (owner == 0 || owner == 1000)
                    && (mode & 0o022 == 0 || (owner == 0 && mode & 0o1000 != 0));
                assert_eq!(ancestor(&stat, 1000), allowed);
            }
        }
    }

    #[test]
    fn path_shape_never_normalizes_or_exceeds_fixed_bounds() {
        for bytes in [
            b"relative.db".as_slice(),
            b"/",
            b"//db",
            b"/a//db",
            b"/a/./db",
            b"/a/../db",
            b"/a/db/",
            b"/a/\0db",
        ] {
            let path = Path::new(std::ffi::OsStr::from_bytes(bytes));
            assert_eq!(shape(path), Err(ProfileRegistryErrorV1::Unavailable));
        }
        assert!(shape(Path::new("/a/db")).is_ok());
        let at_limit = format!("/{}db", "a/".repeat(COMPONENTS - 2));
        assert!(shape(Path::new(&at_limit)).is_ok());
        let too_deep = format!("/{}db", "a/".repeat(COMPONENTS - 1));
        assert!(shape(Path::new(&too_deep)).is_err());
        assert!(shape(Path::new(&format!("/{}", "x".repeat(PATH_BYTES)))).is_err());
    }

    #[test]
    fn altered_process_credential_namespace_and_root_pins_refuse() {
        for field in 0..9 {
            let mut scope = Scope::new().unwrap();
            match field {
                0 => scope.process ^= 1,
                1..=4 => scope.credentials[field - 1] ^= 1,
                5 => scope.mount.identity.0 ^= 1,
                6 => scope.user.identity.1 ^= 1,
                7 => scope.root_identity.device ^= 1,
                _ => scope.root_identity.inode ^= 1,
            }
            assert_eq!(scope.check(), Err(ProfileRegistryErrorV1::Unavailable));
        }
    }

    #[test]
    fn altered_root_mode_or_ownership_refuses() {
        for field in 0..3 {
            let mut scope = Scope::new().unwrap();
            match field {
                0 => scope.root_identity.mode ^= 0o020,
                1 => scope.root_identity.uid ^= 1,
                _ => scope.root_identity.gid ^= 1,
            }
            assert_eq!(scope.check(), Err(ProfileRegistryErrorV1::Unavailable));
        }
    }

    #[test]
    fn matching_current_root_does_not_replace_held_root_validation() {
        let mut scope = Scope::new().unwrap();
        scope.check().unwrap();
        scope.root = fs::open(c"/proc", DIRECTORY_FLAGS, Mode::empty()).unwrap();
        assert!(Identity::of(&fs::fstat(&scope.root).unwrap()) != scope.root_identity);
        assert_eq!(scope.check(), Err(ProfileRegistryErrorV1::Unavailable));
    }

    #[test]
    fn namespace_directory_observations_match_current_thread_paths() {
        let scope = Scope::new().unwrap();
        for (name, path) in [
            (c"mnt", c"/proc/thread-self/ns/mnt"),
            (c"user", c"/proc/thread-self/ns/user"),
        ] {
            let current = fs::stat(path).unwrap();
            assert_eq!(
                Namespace::current_identity(&scope.namespace_directory, name).unwrap(),
                (current.st_dev, current.st_ino)
            );
        }
        scope.check().unwrap();
    }

    #[test]
    fn namespace_directory_cannot_authorize_a_different_thread() {
        let scope = Scope::new().unwrap();
        scope.check().unwrap();
        std::thread::spawn(move || {
            assert_eq!(scope.check(), Err(ProfileRegistryErrorV1::Unavailable));
        })
        .join()
        .unwrap();
    }

    #[test]
    fn substituted_namespace_directory_refuses() {
        let mut scope = Scope::new().unwrap();
        scope.check().unwrap();
        scope.namespace_directory = fs::open(c"/proc", DIRECTORY_FLAGS, Mode::empty()).unwrap();
        assert_eq!(scope.check(), Err(ProfileRegistryErrorV1::Unavailable));
    }
}
