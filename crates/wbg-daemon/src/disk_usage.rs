//! On-demand, aggregate-only profile measurement. Never read file contents,
//! change the block quota or walk through a link into another profile.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::Semaphore;

use crate::{DaemonError, Result};

const MAX_ENTRIES: usize = 100_000;
const MAX_DEPTH: usize = 16;
const SCAN_TIME: Duration = Duration::from_secs(2);
static SCAN_SLOT: Semaphore = Semaphore::const_new(1);

#[derive(Default, Serialize)]
pub(crate) struct Usage {
    total_bytes: u64,
    media_bytes: u64,
    vault_bytes: u64,
    mailbox_bytes: u64,
    directory_bytes: u64,
    other_bytes: u64,
    allocated: bool,
    complete: bool,
}

#[derive(Clone, Copy)]
enum Group {
    Media,
    Vault,
    Mailbox,
    Directory,
    Other,
}

fn group(name: &[u8]) -> Option<Group> {
    Some(match name {
        // A default data directory can also contain separate named profiles.
        b"profiles" => return None,
        b"blocks" => Group::Media,
        b"vault.db" | b"vault.salt" | b".vault-setup-salt" => Group::Vault,
        n if n.starts_with(b"vault.db-") => Group::Vault,
        b"mailboxes" => Group::Mailbox,
        b"relay-dht" | b"router-directory.pub" | b"router-directory.json" | b"transit" => {
            Group::Directory
        }
        _ => Group::Other,
    })
}

struct Scan {
    usage: Usage,
    left: usize,
    deadline: Instant,
    #[cfg(unix)]
    seen: std::collections::HashSet<(u64, u64)>,
}

impl Scan {
    fn next(&mut self) -> bool {
        if self.left == 0 || Instant::now() >= self.deadline {
            self.usage.complete = false;
            return false;
        }
        self.left -= 1;
        true
    }

    fn add(&mut self, group: Group, bytes: u64) {
        let u = &mut self.usage;
        let Some(total) = u.total_bytes.checked_add(bytes) else {
            u.complete = false;
            return;
        };
        u.total_bytes = total;
        let category = match group {
            Group::Media => &mut u.media_bytes,
            Group::Vault => &mut u.vault_bytes,
            Group::Mailbox => &mut u.mailbox_bytes,
            Group::Directory => &mut u.directory_bytes,
            Group::Other => &mut u.other_bytes,
        };
        *category += bytes;
    }
}

#[cfg(unix)]
mod platform {
    use super::{Group, MAX_DEPTH, Scan, group};
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, Stat, fstat, open, openat, statat};
    use std::os::fd::OwnedFd;
    use std::path::Path;

    const DIR: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    #[allow(clippy::unnecessary_cast)]
    fn identity(stat: &Stat) -> (u64, u64) {
        (stat.st_dev as u64, stat.st_ino as u64)
    }

    impl Scan {
        fn allocated(&mut self, stat: &Stat, bucket: Group) {
            // POSIX st_blocks uses 512-byte units, including sparse files.
            #[allow(clippy::useless_conversion)]
            if let Some(bytes) = u64::try_from(stat.st_blocks)
                .ok()
                .and_then(|n| n.checked_mul(512))
            {
                self.add(bucket, bytes);
            } else {
                self.usage.complete = false;
            }
        }

        pub(super) fn walk(&mut self, path: &Path) -> rustix::io::Result<()> {
            let root = open(path, DIR, Mode::empty())?;
            let stat = fstat(&root)?;
            self.folder(root, &stat, Group::Other, 0)
        }

        fn folder(
            &mut self,
            fd: OwnedFd,
            stat: &Stat,
            group_here: Group,
            depth: usize,
        ) -> rustix::io::Result<()> {
            if depth > MAX_DEPTH || !self.seen.insert(identity(stat)) {
                self.usage.complete = false;
                return Ok(());
            }
            self.allocated(stat, group_here);
            for entry in Dir::read_from(&fd)? {
                let entry = entry?;
                let name = entry.file_name();
                let bytes = name.to_bytes();
                if matches!(bytes, b"." | b"..") {
                    continue;
                }
                if !self.next() {
                    break;
                }
                let bucket = if depth == 0 {
                    let Some(bucket) = group(bytes) else { continue };
                    bucket
                } else {
                    group_here
                };
                let Ok(child) = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
                    self.usage.complete = false;
                    continue;
                };
                if stat.st_dev != child.st_dev {
                    self.usage.complete = false;
                    continue;
                }
                match FileType::from_raw_mode(child.st_mode) {
                    FileType::RegularFile => {
                        if child.st_nlink <= 1 || self.seen.insert(identity(&child)) {
                            self.allocated(&child, bucket);
                        }
                    }
                    FileType::Directory => {
                        // Use the descriptor we inspected. A rename cannot redirect
                        // traversal to a replacement directory or symlink.
                        let Ok(sub) = openat(&fd, name, DIR, Mode::empty()) else {
                            self.usage.complete = false;
                            continue;
                        };
                        if !fstat(&sub).is_ok_and(|opened| identity(&opened) == identity(&child))
                            || self.folder(sub, &child, bucket, depth + 1).is_err()
                        {
                            self.usage.complete = false;
                        }
                    }
                    _ => self.usage.complete = false,
                }
            }
            Ok(())
        }
    }
}

#[cfg(not(unix))]
impl Scan {
    fn walk(&mut self, path: &Path) -> std::io::Result<()> {
        self.visit(path, Group::Other, 0)
    }

    fn visit(&mut self, path: &Path, bucket: Group, depth: usize) -> std::io::Result<()> {
        let meta = path.symlink_metadata()?;
        #[cfg(windows)]
        let link = std::os::windows::fs::MetadataExt::file_attributes(&meta) & 0x400 != 0;
        #[cfg(not(windows))]
        let link = meta.is_symlink();
        if link || depth > MAX_DEPTH {
            self.usage.complete = false;
        } else if meta.is_file() {
            self.add(bucket, meta.len());
        } else if meta.is_dir() {
            for entry in path.read_dir()? {
                if !self.next() {
                    break;
                }
                let entry = entry?;
                let child = if depth == 0 {
                    let Some(group) = group(entry.file_name().as_encoded_bytes()) else {
                        continue;
                    };
                    group
                } else {
                    bucket
                };
                if self.visit(&entry.path(), child, depth + 1).is_err() {
                    self.usage.complete = false;
                }
            }
        } else {
            self.usage.complete = false;
        }
        Ok(())
    }
}

fn measure(root: &Path) -> Usage {
    let mut scan = Scan {
        usage: Usage {
            complete: true,
            allocated: cfg!(unix),
            ..Usage::default()
        },
        left: MAX_ENTRIES,
        deadline: Instant::now() + SCAN_TIME,
        #[cfg(unix)]
        seen: std::collections::HashSet::new(),
    };
    if scan.walk(root).is_err() {
        scan.usage.complete = false;
    }
    scan.usage
}

pub(crate) async fn usage(root: PathBuf) -> Result<Usage> {
    let permit = SCAN_SLOT
        .try_acquire()
        .map_err(|_| DaemonError::LocalRequestBusy)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        measure(&root)
    })
    .await
    .map_err(|_| DaemonError::LocalRequestBusy)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, symlink};

    #[test]
    fn counts_allocations_once_without_following_links_or_other_profiles() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join("profile");
        for dir in ["blocks", "mailboxes", "relay-dht", "profiles/elsewhere"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        let bytes = |name: &str| fs::metadata(root.join(name)).unwrap().blocks() * 512;
        for name in [
            "vault.db",
            "vault.db-wal",
            "blocks/data",
            "mailboxes/item",
            "relay-dht/dht.sqlite",
            "settings",
            "profiles/elsewhere/vault.db",
        ] {
            fs::write(root.join(name), [1; 8192]).unwrap();
        }
        fs::hard_link(root.join("blocks/data"), root.join("blocks/copy")).unwrap();
        let u = measure(&root);
        assert!(u.complete && u.allocated);
        assert_eq!(u.media_bytes, bytes("blocks") + bytes("blocks/data"));
        assert_eq!(u.vault_bytes, bytes("vault.db") + bytes("vault.db-wal"));
        assert_eq!(
            u.mailbox_bytes,
            bytes("mailboxes") + bytes("mailboxes/item")
        );
        assert_eq!(
            u.directory_bytes,
            bytes("relay-dht") + bytes("relay-dht/dht.sqlite")
        );
        assert_eq!(u.other_bytes, bytes("") + bytes("settings"));
        assert_eq!(
            u.total_bytes,
            u.media_bytes + u.vault_bytes + u.mailbox_bytes + u.directory_bytes + u.other_bytes
        );
        symlink(root.join("profiles"), root.join("blocks/outside")).unwrap();
        let partial = measure(&root);
        assert!(!partial.complete);
        assert_eq!(partial.media_bytes, bytes("blocks") + bytes("blocks/data"));
    }
}
