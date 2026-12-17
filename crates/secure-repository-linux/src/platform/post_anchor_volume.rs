//! Repository-test-only reuse of the fixed endpoint tmpfs admission/fillers.
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const VOLUME_BYTES: usize = 8 * 1024 * 1024;
const VOLUME_INODES: usize = 4096;
const BLOCK_BYTES: usize = 4096;
const MAX_MOUNTINFO: u64 = 2 * 1024 * 1024;

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private filesystem observation failed"))
}

fn bounded_file(path: &Path, limit: u64) -> String {
    let mut text = String::new();
    checked(
        checked(File::open(path))
            .take(limit + 1)
            .read_to_string(&mut text),
    );
    assert!(
        u64::try_from(text.len()).unwrap() <= limit,
        "private observation oversized"
    );
    text
}

fn private_directory(path: &Path, owner: u32) -> Metadata {
    assert!(path.is_absolute() && checked(path.canonicalize()) == path);
    let metadata = checked(fs::symlink_metadata(path));
    assert!(metadata.is_dir() && metadata.mode() & 0o7777 == 0o700);
    assert!(metadata.uid() == owner && owner != 0);
    metadata
}

fn mount_path(path: &Path) -> String {
    path.to_str()
        .expect("private path encoding")
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

fn volume_mount_id(text: &str, volume: &Path) -> Option<u64> {
    if text.len() > usize::try_from(MAX_MOUNTINFO).unwrap() || text.lines().count() > 4096 {
        return None;
    }
    let mut matched = None;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ")?;
        let left: Vec<_> = left.split_whitespace().collect();
        let right: Vec<_> = right.split_whitespace().collect();
        if left.len() < 6
            || right.len() != 3
            || left[0].parse::<u64>().is_err()
            || left[6..].iter().any(|field| {
                ["shared:", "master:", "propagate_from:"]
                    .iter()
                    .any(|prefix| field.starts_with(prefix))
            })
        {
            return None;
        }
        if left[4] != mount_path(volume) {
            continue;
        }
        let flags: Vec<_> = left[5].split(',').collect();
        let options: Vec<_> = right[2].split(',').collect();
        let sizes: Vec<_> = options
            .iter()
            .filter(|option| option.starts_with("size="))
            .collect();
        let inodes: Vec<_> = options
            .iter()
            .filter(|option| option.starts_with("nr_inodes="))
            .collect();
        if matched.is_some()
            || left[3] != "/"
            || right[0] != "tmpfs"
            || right[1] != "wobbegong-custody-test"
            || !["rw", "nosuid", "nodev", "noexec"]
                .iter()
                .all(|flag| flags.contains(flag))
            || sizes.len() != 1
            || !["size=8192k", "size=8388608"].contains(sizes[0])
            || inodes != vec![&"nr_inodes=4096"]
        {
            return None;
        }
        matched = left[0].parse().ok();
    }
    matched
}

pub(super) fn validate_volume(test_root: &Path, volume: &Path) -> u64 {
    let root = test_root.parent().expect("private campaign parent");
    assert!(test_root == root.join("tests") && volume == root.join("filesystem"));
    let owner = checked(fs::symlink_metadata(test_root)).uid();
    let root_metadata = private_directory(root, owner);
    private_directory(test_root, owner);
    let volume_metadata = private_directory(volume, owner);
    assert!(
        volume_metadata.dev() != root_metadata.dev(),
        "separate private volume required"
    );
    // Do not rely on opt-in environment variables alone at the fill site.
    // The public runner already proved distinct supervisor/worker namespaces.
    let status = bounded_file(Path::new("/proc/self/status"), 65536);
    for (label, map, identity) in [
        ("Uid:", "uid_map", owner),
        ("Gid:", "gid_map", root_metadata.gid()),
    ] {
        let values: Vec<_> = status
            .lines()
            .find(|line| line.starts_with(label))
            .expect("private process identity missing")
            .split_whitespace()
            .skip(1)
            .collect();
        assert!(
            values.len() == 4
                && values
                    .iter()
                    .all(|value| value.parse::<u32>() == Ok(identity))
        );
        let mapping = bounded_file(&Path::new("/proc/self").join(map), 128);
        let expected = [identity.to_string(), identity.to_string(), "1".to_owned()];
        assert!(
            identity != 0
                && mapping
                    .split_whitespace()
                    .eq(expected.iter().map(String::as_str)),
            "private current-user mapping required"
        );
    }
    let mounts = bounded_file(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO);
    volume_mount_id(&mounts, volume).expect("fixed private bounded tmpfs required")
}

pub(super) struct Filler {
    path: PathBuf,
    device: u64,
    inode: u64,
    owner: u32,
    present: bool,
}

impl Filler {
    fn create(path: PathBuf) -> (Self, File) {
        let file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path),
        );
        let metadata = checked(file.metadata());
        (
            Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                owner: metadata.uid(),
                present: true,
            },
            file,
        )
    }

    pub(super) fn exhaust(test_root: &Path, volume: &Path) -> Self {
        let mount_id = validate_volume(test_root, volume);
        let (filler, mut file) = Self::create(volume.join("filesystem-filler"));
        let mut enospc = false;
        let mut bytes = 0;
        // Even a faulty admission check cannot write more than 8 MiB + 4 KiB.
        // Real writes, no sparse-file or SQLite page-count substitute.
        for _ in 0..=VOLUME_BYTES / BLOCK_BYTES {
            match file.write(&[0x5a; BLOCK_BYTES]) {
                Ok(count) => {
                    assert!(count > 0 && count <= BLOCK_BYTES);
                    bytes += count;
                }
                Err(error) if error.raw_os_error() == Some(28) => {
                    enospc = true;
                    break;
                }
                Err(error) => panic!("private bounded fill failed: {:?}", error.kind()),
            }
        }
        assert!(
            enospc && bytes > 0,
            "kernel ENOSPC not observed within fixed bound"
        );
        drop(file);
        assert!(
            validate_volume(test_root, volume) == mount_id,
            "private volume changed during fill"
        );
        filler
    }

    fn matches(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.mode() & 0o7777 == 0o600
                && metadata.uid() == self.owner
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        })
    }

    pub(super) fn release(mut self) {
        assert!(self.matches(), "private filler identity changed");
        checked(fs::remove_file(&self.path));
        self.present = false;
    }
}

impl Drop for Filler {
    fn drop(&mut self) {
        // Only the exclusively created synthetic filler is eligible for cleanup.
        // The runner discards the entire private mount on any failed campaign.
        if self.present && self.matches() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) struct InodeFiller {
    files: Vec<Filler>,
    probe: Filler,
}

impl InodeFiller {
    pub(super) fn exhaust(test_root: &Path, volume: &Path) -> Self {
        let mount_id = validate_volume(test_root, volume);
        let (probe, mut probe_file) = Filler::create(volume.join("inode-byte-probe"));
        let mut filler = Self {
            files: Vec::new(),
            probe,
        };
        let mut enospc = false;
        // Zero-length files, at most the fixed quota's 4096 creation attempts.
        // No recursion and no attempt to exhaust the containing host filesystem.
        for index in 0..VOLUME_INODES {
            let path = volume.join(format!("inode-filler-{index:04}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    let metadata = checked(file.metadata());
                    assert_eq!(metadata.len(), 0);
                    filler.files.push(Filler {
                        path,
                        device: metadata.dev(),
                        inode: metadata.ino(),
                        owner: metadata.uid(),
                        present: true,
                    });
                }
                Err(error) if error.raw_os_error() == Some(28) => {
                    enospc = true;
                    break;
                }
                Err(error) => panic!("private inode fill failed: {:?}", error.kind()),
            }
        }
        assert!(
            enospc && !filler.files.is_empty(),
            "inode quota not observed"
        );
        // Distinguish unavailable inodes from unavailable data blocks. This
        // already-owned file can still allocate one non-sparse data block.
        checked(probe_file.write_all(&[0x31; BLOCK_BYTES]));
        checked(probe_file.sync_all());
        assert_eq!(checked(probe_file.metadata()).len(), BLOCK_BYTES as u64);
        drop(probe_file);
        assert_eq!(validate_volume(test_root, volume), mount_id);
        filler
    }

    pub(super) fn release(self) {
        for file in self.files {
            file.release();
        }
        self.probe.release();
    }
}

#[test]
fn fixed_private_mount_admission_refuses_ambient_or_changed_bounds() {
    let volume = Path::new("/test/filesystem");
    let good = "7 1 0:23 / /test/filesystem rw,nosuid,nodev,noexec - tmpfs wobbegong-custody-test rw,size=8192k,nr_inodes=4096\n";
    assert_eq!(volume_mount_id(good, volume), Some(7));
    for bad in [
        good.replace("size=8192k", "size=16384k"),
        good.replace("nr_inodes=4096", "nr_inodes=99999"),
        good.replace("nosuid,", ""),
        good.replace("nodev,", ""),
        good.replace(",noexec", ""),
        good.replace("tmpfs ", "ext4 "),
        good.replace("wobbegong-custody-test", "ambient"),
        good.replace(" - ", " shared:1 - "),
        good.replace(" - ", " master:1 - "),
        format!("{good}{good}"),
        good.replace("size=8192k", "size=8192k,size=8388608"),
        String::new(),
        "malformed".to_owned(),
        "x".repeat(usize::try_from(MAX_MOUNTINFO).unwrap() + 1),
        good.repeat(4097),
    ] {
        assert!(volume_mount_id(&bad, volume).is_none());
    }
    assert!(volume_mount_id(good, Path::new("/test/elsewhere")).is_none());
}
