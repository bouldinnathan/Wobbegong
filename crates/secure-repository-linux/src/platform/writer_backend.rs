//! File-backed identity admission for one reviewed Secret Service backend.
//! Not memory attestation, process termination proof, or rollback authority.
use super::external_write::witness::{Writer, process};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::{fd::OwnedFd, unix::fs::MetadataExt},
};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Refused;
struct Pin {
    path: &'static str,
    bytes: u64,
    hash: &'static str,
}
const PINS: [Pin; 3] = [
    Pin {
        path: "/usr/bin/gnome-keyring-daemon",
        bytes: 963_928,
        hash: "7a1845384af79d64e35d30a624c6348fea0c966a83ef0db1ae5e89ffe94bded5",
    },
    Pin {
        path: "/usr/lib/x86_64-linux-gnu/libgck-1.so.0.0.0",
        bytes: 223_448,
        hash: "92536dcc06666860c38b7f20a92b7b2df7158f52c63fe5eaa82fcb2a04eb731f",
    },
    Pin {
        path: "/usr/lib/x86_64-linux-gnu/libgcr-base-3.so.1.0.0",
        bytes: 631_936,
        hash: "0cf9e7c3670fe0723d4d815950609bb527d0d857bb9fc04e9d37a854cb5672a8",
    },
];
#[derive(Debug, PartialEq, Eq, Clone)]
struct Mapping {
    start: u64,
    end: u64,
    offset: u64,
    major: u32,
    minor: u32,
    inode: u64,
    permissions: String,
}
fn hex(s: &str) -> Result<u64, Refused> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Refused);
    }
    u64::from_str_radix(s, 16).map_err(|_| Refused)
}
fn mappings(text: &str, path: &str) -> Result<Vec<Mapping>, Refused> {
    let mut out = Vec::new();
    for line in text.lines() {
        let p: Vec<_> = line.split_whitespace().collect();
        if p.len() < 5 {
            return Err(Refused);
        }
        if p.get(5) != Some(&path) {
            continue;
        }
        // Deleted paths, escaped/suffixed names, shared or W+X mappings refuse.
        if p.len() != 6 || !matches!(p[1], "r--p" | "r-xp" | "rw-p") {
            return Err(Refused);
        }
        let (start, end) = p[0].split_once('-').ok_or(Refused)?;
        let (major, minor) = p[3].split_once(':').ok_or(Refused)?;
        let m = Mapping {
            start: hex(start)?,
            end: hex(end)?,
            offset: hex(p[2])?,
            major: hex(major)?.try_into().map_err(|_| Refused)?,
            minor: hex(minor)?.try_into().map_err(|_| Refused)?,
            inode: p[4].parse().map_err(|_| Refused)?,
            permissions: p[1].into(),
        };
        if m.start >= m.end || m.inode == 0 {
            return Err(Refused);
        }
        if let Some(previous) = out.last() {
            let previous: &Mapping = previous;
            if m.start < previous.end
                || (m.major, m.minor, m.inode) != (previous.major, previous.minor, previous.inode)
            {
                return Err(Refused);
            }
        }
        out.push(m);
    }
    if !out.iter().any(|m| m.permissions == "r-xp") {
        return Err(Refused);
    }
    Ok(out)
}
fn bounded(path: &str, limit: usize) -> Result<String, Refused> {
    let mut b = Vec::new();
    File::open(path)
        .map_err(|_| Refused)?
        .take(limit as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| Refused)?;
    if b.len() > limit {
        return Err(Refused);
    }
    String::from_utf8(b).map_err(|_| Refused)
}
fn stamp(m: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    )
}
fn digest_file(mut file: File, pin: &Pin, mapping: &Mapping) -> Result<(), Refused> {
    let before = file.metadata().map_err(|_| Refused)?;
    if !before.is_file()
        || before.len() != pin.bytes
        || before.ino() != mapping.inode
        || rustix::fs::major(before.dev()) != mapping.major
        || rustix::fs::minor(before.dev()) != mapping.minor
    {
        return Err(Refused);
    }
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = file.read(&mut buf).map_err(|_| Refused)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(Refused)?;
        if total > pin.bytes {
            return Err(Refused);
        }
        hash.update(&buf[..n]);
    }
    let digest = format!("{:x}", hash.finalize());
    if total != pin.bytes
        || digest != pin.hash
        || stamp(&before) != stamp(&file.metadata().map_err(|_| Refused)?)
    {
        return Err(Refused);
    }
    Ok(())
}
fn process_matches(writer: &Writer, pidfd: &OwnedFd) -> Result<(), Refused> {
    let current = process::capture(
        pidfd,
        writer.pid,
        writer.bus_epoch,
        writer.unique_owner.clone(),
    )
    .map_err(|_| Refused)?;
    if current != *writer {
        return Err(Refused);
    }
    Ok(())
}
#[derive(Debug)]
pub(super) struct Admitted {
    writer: Writer,
    backend: [u8; 32],
}
impl Admitted {
    pub(super) fn writer(&self) -> &Writer {
        &self.writer
    }
    pub(super) fn backend(&self) -> [u8; 32] {
        self.backend
    }
}
/// Caller supplies the original broker-issued process fd and authenticated
/// same-connection owner binding. Neither a bare PID nor this API establishes
/// broker provenance. Owner/session validation must surround admission too.
pub(super) fn admit(writer: &Writer, pidfd: &OwnedFd) -> Result<Admitted, Refused> {
    process_matches(writer, pidfd)?;
    let base = format!("/proc/{}", writer.pid);
    let self_ns = fs::metadata("/proc/self/ns/mnt").map_err(|_| Refused)?;
    let target_ns = fs::metadata(format!("{base}/ns/mnt")).map_err(|_| Refused)?;
    if (self_ns.dev(), self_ns.ino()) != (target_ns.dev(), target_ns.ino()) {
        return Err(Refused);
    }
    if fs::read_link(format!("{base}/exe"))
        .map_err(|_| Refused)?
        .to_str()
        != Some(PINS[0].path)
    {
        return Err(Refused);
    }
    let before = bounded(&format!("{base}/maps"), 1024 * 1024)?;
    let mut selected = Vec::new();
    let mut identity = Sha256::new();
    identity.update(b"Wobbegong/reviewed-gnome-keyring-50.0-1-gcr-3.41.2-6/v1\0");
    for (i, pin) in PINS.iter().enumerate() {
        let maps = mappings(&before, pin.path)?;
        let path = if i == 0 {
            format!("{base}/exe")
        } else {
            format!("{base}/root{}", pin.path)
        };
        digest_file(File::open(path).map_err(|_| Refused)?, pin, &maps[0])?;
        identity.update(pin.path.as_bytes());
        identity.update([0]);
        identity.update(pin.bytes.to_le_bytes());
        identity.update(pin.hash.as_bytes());
        selected.push(maps);
    }
    let after = bounded(&format!("{base}/maps"), 1024 * 1024)?;
    for (pin, prior) in PINS.iter().zip(selected) {
        if mappings(&after, pin.path)? != prior {
            return Err(Refused);
        }
    }
    let final_ns = fs::metadata(format!("{base}/ns/mnt")).map_err(|_| Refused)?;
    if (target_ns.dev(), target_ns.ino()) != (final_ns.dev(), final_ns.ino()) {
        return Err(Refused);
    }
    process_matches(writer, pidfd)?;
    Ok(Admitted {
        writer: writer.clone(),
        backend: identity.finalize().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const GOOD: &str = "1000-2000 r--p 0000 08:01 42 /reviewed\n2000-3000 r-xp 1000 08:01 42 /reviewed\n3000-4000 rw-p 2000 08:01 42 /reviewed\n";
    #[test]
    fn complete_mapping_identity_is_required() {
        assert_eq!(mappings(GOOD, "/reviewed").unwrap().len(), 3);
        for text in [
            GOOD.replace("r-xp", "rwxp"),
            GOOD.replace("r-xp", "r-xs"),
            GOOD.replace("1000 08:01 42", "1000 08:01 43"),
            GOOD.replace("/reviewed", "/reviewed (deleted)"),
            GOOD.replace("2000-3000", "1000-3000"),
            GOOD.replace("r-xp", "r--p"),
            GOOD.replace("08:01", "bad-device"),
        ] {
            assert_eq!(mappings(&text, "/reviewed"), Err(Refused));
        }
        assert_eq!(mappings(GOOD, "/missing"), Err(Refused));
    }
    #[test]
    fn file_bytes_and_mapping_inode_must_both_match() {
        let path = std::env::current_exe().unwrap();
        let bytes = fs::read(&path).unwrap();
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let meta = fs::metadata(&path).unwrap();
        let pin = Pin {
            path: "fixture",
            bytes: meta.len(),
            hash: Box::leak(hash.into_boxed_str()),
        };
        let mut m = Mapping {
            start: 1,
            end: 2,
            offset: 0,
            major: rustix::fs::major(meta.dev()),
            minor: rustix::fs::minor(meta.dev()),
            inode: meta.ino(),
            permissions: "r-xp".into(),
        };
        assert_eq!(digest_file(File::open(&path).unwrap(), &pin, &m), Ok(()));
        m.inode += 1;
        assert_eq!(
            digest_file(File::open(&path).unwrap(), &pin, &m),
            Err(Refused)
        );
        m.inode -= 1;
        assert_eq!(
            digest_file(
                File::open(&path).unwrap(),
                &Pin {
                    hash: PINS[0].hash,
                    ..pin
                },
                &m
            ),
            Err(Refused)
        );
    }
}
