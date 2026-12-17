//! Dedicated broker hardening; not a sandbox or protection from hostile OS/UI code.
use nix::unistd::{getresgid, getresuid};
use rustix::{
    fs::{Mode, OFlags, PROC_SUPER_MAGIC, fstatfs, open},
    process::{
        DumpableBehavior, Resource, Rlimit, dumpable_behavior, getpid, getrlimit,
        set_dumpable_behavior, setrlimit,
    },
};
use std::{
    fs::File,
    io::Read,
    sync::atomic::{AtomicBool, Ordering},
    thread::{self, ThreadId},
};

// Private OS-only seam shared by independently gated prompt implementations.
#[derive(Debug)]
pub(super) struct ProcessError;
type Result<T> = std::result::Result<T, ProcessError>;
const REFUSED: ProcessError = ProcessError;
fn checked<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| REFUSED)
}

static CLAIMED: AtomicBool = AtomicBool::new(false);
const CORE_LIMIT: Rlimit = Rlimit {
    current: Some(0),
    maximum: Some(0),
};
const STATUS_LIMIT: u64 = 16 * 1024;
const MAX_THREADS: u32 = 256;

pub(super) struct Process {
    pid: u32,
    uid: u32,
    gid: u32,
    thread: ThreadId,
    no_new_privs: bool,
}

impl Process {
    pub(super) fn harden() -> Result<Self> {
        // A failed attempt also consumes the entry. A new ceremony needs a new
        // independently admitted process; no soft reset after receiving a secret.
        if CLAIMED.swap(true, Ordering::AcqRel) {
            return Err(REFUSED);
        }
        let pid = getpid().as_raw_nonzero().get().unsigned_abs();
        let (uid, gid) = ids()?;
        let initial = status()?;
        if initial.threads != 1
            || initial.pid != pid
            || initial.tgid != pid
            || initial.uid != [uid; 4]
            || initial.gid != [gid; 4]
        {
            return Err(REFUSED);
        }
        let process = Self {
            pid,
            uid,
            gid,
            thread: thread::current().id(),
            no_new_privs: initial.no_new_privs,
        };
        checked(set_dumpable_behavior(DumpableBehavior::NotDumpable))?;
        checked(setrlimit(Resource::Core, CORE_LIMIT))?;
        process.check_startup()?;
        Ok(process)
    }

    // Only the admitted UI/graphics stack may create threads, after this entry.
    // They remain trusted code. Checking the owning thread is not per-thread
    // executable provenance, seccomp or memory isolation inside the process.
    pub(super) fn check(&self) -> Result<()> {
        let current = status()?;
        if thread::current().id() != self.thread
            || getpid().as_raw_nonzero().get().unsigned_abs() != self.pid
            || current.pid != self.pid
            || current.tgid != self.pid
            || ids()? != (self.uid, self.gid)
            || current.uid != [self.uid; 4]
            || current.gid != [self.gid; 4]
            || current.no_new_privs != self.no_new_privs
            || checked(dumpable_behavior())? != DumpableBehavior::NotDumpable
            || getrlimit(Resource::Core) != CORE_LIMIT
        {
            return Err(REFUSED);
        }
        Ok(())
    }

    pub(super) fn check_startup(&self) -> Result<()> {
        self.check()?;
        if status()?.threads != 1 {
            return Err(REFUSED);
        }
        self.check()
    }
}

fn ids() -> Result<(u32, u32)> {
    let uid = checked(getresuid())?;
    let gid = checked(getresgid())?;
    if uid.real.is_root()
        || gid.real.as_raw() == 0
        || uid.real != uid.effective
        || uid.real != uid.saved
        || gid.real != gid.effective
        || gid.real != gid.saved
    {
        return Err(REFUSED);
    }
    Ok((uid.real.as_raw(), gid.real.as_raw()))
}

#[derive(Debug, Eq, PartialEq)]
struct Status {
    pid: u32,
    tgid: u32,
    uid: [u32; 4],
    gid: [u32; 4],
    threads: u32,
    no_new_privs: bool,
}

fn status() -> Result<Status> {
    // Inspect the calling thread, not just the leader's credentials. PID/TGID
    // equality below restricts this owner to its original dedicated main thread.
    let fd = checked(open(
        c"/proc/thread-self/status",
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ))?;
    if checked(fstatfs(&fd))?.f_type != PROC_SUPER_MAGIC {
        return Err(REFUSED);
    }
    let mut bytes = Vec::new();
    checked(
        File::from(fd)
            .take(STATUS_LIMIT + 1)
            .read_to_end(&mut bytes),
    )?;
    parse_status(&bytes)
}

fn decimal(value: &str) -> Result<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(REFUSED);
    }
    checked(value.parse())
}
fn identity(value: &str) -> Result<[u32; 4]> {
    let mut fields = value.split_ascii_whitespace();
    let out = [
        decimal(fields.next().ok_or(REFUSED)?)?,
        decimal(fields.next().ok_or(REFUSED)?)?,
        decimal(fields.next().ok_or(REFUSED)?)?,
        decimal(fields.next().ok_or(REFUSED)?)?,
    ];
    if fields.next().is_some() {
        return Err(REFUSED);
    }
    Ok(out)
}
fn parse_status(bytes: &[u8]) -> Result<Status> {
    if bytes.len() as u64 > STATUS_LIMIT {
        return Err(REFUSED);
    }
    let text = checked(std::str::from_utf8(bytes))?;
    let mut result = Status {
        pid: 0,
        tgid: 0,
        uid: [0; 4],
        gid: [0; 4],
        threads: 0,
        no_new_privs: false,
    };
    let mut found = [false; 11];
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let index = match name {
            "Pid" => 0,
            "Tgid" => 1,
            "Uid" => 2,
            "Gid" => 3,
            "Threads" => 4,
            "TracerPid" => 5,
            "CapInh" => 6,
            "CapPrm" => 7,
            "CapEff" => 8,
            "CapAmb" => 9,
            "NoNewPrivs" => 10,
            _ => continue,
        };
        if found[index] {
            return Err(REFUSED);
        }
        found[index] = true;
        let value = value.trim();
        match index {
            0 => result.pid = decimal(value)?,
            1 => result.tgid = decimal(value)?,
            2 => result.uid = identity(value)?,
            3 => result.gid = identity(value)?,
            4 => result.threads = decimal(value)?,
            5 if value == "0" => (),
            6..=9 if value == "0000000000000000" => (),
            10 if value == "0" || value == "1" => result.no_new_privs = value == "1",
            _ => return Err(REFUSED),
        }
    }
    if !found.iter().all(|v| *v)
        || result.pid == 0
        || result.tgid == 0
        || !(1..=MAX_THREADS).contains(&result.threads)
    {
        return Err(REFUSED);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    const STATUS: &str = "Name:\tfixture\nPid:\t42\nTgid:\t42\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nThreads:\t1\nTracerPid:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";
    #[test]
    fn exact_owning_thread_status_is_required_without_assuming_single_threaded_ui() {
        let original = parse_status(STATUS.as_bytes()).unwrap();
        assert_eq!(original.uid, [1000; 4]);
        assert_eq!(original.gid, [1000; 4]);
        assert_eq!((original.pid, original.tgid, original.threads), (42, 42, 1));
        assert!(original.no_new_privs);
        for count in [2, 8, MAX_THREADS] {
            assert_eq!(
                parse_status(
                    STATUS
                        .replace("Threads:\t1", &format!("Threads:\t{count}"))
                        .as_bytes()
                )
                .unwrap()
                .threads,
                count
            );
        }
        assert!(
            !parse_status(
                STATUS
                    .replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
                    .as_bytes()
            )
            .unwrap()
            .no_new_privs
        );
    }
    #[test]
    fn missing_duplicate_malformed_privileged_and_oversized_fields_refuse() {
        for line in STATUS.lines().skip(1) {
            assert!(parse_status(STATUS.replace(line, "").as_bytes()).is_err());
            assert!(parse_status(format!("{STATUS}{line}\n").as_bytes()).is_err());
            let name = line.split_once(':').unwrap().0;
            for value in ["", "-1", "+1", "no", "4294967296"] {
                assert!(
                    parse_status(
                        STATUS
                            .replace(line, &format!("{name}:\t{value}"))
                            .as_bytes()
                    )
                    .is_err()
                );
            }
        }
        for value in [0, MAX_THREADS + 1] {
            assert!(
                parse_status(
                    STATUS
                        .replace("Threads:\t1", &format!("Threads:\t{value}"))
                        .as_bytes()
                )
                .is_err()
            );
        }
        for name in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
            assert!(
                parse_status(
                    STATUS
                        .replace(
                            &format!("{name}:\t0000000000000000"),
                            &format!("{name}:\t0000000000000001")
                        )
                        .as_bytes()
                )
                .is_err()
            );
        }
        assert!(parse_status(STATUS.replace("TracerPid:\t0", "TracerPid:\t7").as_bytes()).is_err());
        for name in ["Pid", "Tgid"] {
            assert!(
                parse_status(
                    STATUS
                        .replace(&format!("{name}:\t42"), &format!("{name}:\t0"))
                        .as_bytes()
                )
                .is_err()
            );
        }
        assert!(
            parse_status(
                STATUS
                    .replace("NoNewPrivs:\t1", "NoNewPrivs:\t2")
                    .as_bytes()
            )
            .is_err()
        );
        for value in ["1 1 1", "1 1 1 1 1", "1 1 1 -1"] {
            assert!(identity(value).is_err());
        }
        assert!(parse_status(&[0xff]).is_err());
        assert!(parse_status(&vec![b' '; usize::try_from(STATUS_LIMIT).unwrap() + 1]).is_err());
    }
}
