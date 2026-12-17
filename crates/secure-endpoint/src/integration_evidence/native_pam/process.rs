//! Dedicated-process hardening observations, not executable/desktop admission.

use super::{REFUSED, Result, unavailable};
use nix::unistd::{Uid, User, getresgid, getresuid};
use rustix::{
    fs::{Mode, OFlags, PROC_SUPER_MAGIC, fstatfs, open},
    process::{
        DumpableBehavior, Pid, Resource, Rlimit, dumpable_behavior, getpid, getrlimit,
        set_dumpable_behavior, setrlimit,
    },
};
use std::{
    fs::File,
    io::Read,
    marker::PhantomData,
    rc::Rc,
    sync::atomic::{AtomicBool, Ordering},
};

static CLAIMED: AtomicBool = AtomicBool::new(false);
const CORE_LIMIT: Rlimit = Rlimit {
    current: Some(0),
    maximum: Some(0),
};
const STATUS_LIMIT: u64 = 16 * 1024;

pub(super) struct Process {
    pid: Pid,
    uid: u32,
    gid: u32,
    no_new_privs: bool,
    _thread_bound: PhantomData<Rc<()>>,
}
impl Process {
    pub(super) fn harden() -> Result<Self> {
        if CLAIMED.swap(true, Ordering::AcqRel)
            || pam_client2::pam_sys::PAM_IMPLEMENTATION
                != pam_client2::pam_sys::PamImplementation::LinuxPAM
        {
            return Err(REFUSED);
        }
        let (uid, gid) = ids()?;
        let pid = getpid();
        let no_new_privs = status(pid)?;
        let process = Self {
            pid,
            uid,
            gid,
            no_new_privs,
            _thread_bound: PhantomData,
        };
        set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(unavailable)?;
        setrlimit(Resource::Core, CORE_LIMIT).map_err(unavailable)?;
        process.check()?;
        Ok(process)
    }
    pub(super) fn check(&self) -> Result<()> {
        if getpid() != self.pid
            || ids()? != (self.uid, self.gid)
            || status(self.pid)? != self.no_new_privs
            || dumpable_behavior().map_err(unavailable)? != DumpableBehavior::NotDumpable
            || getrlimit(Resource::Core) != CORE_LIMIT
        {
            return Err(REFUSED);
        }
        Ok(())
    }
    pub(super) fn check_username(&self, username: &str) -> Result<()> {
        self.check()?;
        let user = User::from_uid(Uid::from_raw(self.uid))
            .map_err(unavailable)?
            .ok_or(REFUSED)?;
        if user.uid.as_raw() != self.uid || user.name != username {
            return Err(REFUSED);
        }
        self.check()
    }
}
fn ids() -> Result<(u32, u32)> {
    let uid = getresuid().map_err(unavailable)?;
    let gid = getresgid().map_err(unavailable)?;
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
fn status(pid: Pid) -> Result<bool> {
    let path = format!("/proc/{}/status", pid.as_raw_nonzero());
    let fd = open(
        path.as_str(),
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(unavailable)?;
    if fstatfs(&fd).map_err(unavailable)?.f_type != PROC_SUPER_MAGIC {
        return Err(REFUSED);
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(STATUS_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(unavailable)?;
    if bytes.len() as u64 > STATUS_LIMIT {
        return Err(REFUSED);
    }
    parse_status(&bytes)
}

fn parse_status(bytes: &[u8]) -> Result<bool> {
    let text = std::str::from_utf8(bytes).map_err(unavailable)?;
    let mut found = [false; 7];
    let mut no_new_privs = false;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let index = match name {
            "TracerPid" => 0,
            "Threads" => 1,
            "CapInh" => 2,
            "CapPrm" => 3,
            "CapEff" => 4,
            "CapAmb" => 5,
            "NoNewPrivs" => 6,
            _ => continue,
        };
        if found[index] {
            return Err(REFUSED);
        }
        found[index] = true;
        let value = value.trim();
        match index {
            0 if value == "0" => (),
            1 if value == "1" => (),
            2..=5 if value == "0000000000000000" => (),
            6 if value == "0" || value == "1" => no_new_privs = value == "1",
            _ => return Err(REFUSED),
        }
    }
    if !found.iter().all(|present| *present) {
        return Err(REFUSED);
    }
    Ok(no_new_privs)
}

#[cfg(test)]
mod tests {
    use super::*;
    const STATUS: &str = "Name:\tfixture\nTracerPid:\t0\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\n";
    #[test]
    fn process_status_requires_all_exact_unprivileged_untraced_single_thread_fields() {
        assert_eq!(parse_status(STATUS.as_bytes()), Ok(true));
        assert_eq!(
            parse_status(
                STATUS
                    .replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
                    .as_bytes()
            ),
            Ok(false)
        );
        for key in [
            "TracerPid",
            "Threads",
            "CapInh",
            "CapPrm",
            "CapEff",
            "CapAmb",
            "NoNewPrivs",
        ] {
            let line = STATUS.lines().find(|line| line.starts_with(key)).unwrap();
            assert!(parse_status(STATUS.replace(line, "").as_bytes()).is_err());
            assert!(parse_status(format!("{STATUS}{line}\n").as_bytes()).is_err());
            for value in ["", "2", "0000000000000001", "-1", "true", "1 0"] {
                assert!(
                    parse_status(STATUS.replace(line, &format!("{key}:\t{value}")).as_bytes())
                        .is_err()
                );
            }
        }
        assert!(parse_status(&[0xff]).is_err());
    }
}
