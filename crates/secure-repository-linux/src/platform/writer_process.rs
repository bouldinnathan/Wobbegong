//! Linux process observations. No observation here grants rollback authority.
use super::{Binding, Record};
use super::{Invalid, Writer};
use rustix::process::{Pid, PidfdFlags, pidfd_open};
use rustix::{
    event::{PollFd, PollFlags, Timespec, poll},
    fs::{OFlags, fcntl_getfl},
};
use std::{
    fs,
    io::Read,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
};

#[derive(Debug, Eq, PartialEq)]
struct Context {
    boot: [u8; 16],
    device: u64,
    inode: u64,
}

fn bounded(path: &str, limit: usize) -> Result<String, Invalid> {
    let file = fs::File::open(path).map_err(|_| Invalid)?;
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Invalid)?;
    if bytes.len() > limit {
        return Err(Invalid);
    }
    String::from_utf8(bytes).map_err(|_| Invalid)
}
fn boot_id(text: &str) -> Result<[u8; 16], Invalid> {
    let s = text.trim_end_matches('\n');
    if s.len() != 36 {
        return Err(Invalid);
    }
    let mut result = [0; 16];
    let mut digits = Vec::with_capacity(32);
    for (i, b) in s.bytes().enumerate() {
        if [8, 13, 18, 23].contains(&i) {
            if b != b'-' {
                return Err(Invalid);
            }
        } else {
            digits.push(match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => return Err(Invalid),
            });
        }
    }
    for (out, pair) in result.iter_mut().zip(digits.as_chunks::<2>().0) {
        *out = pair[0] * 16 + pair[1];
    }
    if !super::nonzero(&result) {
        return Err(Invalid);
    }
    Ok(result)
}
fn namespace_depth(status: &str, pid: u32) -> Result<(), Invalid> {
    let lines: Vec<_> = status
        .lines()
        .filter_map(|line| line.strip_prefix("NSpid:"))
        .collect();
    if lines.len() != 1 {
        return Err(Invalid);
    }
    let pids: Vec<_> = lines[0].split_whitespace().collect();
    if pids.len() != 1 || pids[0].parse::<u32>().map_err(|_| Invalid)? != pid {
        return Err(Invalid);
    }
    Ok(())
}
fn start(text: &str, pid: u32) -> Result<u64, Invalid> {
    let first = text
        .split_once(' ')
        .ok_or(Invalid)?
        .0
        .parse::<u32>()
        .map_err(|_| Invalid)?;
    if first != pid {
        return Err(Invalid);
    }
    let tail = text.rsplit_once(')').ok_or(Invalid)?.1;
    let ticks = tail
        .split_whitespace()
        .nth(19)
        .ok_or(Invalid)?
        .parse()
        .map_err(|_| Invalid)?;
    if ticks == 0 {
        return Err(Invalid);
    }
    Ok(ticks)
}
impl Context {
    fn read() -> Result<Self, Invalid> {
        let pid = std::process::id();
        let _ = start(&bounded("/proc/self/stat", 4096)?, pid)?;
        namespace_depth(&bounded("/proc/self/status", 16384)?, pid)?;
        let ns = fs::metadata("/proc/self/ns/pid").map_err(|_| Invalid)?;
        Ok(Self {
            boot: boot_id(&bounded("/proc/sys/kernel/random/boot_id", 64)?)?,
            device: ns.dev(),
            inode: ns.ino(),
        })
    }
    fn matches(&self, w: &Writer) -> bool {
        self.boot == w.boot && self.device == w.namespace_device && self.inode == w.namespace_inode
    }
    fn unchanged(&self) -> Result<(), Invalid> {
        if &Self::read()? == self {
            Ok(())
        } else {
            Err(Invalid)
        }
    }
}
fn terminal(fd: &OwnedFd) -> Result<bool, Invalid> {
    let mut fds = [PollFd::new(
        fd,
        PollFlags::IN | PollFlags::HUP | PollFlags::ERR,
    )];
    poll(
        &mut fds,
        Some(&Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        }),
    )
    .map_err(|_| Invalid)?;
    let flags = fds[0].revents();
    if flags.intersects(PollFlags::ERR | PollFlags::NVAL) {
        return Err(Invalid);
    }
    Ok(flags.contains(PollFlags::IN))
}
fn descriptor_pid(fd: &OwnedFd) -> Result<u32, Invalid> {
    let number = fd.as_raw_fd();
    if fs::read_link(format!("/proc/self/fd/{number}"))
        .map_err(|_| Invalid)?
        .as_os_str()
        != "anon_inode:[pidfd]"
    {
        return Err(Invalid);
    }
    if fcntl_getfl(fd).map_err(|_| Invalid)?.contains(OFlags::EXCL) {
        return Err(Invalid);
    }
    let text = bounded(&format!("/proc/self/fdinfo/{number}"), 4096)?;
    let values: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("Pid:"))
        .collect();
    if values.len() != 1 {
        return Err(Invalid);
    }
    let pid = values[0].trim().parse::<u32>().map_err(|_| Invalid)?;
    if pid == 0 || pid > 0x7fff_ffff_u32 {
        return Err(Invalid);
    }
    Ok(pid)
}

/// The caller must obtain this FD and numeric PID from authenticated broker
/// credentials on the exact connection used for the unique-owner method call.
/// This function verifies kernel identity consistency, not broker provenance.
pub(in crate::platform) fn capture(
    fd: &OwnedFd,
    broker_pid: u32,
    bus_epoch: [u8; 16],
    unique_owner: String,
) -> Result<Writer, Invalid> {
    let before = Context::read()?;
    if descriptor_pid(fd)? != broker_pid || terminal(fd)? {
        return Err(Invalid);
    }
    let path = format!("/proc/{broker_pid}");
    let ns = fs::metadata(format!("{path}/ns/pid")).map_err(|_| Invalid)?;
    if ns.dev() != before.device || ns.ino() != before.inode {
        return Err(Invalid);
    }
    let ticks = start(&bounded(&format!("{path}/stat"), 4096)?, broker_pid)?;
    namespace_depth(&bounded(&format!("{path}/status"), 16384)?, broker_pid)?;
    if descriptor_pid(fd)? != broker_pid || terminal(fd)? {
        return Err(Invalid);
    }
    before.unchanged()?;
    if !super::nonzero(&bus_epoch) || !super::owner_valid(&unique_owner) {
        return Err(Invalid);
    }
    Ok(Writer {
        boot: before.boot,
        namespace_device: before.device,
        namespace_inode: before.inode,
        pid: broker_pid,
        start_ticks: ticks,
        bus_epoch,
        unique_owner,
    })
}

#[derive(Debug, Eq, PartialEq)]
pub(in crate::platform) enum Observation {
    Live,
    Terminal,
    Absent,
    DifferentIncarnation,
}

/// Authenticate first. Results are observations only; backend writer closure
/// and absence of replay must be established outside this module.
pub(in crate::platform) fn observe(
    bytes: &[u8],
    key: &[u8; 32],
    binding: &Binding,
) -> Result<Observation, Invalid> {
    let record = Record::open(bytes, key, binding)?;
    let w = &record.writer;
    let context = Context::read()?;
    if !context.matches(w) {
        return Err(Invalid);
    }
    let pid = Pid::from_raw(i32::try_from(w.pid).map_err(|_| Invalid)?).ok_or(Invalid)?;
    let fd = match pidfd_open(pid, PidfdFlags::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::SRCH) => {
            context.unchanged()?;
            return Ok(Observation::Absent);
        }
        Err(_) => return Err(Invalid),
    };
    if descriptor_pid(&fd)? != w.pid {
        return Err(Invalid);
    }
    let ticks = start(&bounded(&format!("/proc/{}/stat", w.pid), 4096)?, w.pid)?;
    let result = if ticks != w.start_ticks {
        Observation::DifferentIncarnation
    } else if terminal(&fd)? {
        Observation::Terminal
    } else {
        Observation::Live
    };
    context.unchanged()?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn binding() -> Binding {
        Binding {
            attempt: [1; 16],
            expected: [2; 32],
            next: [3; 32],
            repository: [4; 32],
            backend: [5; 32],
        }
    }
    #[test]
    fn actual_child_capture_authenticated_observation_and_reaping() {
        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut child = Child(child);
        let pid = child.0.id();
        let fd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let writer = capture(&fd, pid, [6; 16], ":1.7".into()).unwrap();
        assert!(capture(&fd, pid + 1, [6; 16], ":1.7".into()).is_err());
        let record = Record {
            binding: binding(),
            writer,
        };
        let bytes = record.seal(&[42; 32]).unwrap();
        assert_eq!(
            observe(&bytes, &[42; 32], &record.binding).unwrap(),
            Observation::Live
        );
        assert!(observe(&bytes, &[43; 32], &record.binding).is_err());
        child.0.stdin.take();
        let mut fds = [PollFd::new(&fd, PollFlags::IN)];
        assert_eq!(
            poll(
                &mut fds,
                Some(&Timespec {
                    tv_sec: 3,
                    tv_nsec: 0
                })
            )
            .unwrap(),
            1
        );
        assert_eq!(
            observe(&bytes, &[42; 32], &record.binding).unwrap(),
            Observation::Terminal
        );
        assert!(capture(&fd, pid, [6; 16], ":1.7".into()).is_err());
        assert!(child.0.wait().unwrap().success());
        assert_eq!(
            observe(&bytes, &[42; 32], &record.binding).unwrap(),
            Observation::Absent
        );
    }
    #[test]
    fn current_context_and_wrong_descriptor() {
        let pid = std::process::id();
        let fd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let w = capture(&fd, pid, [6; 16], ":1.7".into()).unwrap();
        let mut r = Record {
            binding: binding(),
            writer: w,
        };
        r.writer.namespace_inode ^= 1;
        assert!(observe(&r.seal(&[42; 32]).unwrap(), &[42; 32], &r.binding).is_err());
        let fd: OwnedFd = fs::File::open("/dev/null").unwrap().into();
        assert!(capture(&fd, pid, [6; 16], ":1.7".into()).is_err());
    }
    #[test]
    fn authenticated_foreign_boot_or_namespace_is_not_terminal_authority() {
        let pid = std::process::id();
        let fd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        for field in 0..3 {
            let mut writer = capture(&fd, pid, [6; 16], ":1.7".into()).unwrap();
            match field {
                0 => writer.boot[0] ^= 1,
                1 => writer.namespace_device = writer.namespace_device.checked_add(1).unwrap(),
                _ => writer.namespace_inode = writer.namespace_inode.checked_add(1).unwrap(),
            }
            let record = Record {
                binding: binding(),
                writer,
            };
            // Correct authentication does not make a foreign context usable.
            let bytes = record.seal(&[42; 32]).unwrap();
            assert!(Record::open(&bytes, &[42; 32], &record.binding).is_ok());
            assert!(observe(&bytes, &[42; 32], &record.binding).is_err());
        }
    }

    #[test]
    fn authenticated_start_mismatch_is_only_a_different_incarnation_observation() {
        let pid = std::process::id();
        let fd = pidfd_open(
            Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(),
            PidfdFlags::empty(),
        )
        .unwrap();
        let writer = capture(&fd, pid, [6; 16], ":1.7".into()).unwrap();
        let mut record = Record {
            binding: binding(),
            writer,
        };
        let original = record.seal(&[42; 32]).unwrap();
        assert_eq!(
            observe(&original, &[42; 32], &record.binding).unwrap(),
            Observation::Live
        );
        // Synthetic authenticated metadata, not an actual kernel PID-reuse event.
        record.writer.start_ticks = record.writer.start_ticks.checked_add(1).unwrap();
        let mismatched = record.seal(&[42; 32]).unwrap();
        assert_eq!(
            observe(&mismatched, &[42; 32], &record.binding).unwrap(),
            Observation::DifferentIncarnation
        );
        assert!(observe(&mismatched, &[43; 32], &record.binding).is_err());
        assert_eq!(
            observe(&original, &[42; 32], &record.binding).unwrap(),
            Observation::Live
        );
    }

    #[test]
    fn actual_thread_descriptor_is_refused() {
        let pid = std::process::id();
        // Linux PIDFD_THREAD uses O_EXCL, which capture must reject.
        let flags = PidfdFlags::from_bits_retain(OFlags::EXCL.bits());
        let fd = pidfd_open(Pid::from_raw(i32::try_from(pid).unwrap()).unwrap(), flags).unwrap();
        assert!(capture(&fd, pid, [6; 16], ":1.7".into()).is_err());
    }

    #[test]
    fn namespace_and_stat_parser_refusals() {
        assert!(namespace_depth("NSpid:\t1\t1\n", 1).is_err());
        assert!(namespace_depth("NSpid:\t1\nNSpid:\t1\n", 1).is_err());
        assert!(namespace_depth("NSpid:\t2\n", 1).is_err());
        assert!(namespace_depth("Name: test\n", 1).is_err());
        assert!(start("1 (malformed) R", 1).is_err());
        assert!(boot_id("00000000-0000-0000-0000-000000000000").is_err());
        assert!(boot_id("abcdef01-2345-6789-abcd-0123456789AZ").is_err());
    }
}
