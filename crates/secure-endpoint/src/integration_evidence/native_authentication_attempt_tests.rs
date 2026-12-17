use super::*;
use std::{
    cell::RefCell,
    fs::{self as stdfs, OpenOptions},
    io::Write,
    os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(5)
}
fn record() -> Record {
    Record {
        uid: 1001,
        last: 0,
        next: 0,
    }
}

#[test]
fn record_roundtrip_is_exact_and_account_bound() {
    for value in [record(), record().debit(SECOND).unwrap()] {
        assert_eq!(Record::parse(&value.encode(), 1001), Ok(value));
        assert_eq!(Record::parse(&value.encode(), 1002), Err(REFUSED));
        for byte in 0..LENGTH {
            let mut damaged = value.encode();
            damaged[byte] ^= 1;
            assert_eq!(Record::parse(&damaged, 1001), Err(REFUSED));
        }
        for length in 0..LENGTH {
            assert_eq!(Record::parse(&value.encode()[..length], 1001), Err(REFUSED));
        }
        let mut extra = value.encode().to_vec();
        extra.push(0);
        assert_eq!(Record::parse(&extra, 1001), Err(REFUSED));
    }
}

#[test]
fn checksum_is_not_permission_to_accept_noncanonical_state() {
    for value in [
        Record { uid: 0, ..record() },
        Record {
            uid: u32::MAX,
            ..record()
        },
        Record {
            last: 0,
            next: INTERVAL,
            ..record()
        },
        Record {
            last: 1,
            next: 0,
            ..record()
        },
        Record {
            last: 1,
            next: INTERVAL,
            ..record()
        },
        Record {
            last: u64::MAX,
            next: u64::MAX,
            ..record()
        },
    ] {
        assert_eq!(Record::parse(&value.encode(), value.uid), Err(REFUSED));
    }
    let mut wrong_version = record().encode();
    wrong_version[15] = b'2';
    let digest = Sha256::digest(&wrong_version[..PAYLOAD]);
    wrong_version[PAYLOAD..].copy_from_slice(&digest);
    assert_eq!(Record::parse(&wrong_version, 1001), Err(REFUSED));
}

#[test]
fn cooldown_boundary_and_backwards_clock_never_refund_or_reset() {
    let first = record().debit(200 * SECOND).unwrap();
    for now in [0, SECOND, first.last - 1, first.last, first.next - 1] {
        assert_eq!(first.debit(now), Err(REFUSED));
    }
    let second = first.debit(first.next).unwrap();
    assert_eq!(second.last, first.next);
    assert_eq!(second.next, first.next + INTERVAL);
    assert_eq!(record().debit(0), Err(REFUSED));
    assert_eq!(record().debit(u64::MAX - INTERVAL + 1), Err(REFUSED));
    assert_eq!(record().debit(u64::MAX - INTERVAL).unwrap().next, u64::MAX);
}

#[test]
fn write_and_sync_must_complete_in_order_before_success() {
    let events = RefCell::new(Vec::new());
    assert_eq!(
        store(
            record().encode(),
            |bytes| {
                assert_eq!(bytes, record().encode());
                events.borrow_mut().push("write");
                Ok(())
            },
            || {
                events.borrow_mut().push("sync");
                Ok(())
            }
        ),
        Ok(())
    );
    assert_eq!(*events.borrow(), ["write", "sync"]);
    events.borrow_mut().clear();
    assert_eq!(
        store(
            record().encode(),
            |_| {
                events.borrow_mut().push("write");
                Err(io::Error::other("synthetic"))
            },
            || panic!("sync must not hide write failure")
        ),
        Err(REFUSED)
    );
    assert_eq!(*events.borrow(), ["write"]);
    assert_eq!(
        store(
            record().encode(),
            |_| Ok(()),
            || Err(io::Error::other("synthetic"))
        ),
        Err(REFUSED)
    );
}

#[test]
fn invalid_accounts_and_diagnostics_do_not_expose_state() {
    for uid in [0, u32::MAX] {
        assert_eq!(NativeAuthenticationAttemptLedgerV1::name(uid), Err(REFUSED));
    }
    assert_eq!(REFUSED.to_string(), "authentication attempt unavailable");
    assert_eq!(
        NativeAuthenticationAttemptLedgerV1::name(1001).unwrap(),
        "account-1001.v1"
    );
}

#[test]
fn earlier_and_boottime_deadlines_both_refuse_without_renewal() {
    assert!(Deadline::new(Instant::now()).is_err());
    let earlier = Instant::now() + Duration::from_secs(1);
    let mut value = Deadline::new(earlier).unwrap();
    assert_eq!(value.original, earlier);
    assert!(value.end - value.start <= SECOND);
    value.end = 0;
    assert_eq!(value.check(), Err(REFUSED));
    let mut value = Deadline::new(deadline()).unwrap();
    value.start = u64::MAX;
    assert_eq!(value.check(), Err(REFUSED));
    let mut value = Deadline::new(deadline()).unwrap();
    value.original = Instant::now();
    assert_eq!(value.check(), Err(REFUSED));
    for timestamp in [
        Timespec {
            tv_sec: -1,
            tv_nsec: 0,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: -1,
        },
        Timespec {
            tv_sec: 0,
            tv_nsec: 1_000_000_000,
        },
        Timespec {
            tv_sec: i64::MAX,
            tv_nsec: 0,
        },
    ] {
        assert_eq!(nanos(timestamp), Err(REFUSED));
    }
}

struct Fixture {
    root: PathBuf,
}
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        require_namespace();
        let base = PathBuf::from(
            std::env::var_os("WOBBEGONG_ATTEMPT_FIXTURE_ROOT")
                .expect("explicit fresh fixture root"),
        );
        let parent = File::open(&base).unwrap();
        directory(&parent).expect("root-mapped owned persistent filesystem fixture");
        let root = base.join(format!(
            "fixture-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        stdfs::create_dir(&root).unwrap();
        stdfs::set_permissions(&root, stdfs::Permissions::from_mode(0o700)).unwrap();
        Self { root }
    }
    fn ledger(&self) -> NativeAuthenticationAttemptLedgerV1 {
        NativeAuthenticationAttemptLedgerV1::open(File::open(&self.root).unwrap()).unwrap()
    }
    fn path(&self) -> PathBuf {
        self.root.join("account-1001.v1")
    }
    fn bytes(&self) -> Vec<u8> {
        stdfs::read(self.path()).unwrap()
    }
}
fn require_namespace() {
    root_process().expect("owned root-mapped namespace only");
    for map in ["/proc/self/uid_map", "/proc/self/gid_map"] {
        let text = stdfs::read_to_string(map).unwrap();
        let fields: Vec<_> = text.split_whitespace().collect();
        assert!(
            fields.len() == 3
                && fields[0] == "0"
                && fields[2] == "1"
                && fields[1].parse::<u32>().is_ok_and(|id| id != 0),
            "refuse host-root/broad mapping"
        );
    }
}
struct OwnedChild(Child);
impl OwnedChild {
    fn wait(&mut self) -> i32 {
        let end = deadline();
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                return status.code().unwrap();
            }
            assert!(Instant::now() < end, "owned synthetic helper deadline");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn child(fixture: &Fixture) -> OwnedChild {
    child_mode(fixture, false)
}
fn child_mode(fixture: &Fixture, hold_after_debit: bool) -> OwnedChild {
    OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "integration_evidence::native_authentication_attempts::tests::helper_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env_clear()
            .env("WOBBEGONG_ATTEMPT_CHILD_ROOT", &fixture.root)
            .env(
                "WOBBEGONG_ATTEMPT_HOLD",
                if hold_after_debit { "1" } else { "0" },
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

#[test]
#[ignore = "exact subprocess helper; owned root-mapped namespace only"]
fn helper_child() {
    require_namespace();
    let root =
        std::env::var_os("WOBBEGONG_ATTEMPT_CHILD_ROOT").expect("exact synthetic account root");
    let mut ledger = NativeAuthenticationAttemptLedgerV1::open(File::open(&root).unwrap()).unwrap();
    // Only content-free exit codes; no records/paths/account values are printed.
    let result = ledger.debit(1001, deadline());
    drop(ledger);
    if result.is_ok() && std::env::var("WOBBEGONG_ATTEMPT_HOLD").as_deref() == Ok("1") {
        stdfs::write(PathBuf::from(root).join("charged.witness"), b"charged\n").unwrap();
        loop {
            std::thread::park();
        }
    }
    std::process::exit(if result.is_ok() { 0 } else { 17 });
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_restart_and_missing_state_do_not_reset_attempts() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    assert!(!fixture.path().exists());
    ledger.provision(1001, deadline()).unwrap();
    let pristine = fixture.bytes();
    assert_eq!(ledger.provision(1001, deadline()), Err(REFUSED));
    assert_eq!(fixture.bytes(), pristine);
    drop(ledger);
    assert_eq!(child(&fixture).wait(), 0);
    let charged = fixture.bytes();
    assert_ne!(charged, pristine);
    assert_eq!(child(&fixture).wait(), 17);
    assert_eq!(fixture.bytes(), charged);
    assert_eq!(fixture.ledger().debit(1001, deadline()), Err(REFUSED));
    // Retain the old record as evidence; missing is not fresh provisioning.
    stdfs::rename(fixture.path(), fixture.root.join("retained-record")).unwrap();
    assert_eq!(fixture.ledger().debit(1001, deadline()), Err(REFUSED));
    assert!(!fixture.path().exists());
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_competing_processes_admit_exactly_one_attempt() {
    let fixture = Fixture::new();
    fixture.ledger().provision(1001, deadline()).unwrap();
    let mut children: Vec<_> = (0..8).map(|_| child(&fixture)).collect();
    let statuses: Vec<_> = children.iter_mut().map(OwnedChild::wait).collect();
    assert_eq!(statuses.iter().filter(|&&status| status == 0).count(), 1);
    assert_eq!(statuses.iter().filter(|&&status| status == 17).count(), 7);
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_killed_debtor_does_not_refund_the_persisted_charge() {
    use std::os::unix::process::ExitStatusExt;
    let fixture = Fixture::new();
    fixture.ledger().provision(1001, deadline()).unwrap();
    let mut owner = child_mode(&fixture, true);
    let end = deadline();
    while !fixture.root.join("charged.witness").exists() {
        assert!(owner.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        stdfs::read(fixture.root.join("charged.witness")).unwrap(),
        b"charged\n"
    );
    assert!(owner.0.try_wait().unwrap().is_none());
    let charged = fixture.bytes();
    assert_ne!(charged, record().encode());
    owner.0.kill().unwrap();
    assert_eq!(owner.0.wait().unwrap().signal(), Some(9));
    assert_eq!(child(&fixture).wait(), 17);
    assert_eq!(fixture.bytes(), charged);
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_independent_open_descriptions_lock_even_same_process() {
    let fixture = Fixture::new();
    let mut first = fixture.ledger();
    let mut second = fixture.ledger();
    first.provision(1001, deadline()).unwrap();
    let before = fixture.bytes();
    let held = first.lock(&Deadline::new(deadline()).unwrap()).unwrap();
    assert_eq!(second.debit(1001, deadline()), Err(REFUSED));
    assert_eq!(child(&fixture).wait(), 17);
    assert_eq!(fixture.bytes(), before);
    drop(held);
    assert_eq!(child(&fixture).wait(), 0);
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_malformed_records_and_clock_rollback_fail_closed() {
    for bytes in [
        vec![],
        vec![0; LENGTH],
        vec![0; LENGTH + 1],
        Record {
            uid: 1002,
            ..record()
        }
        .encode()
        .to_vec(),
        record()
            .debit(u64::MAX - INTERVAL)
            .unwrap()
            .encode()
            .to_vec(),
    ] {
        let fixture = Fixture::new();
        let mut ledger = fixture.ledger();
        ledger.provision(1001, deadline()).unwrap();
        stdfs::write(fixture.path(), &bytes).unwrap();
        assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
        assert_eq!(fixture.bytes(), bytes);
    }
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_metadata_symlinks_hardlinks_and_substitution_refuse() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    ledger.provision(1001, deadline()).unwrap();
    let before = fixture.bytes();
    for mode in [0o644, 0o660, 0o400, 0o1600] {
        stdfs::set_permissions(fixture.path(), stdfs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
        assert_eq!(fixture.bytes(), before);
    }
    stdfs::set_permissions(fixture.path(), stdfs::Permissions::from_mode(0o600)).unwrap();
    stdfs::hard_link(fixture.path(), fixture.root.join("second-link")).unwrap();
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    let other = Fixture::new();
    symlink(fixture.path(), other.path()).unwrap();
    assert_eq!(other.ledger().debit(1001, deadline()), Err(REFUSED));
    assert_eq!(fixture.bytes(), before);

    let replacement = Fixture::new();
    let mut ledger = replacement.ledger();
    ledger.provision(1001, deadline()).unwrap();
    let old = File::from(fs::openat(&ledger.root, "account-1001.v1", FILE, Mode::empty()).unwrap());
    let stamp = file_stamp(&old, ledger.stamp).unwrap();
    stdfs::rename(replacement.path(), replacement.root.join("old-record")).unwrap();
    let mut new = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(replacement.path())
        .unwrap();
    new.write_all(&before).unwrap();
    assert_eq!(ledger.named("account-1001.v1", &old, stamp), Err(REFUSED));
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_deadline_poison_namespace_and_directory_changes_refuse() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    assert_eq!(ledger.provision(1001, Instant::now()), Err(REFUSED));
    assert!(!fixture.path().exists());
    ledger.provision(1001, deadline()).unwrap();
    let before = fixture.bytes();
    assert_eq!(ledger.debit(1001, Instant::now()), Err(REFUSED));
    ledger.failed = true;
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    let mut ledger = fixture.ledger();
    ledger.process = 0;
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    let mut ledger = fixture.ledger();
    ledger.user.identity.1 ^= 1;
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    let mut ledger = fixture.ledger();
    ledger.time.identity.1 ^= 1;
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    let mut ledger = fixture.ledger();
    stdfs::set_permissions(&fixture.root, stdfs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(ledger.debit(1001, deadline()), Err(REFUSED));
    assert_eq!(fixture.bytes(), before);
    assert!(NativeAuthenticationAttemptLedgerV1::open(File::open(&fixture.root).unwrap()).is_err());
}

#[test]
#[ignore = "owned root-mapped namespace and fresh on-disk fixture only"]
fn native_distinct_accounts_and_unsupported_storage() {
    let fixture = Fixture::new();
    let mut ledger = fixture.ledger();
    for uid in [1001, 1002] {
        ledger.provision(uid, deadline()).unwrap();
    }
    for uid in [1001, 1002] {
        ledger.debit(uid, deadline()).unwrap();
    }
    for uid in [1001, 1002] {
        assert_eq!(ledger.debit(uid, deadline()), Err(REFUSED));
    }
    assert_eq!(
        format!("{ledger:?}"),
        "NativeAuthenticationAttemptLedgerV1([REDACTED])"
    );
    // No open/create on a supplied path follows unsupported descriptor validation.
    assert!(NativeAuthenticationAttemptLedgerV1::open(File::open("/proc").unwrap()).is_err());
}
