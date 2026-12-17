//! Exact owned synthetic namespace entry. No real account or host policy allowed.
#[cfg(target_os = "linux")]
mod linux {
    use sha2::{Digest, Sha256};
    use std::{
        fs::File,
        io::Read,
        thread,
        time::{Duration, Instant},
    };
    use wobbegong_secure_client_session::{ClientChildStopV1, LinuxClientExecutableV1};
    use wobbegong_secure_endpoint::integration_evidence::{
        NativeAuthenticationBrokerV1, NativeAuthenticationErrorV1,
        NativeAuthenticationProgressV1 as Progress,
    };
    use zeroize::Zeroizing;
    fn digest(path: &str) -> [u8; 32] {
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap()
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 64 * 1024 * 1024);
        Sha256::digest(bytes).into()
    }
    fn artifact(path: &str) -> LinuxClientExecutableV1 {
        // Only these own-build public fixtures, NEVER downloaded-release authority.
        LinuxClientExecutableV1::stage_authorized_local_build(
            File::open(path).unwrap(),
            digest(path),
        )
        .unwrap()
    }
    fn spawn(
        username: &str,
        module: [u8; 32],
        deadline: Instant,
    ) -> Result<NativeAuthenticationBrokerV1, NativeAuthenticationErrorV1> {
        NativeAuthenticationBrokerV1::spawn_authorized(
            artifact("/worker"),
            artifact("/exec-helper"),
            [7; 32],
            username,
            (module, digest("/usr/bin/unix_chkpwd")),
            deadline,
        )
    }
    struct IdleThread {
        stop: std::sync::mpsc::Sender<()>,
        handle: Option<thread::JoinHandle<()>>,
    }
    impl IdleThread {
        fn new() -> Self {
            let (stop, wait) = std::sync::mpsc::channel();
            let (ready, receive) = std::sync::mpsc::sync_channel(0);
            let handle = thread::spawn(move || {
                ready.send(()).unwrap();
                wait.recv().unwrap();
            });
            receive.recv_timeout(Duration::from_secs(2)).unwrap();
            Self {
                stop,
                handle: Some(handle),
            }
        }
    }
    impl Drop for IdleThread {
        fn drop(&mut self) {
            self.stop.send(()).unwrap();
            let handle = self.handle.take().unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            while !handle.is_finished() {
                assert!(
                    Instant::now() < deadline,
                    "owned thread cleanup unconfirmed"
                );
                thread::sleep(Duration::from_millis(1));
            }
            handle.join().unwrap();
        }
    }
    pub(super) fn run() {
        assert_eq!(
            std::fs::read("/synthetic-authentication-root").unwrap(),
            b"wobbegong-owned-authentication-v1\n"
        );
        assert!(!std::path::Path::new("/etc/shadow").exists());
        assert!(!rustix::process::getuid().is_root());
        let case = std::env::args().nth(1).unwrap();
        if case == "broker-death" {
            broker_death();
            return;
        }
        let username = match case.as_str() {
            "account-denied" => "accountdeny",
            "no-prompt" => "noprompt",
            "cancel-blocked" | "deadline-blocked" | "orphan-broker" => "authstall",
            "wrong-user" => "not-fixture",
            _ => "fixture",
        };
        let deadline =
            Instant::now() + Duration::from_secs(if case == "deadline-blocked" { 2 } else { 10 });
        let mut module = digest("/usr/lib/security/pam_unix.so");
        if case == "wrong-policy" {
            module[0] ^= 1;
        }
        if case == "broker-threaded-entry" {
            refuse_threaded_entry(username, module, deadline);
            println!("owned authentication case passed; no owned child left");
            return;
        }
        if case == "broker-expired-entry" {
            refuse_expired_entry(username, module, deadline);
            println!("owned authentication case passed; no owned child left");
            return;
        }
        let mut broker = spawn(username, module, deadline).unwrap();
        check_hardening();
        let held = (case == "broker-threaded-poll").then(IdleThread::new);
        let mut submitted = false;
        let mut saw_blocked = false;
        let mut completed = false;
        loop {
            assert!(Instant::now() < deadline + Duration::from_secs(3));
            let progress = broker.poll_once();
            if progress.is_err() {
                break;
            }
            match progress.unwrap() {
                Progress::AwaitingCredential if !submitted => {
                    if !submit_fixture_password(&mut broker, &case) {
                        break;
                    }
                    submitted = true;
                }
                Progress::Reaped => {
                    completed = take_checked_result(&mut broker, &case, username, module, deadline);
                    break;
                }
                _ => {}
            }
            if case.ends_with("-blocked")
                && std::fs::read("/pam-events").unwrap().starts_with(b"AP")
            {
                saw_blocked = true;
                if case == "cancel-blocked" {
                    broker.cancel();
                    break;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        if case.ends_with("-blocked") {
            assert!(saw_blocked, "PAM stall was not actually reached");
        }
        assert_eq!(
            completed,
            matches!(
                case.as_str(),
                "normal" | "broker-threaded-poll" | "broker-repeat-entry"
            )
        );
        assert_eq!(broker.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert!(broker.take_check().is_err());
        let events = std::fs::read("/pam-events").unwrap();
        check_events(&case, &events);
        drop(held);
        println!("owned authentication case passed; no owned child left");
    }
    fn check_hardening() {
        use rustix::process::{DumpableBehavior, Resource, Rlimit};
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            DumpableBehavior::NotDumpable
        );
        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        assert_eq!(rustix::process::getrlimit(Resource::Core), zero);
        assert!(
            rustix::process::setrlimit(
                Resource::Core,
                Rlimit {
                    current: Some(1),
                    maximum: Some(1)
                }
            )
            .is_err()
        );
        assert_eq!(rustix::process::getrlimit(Resource::Core), zero);
    }
    fn refuse_threaded_entry(username: &str, module: [u8; 32], deadline: Instant) {
        let before = rustix::process::dumpable_behavior().unwrap();
        let held = IdleThread::new();
        assert!(spawn(username, module, deadline).is_err());
        drop(held);
        assert!(spawn(username, module, deadline).is_err());
        assert_eq!(rustix::process::dumpable_behavior().unwrap(), before);
        assert_no_child_or_pam();
    }
    fn refuse_expired_entry(username: &str, module: [u8; 32], deadline: Instant) {
        assert!(
            spawn(
                username,
                module,
                Instant::now().checked_sub(Duration::from_secs(1)).unwrap()
            )
            .is_err()
        );
        assert_eq!(
            rustix::process::dumpable_behavior().unwrap(),
            rustix::process::DumpableBehavior::NotDumpable
        );
        assert!(spawn(username, module, deadline).is_err());
        assert_no_child_or_pam();
    }
    fn assert_no_child_or_pam() {
        assert_eq!(std::fs::read("/pam-events").unwrap().len(), 0);
        assert_eq!(std::process::id(), 1);
        let mut children = String::new();
        File::open("/proc/self/task/1/children")
            .unwrap()
            .take(257)
            .read_to_string(&mut children)
            .unwrap();
        assert_eq!(children.trim().len(), 0);
    }
    fn refuse_tampered_submission(broker: &mut NativeAuthenticationBrokerV1) {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::Dumpable).unwrap();
        assert!(
            broker
                .submit_password(Zeroizing::new(b"public-fixture-password".to_vec()))
                .is_err()
        );
        set_dumpable_behavior(DumpableBehavior::NotDumpable).unwrap();
        assert!(broker.poll_once().is_err());
        assert!(broker.take_check().is_err());
    }
    fn submit_fixture_password(broker: &mut NativeAuthenticationBrokerV1, case: &str) -> bool {
        if case == "cancel-ready" {
            broker.cancel();
            return false;
        }
        if case == "broker-tamper-ready" {
            refuse_tampered_submission(broker);
            return false;
        }
        let bytes = if case == "wrong-password" {
            b"public-wrong-password".to_vec()
        } else {
            b"public-fixture-password".to_vec()
        };
        broker.submit_password(Zeroizing::new(bytes)).unwrap();
        if case == "repeat" {
            assert!(
                broker
                    .submit_password(Zeroizing::new(b"public-fixture-password".to_vec()))
                    .is_err()
            );
            return false;
        }
        true
    }
    fn take_checked_result(
        broker: &mut NativeAuthenticationBrokerV1,
        case: &str,
        username: &str,
        module: [u8; 32],
        deadline: Instant,
    ) -> bool {
        if case == "broker-tamper-reaped" {
            use rustix::process::{DumpableBehavior, set_dumpable_behavior};
            set_dumpable_behavior(DumpableBehavior::Dumpable).unwrap();
            assert!(broker.take_check().is_err());
            set_dumpable_behavior(DumpableBehavior::NotDumpable).unwrap();
            assert!(broker.take_check().is_err());
            return false;
        }
        let check = broker.take_check().unwrap().unwrap();
        assert!(check.matches_context(&[7; 32]));
        assert!(!check.matches_context(&[8; 32]));
        assert!(broker.take_check().is_err());
        if case == "broker-repeat-entry" {
            assert!(spawn(username, module, deadline).is_err());
        }
        true
    }
    fn broker_death() {
        use rustix::process::{Pid, PidfdFlags, Signal, WaitOptions, pidfd_open, waitpid};
        use std::process::{Child, Command, Stdio};
        // This exact private namespace init is the only adopter/reaper. It must
        // outlive the broker, so namespace-init exit cannot make the test pass.
        struct OwnedBroker(Child);
        impl Drop for OwnedBroker {
            fn drop(&mut self) {
                if self.0.try_wait().unwrap().is_some() {
                    return;
                }
                self.0.kill().unwrap();
                let end = Instant::now() + Duration::from_secs(2);
                while self.0.try_wait().unwrap().is_none() {
                    assert!(Instant::now() < end, "owned broker cleanup unconfirmed");
                    thread::sleep(Duration::from_millis(1));
                }
            }
        }
        assert_eq!(std::process::id(), 1);
        let mut broker = OwnedBroker(
            Command::new("/test")
                .arg("orphan-broker")
                .env_clear()
                .current_dir("/")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let start_limit = Instant::now() + Duration::from_secs(5);
        while !std::fs::read("/pam-events").unwrap().starts_with(b"AP") {
            assert!(broker.0.try_wait().unwrap().is_none());
            assert!(
                Instant::now() < start_limit,
                "actual blocked PAM was not reached"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let broker_pid = broker.0.id();
        let mut children = String::new();
        File::open(format!("/proc/{broker_pid}/task/{broker_pid}/children"))
            .unwrap()
            .take(257)
            .read_to_string(&mut children)
            .unwrap();
        assert!(children.len() <= 256);
        let values: Vec<_> = children.split_whitespace().collect();
        assert_eq!(values.len(), 1);
        let worker_pid = Pid::from_raw(values[0].parse().unwrap()).unwrap();
        let pin = pidfd_open(worker_pid, PidfdFlags::NONBLOCK).unwrap();
        assert!(broker.0.try_wait().unwrap().is_none());
        // Abrupt parent death bypasses its Rust Drop/explicit worker cancellation.
        broker.0.kill().unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        while broker.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < end);
            thread::sleep(Duration::from_millis(1));
        }
        loop {
            if let Some((pid, status)) = waitpid(Some(worker_pid), WaitOptions::NOHANG).unwrap() {
                assert_eq!(pid, worker_pid);
                assert_eq!(status.terminating_signal(), Some(Signal::KILL.as_raw()));
                break;
            }
            assert!(
                Instant::now() < end,
                "worker outlived killed parent during PAM"
            );
            thread::sleep(Duration::from_millis(1));
        }
        drop(pin);
        assert_eq!(std::fs::read("/pam-events").unwrap(), b"AP");
        println!("owned authentication case passed; no owned child left");
    }

    fn check_events(case: &str, events: &[u8]) {
        match case {
            "normal"
            | "account-denied"
            | "broker-threaded-poll"
            | "broker-tamper-reaped"
            | "broker-repeat-entry" => assert_eq!(events, b"APCD"),
            "wrong-password" => assert_eq!(events, b"APD"),
            "no-prompt" => assert_eq!(events, b"AD"),
            "cancel-blocked" | "deadline-blocked" => assert_eq!(events, b"AP"),
            "wrong-user" | "wrong-policy" | "cancel-ready" | "broker-tamper-ready" => {
                assert_eq!(events.len(), 0);
            }
            "repeat" => {
                assert!(
                    events.is_empty() || events == b"AP" || events == b"APD" || events == b"APCD"
                );
            }
            _ => panic!("unknown public fixture case"),
        }
    }
}
#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}
#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(1);
}
