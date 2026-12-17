use super::*;

#[test]
fn cli_requires_exact_explicit_operation_without_path_overrides() {
    let args = |values: &[&str]| values.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(parse(&args(&["--help"])), Ok(Action::Help));
    assert_eq!(parse(&args(&["serve"])), Ok(Action::Serve));
    assert_eq!(
        parse(&args(&["provision", "1001"])),
        Ok(Action::Provision(1001))
    );
    for values in [
        &[][..],
        &["serve", "--help"],
        &["provision"],
        &["provision", "0"],
        &["provision", "01001"],
        &["provision", "+1001"],
        &["provision", "65534"],
        &["provision", "4294967295"],
        &["provision", "4294967296"],
        &["provision", " 1001"],
        &["provision", "1001", "extra"],
        &["serve", "/tmp/alternate"],
        &["--socket", "override"],
    ] {
        assert_eq!(parse(&args(values)), Err(()));
    }
}

#[test]
fn fixed_paths_are_separate_and_do_not_include_a_user_selector() {
    assert_eq!(runtime::RUNTIME, [c"run", c"wobbegong-attempts-v1"]);
    assert_eq!(runtime::STORAGE, [c"var", c"lib", c"wobbegong-attempts-v1"]);
    assert_eq!(runtime::SOCKET, c"attempt.sock");
}

#[cfg(feature = "native-linux-authentication-attempt-client-evidence")]
mod native {
    use nix::unistd::{getgid, getuid};
    use rustix::{
        fd::AsFd,
        fs as rfs,
        net::{self, AddressFamily, SocketAddrUnix, SocketFlags, SocketType, sockopt},
        process::{Pid, Signal, kill_process},
    };
    use std::{
        fs::{self, File, Permissions},
        io::Read,
        os::unix::{fs::PermissionsExt, process::CommandExt},
        path::Path,
        process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio},
        time::{Duration, Instant},
    };
    use wobbegong_secure_endpoint::integration_evidence::NativeAuthenticationAttemptServiceV1;

    const BIN: &str = "/app/service";
    const SOCKET: &str = "/run/wobbegong-attempts-v1/attempt.sock";
    const STATE: &str = "/var/lib/wobbegong-attempts-v1";
    const HELPER: &str = "tests::native::helper_unprivileged_client";
    const SCOPE: [u8; 32] = [0x5b; 32];
    const REFUSAL: &[u8] = b"authentication attempt service unavailable\n";

    struct OwnedChild {
        child: Child,
        stdout: ChildStdout,
        stderr: ChildStderr,
        out: Vec<u8>,
        err: Vec<u8>,
        eof: [bool; 2],
    }
    impl OwnedChild {
        fn spawn(command: &mut Command) -> Self {
            fn nonblocking(fd: &impl AsFd) {
                let flags = rfs::fcntl_getfl(fd).unwrap();
                rfs::fcntl_setfl(fd, flags | rfs::OFlags::NONBLOCK).unwrap();
            }
            let mut child = command
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            let stdout = child.stdout.take().unwrap();
            let stderr = child.stderr.take().unwrap();
            nonblocking(&stdout);
            nonblocking(&stderr);
            Self {
                child,
                stdout,
                stderr,
                out: Vec::new(),
                err: Vec::new(),
                eof: [false; 2],
            }
        }
        fn capture(&mut self) {
            fn read(reader: &mut impl Read, output: &mut Vec<u8>, eof: &mut bool) {
                let mut bytes = [0; 4096];
                match reader.read(&mut bytes) {
                    Ok(0) => *eof = true,
                    Ok(count) => {
                        assert!(output.len() + count <= 16 * 1024, "bounded fixture output");
                        output.extend_from_slice(&bytes[..count]);
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                        ) => {}
                    Err(error) => panic!("fixture capture refused: {:?}", error.kind()),
                }
            }
            read(&mut self.stdout, &mut self.out, &mut self.eof[0]);
            read(&mut self.stderr, &mut self.err, &mut self.eof[1]);
        }
        fn wait(&mut self) -> ExitStatus {
            let end = Instant::now() + Duration::from_secs(9);
            loop {
                self.capture();
                if let Some(status) = self.child.try_wait().unwrap()
                    && self.eof == [true; 2]
                {
                    return status;
                }
                assert!(Instant::now() < end, "owned child deadline");
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        fn service_result(&mut self, success: bool) {
            assert_eq!(self.wait().success(), success, "actual service result");
            assert!(self.out.is_empty(), "service emits no account information");
            assert_eq!(self.err, if success { &[][..] } else { REFUSAL });
        }
        fn client_result(&mut self) {
            assert!(self.wait().success(), "actual client result");
            assert_eq!(self.err.len(), 0);
            let text = std::str::from_utf8(&self.out).unwrap();
            assert!(text.starts_with(&format!("\nrunning 1 test\ntest {HELPER} ... ")));
            assert!(text.contains("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "));
            assert_eq!(text.matches("actual-client-observed\n").count(), 1);
            assert_eq!(text.matches("test result:").count(), 1);
        }
        fn signal(&mut self) {
            assert!(self.child.try_wait().unwrap().is_none());
            kill_process(
                Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap(),
                Signal::TERM,
            )
            .unwrap();
        }
    }
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }
    fn service(args: &[&str]) -> OwnedChild {
        OwnedChild::spawn(Command::new(BIN).args(args).env_clear())
    }
    fn start() -> OwnedChild {
        let mut child = service(&["serve"]);
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            assert!(
                child.child.try_wait().unwrap().is_none(),
                "service exited before readiness"
            );
            assert!(Instant::now() < end, "service socket readiness");
            let probe = net::socket_with(
                AddressFamily::UNIX,
                SocketType::SEQPACKET,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .unwrap();
            match net::connect(&probe, &SocketAddrUnix::new(SOCKET).unwrap()) {
                Ok(()) => break,
                Err(rustix::io::Errno::NOENT | rustix::io::Errno::CONNREFUSED) => (),
                Err(error) => panic!("service listener readiness refused: {error:?}"),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        child
    }
    fn client(uid: u32, gid: u32, mode: &str) -> OwnedChild {
        OwnedChild::spawn(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    HELPER,
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env_clear()
                .env("WBG_SERVICE_FIXTURE_MODE", mode)
                .uid(uid)
                .gid(gid),
        )
    }
    fn bytes(uid: u32) -> Vec<u8> {
        fs::read(format!("{STATE}/account-{uid}.v1")).unwrap()
    }
    fn provision(uid: u32, success: bool) {
        service(&["provision", &uid.to_string()]).service_result(success);
    }
    fn ready_hold(child: &mut OwnedChild) {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            child.capture();
            if child
                .out
                .windows(17)
                .any(|value| value == b"held-peer-opened\n")
            {
                return;
            }
            assert!(
                child.child.try_wait().unwrap().is_none(),
                "held client exited before actual root offer"
            );
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    fn restart_and_refusals(uid: u32, gid: u32) {
        let initial = bytes(uid);
        let mut server = start();
        for name in ["/", "/run", "/run/wobbegong-attempts-v1"] {
            assert_ne!(
                fs::metadata(name).unwrap().permissions().mode() & 0o001,
                0,
                "fixture public traversal"
            );
        }
        assert_eq!(
            fs::metadata(SOCKET).unwrap().permissions().mode() & 0o777,
            0o666
        );
        service(&["serve"]).service_result(false); // Exclusive live directory lease.
        let mut held = client(1, gid, "held");
        ready_hold(&mut held);
        client(uid, gid, "charged").client_result(); // Other UID not starved.
        let charged = bytes(uid);
        assert_ne!(initial, charged);
        client(uid, gid, "refused").client_result(); // Actual persisted cooldown.
        client(2, gid, "refused").client_result(); // No auto-provisioning.
        assert!(!Path::new(&format!("{STATE}/account-2.v1")).exists());
        server.signal();
        server.service_result(true);
        held.client_result();
        assert!(!Path::new(SOCKET).exists());
        let mut restarted = start();
        client(uid, gid, "refused").client_result();
        assert_eq!(bytes(uid), charged);
        client(1, gid, "malformed").client_result();
        // Let an actual held request expire; its slot must retire, not renew.
        let mut expiring = client(1, gid, "held");
        ready_hold(&mut expiring);
        client(1, gid, "refused").client_result(); // Same-UID active cap.
        expiring.client_result();
        client(1, gid, "charged").client_result();
        restarted.signal();
        restarted.service_result(true);
        assert_eq!(bytes(uid), charged);
        assert!(!Path::new(SOCKET).exists());
    }
    fn replacements_are_preserved() {
        let mut server = start();
        fs::rename(SOCKET, "/run/wobbegong-attempts-v1/retained.sock").unwrap();
        fs::write(SOCKET, b"owned-substitution-evidence\n").unwrap();
        server.service_result(false);
        assert_eq!(fs::read(SOCKET).unwrap(), b"owned-substitution-evidence\n");
        assert!(Path::new("/run/wobbegong-attempts-v1/retained.sock").exists());
        service(&["serve"]).service_result(false); // Does not erase stale names.
        fs::remove_file(SOCKET).unwrap(); // Exact fresh synthetic files only.
        fs::remove_file("/run/wobbegong-attempts-v1/retained.sock").unwrap();
        let mut server = start();
        fs::set_permissions(STATE, Permissions::from_mode(0o777)).unwrap();
        server.service_result(false);
        assert!(!Path::new(SOCKET).exists());
        fs::set_permissions(STATE, Permissions::from_mode(0o700)).unwrap();
    }
    fn unsafe_paths_refuse() {
        const RUN: &str = "/run/wobbegong-attempts-v1";
        fs::set_permissions(RUN, Permissions::from_mode(0o777)).unwrap();
        service(&["serve"]).service_result(false);
        assert!(!Path::new(SOCKET).exists());
        fs::set_permissions(RUN, Permissions::from_mode(0o755)).unwrap();
        fs::rename(RUN, "/run/retained-owned-runtime").unwrap();
        std::os::unix::fs::symlink("retained-owned-runtime", RUN).unwrap();
        service(&["serve"]).service_result(false);
        fs::remove_file(RUN).unwrap();
        fs::rename("/run/retained-owned-runtime", RUN).unwrap();
    }
    fn bounded_capacity_and_crash(gid: u32, uid: u32) {
        let mut server = start();
        let ids: Vec<_> = (3..20)
            .filter(|candidate| *candidate != uid)
            .take(9)
            .collect();
        let mut held = Vec::new();
        for candidate in &ids[..8] {
            let mut child = client(*candidate, gid, "held");
            ready_hold(&mut child);
            held.push(child);
        }
        client(ids[8], gid, "refused").client_result();
        server.signal();
        server.service_result(true);
        for child in &mut held {
            child.client_result();
        }
        let before = bytes(uid);
        let mut server = start();
        server.child.kill().unwrap();
        assert!(!server.wait().success());
        assert!(server.out.is_empty() && server.err.is_empty());
        assert!(Path::new(SOCKET).exists());
        service(&["serve"]).service_result(false);
        assert!(Path::new(SOCKET).exists());
        assert_eq!(bytes(uid), before);
        fs::remove_file(SOCKET).unwrap(); // Only this exact killed fixture's socket.
        let mut server = start();
        client(uid, gid, "refused").client_result();
        server.signal();
        server.service_result(true);
        assert_eq!(bytes(uid), before);
    }
    fn inherited_descriptor_refuses() {
        let file = File::open(STATE).unwrap();
        let flags = rustix::io::fcntl_getfd(&file).unwrap();
        rustix::io::fcntl_setfd(&file, flags & !rustix::io::FdFlags::CLOEXEC).unwrap();
        let mut child = service(&["serve"]);
        rustix::io::fcntl_setfd(&file, flags).unwrap();
        child.service_result(false);
        assert!(!Path::new(SOCKET).exists());
    }
    #[test]
    #[ignore = "checked source-only private root and separately built normal service required"]
    fn native_owned_service_matrix() {
        assert_eq!(std::process::id(), 1);
        assert!(getuid().is_root());
        assert_eq!(
            fs::read("/owned-attempt-service-fixture").unwrap(),
            b"owned-source-only-v1\n"
        );
        assert!(!Path::new("/etc/shadow").exists());
        let uid: u32 = std::env::var("WBG_SERVICE_FIXTURE_UID")
            .unwrap()
            .parse()
            .unwrap();
        let gid: u32 = std::env::var("WBG_SERVICE_FIXTURE_GID")
            .unwrap()
            .parse()
            .unwrap();
        assert!(uid > 2 && gid > 2 && uid != 65534 && gid != 65534);
        for kind in ["uid", "gid"] {
            let map = fs::read_to_string(format!("/proc/self/{kind}_map")).unwrap();
            let rows: Vec<Vec<u32>> = map
                .lines()
                .map(|line| {
                    line.split_whitespace()
                        .map(|v| v.parse().unwrap())
                        .collect()
                })
                .collect();
            assert!((2..=3).contains(&rows.len()));
            assert!(
                rows.iter()
                    .all(|row| row.len() == 3 && row[1] > 0 && row[2] > 0)
            );
        }
        let mut help = service(&["--help"]);
        assert!(help.wait().success());
        assert_eq!(help.err.len(), 0);
        assert!(
            help.out
                .starts_with(b"Usage: wobbegong-native-attempt-service")
        );
        service(&["serve", "/alternate"]).service_result(false);
        assert_eq!(fs::read_dir(STATE).unwrap().count(), 0);
        provision(uid, true);
        provision(1, true);
        let initial = bytes(uid);
        provision(uid, false);
        assert_eq!(bytes(uid), initial);
        restart_and_refusals(uid, gid);
        replacements_are_preserved();
        unsafe_paths_refuse();
        bounded_capacity_and_crash(gid, uid);
        inherited_descriptor_refuses();
        assert!(!Path::new(SOCKET).exists());
        println!("owned standalone attempt service matrix passed; exact children reaped");
    }
    fn raw_client(held: bool) {
        let socket = net::socket_with(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&socket, true).unwrap();
        net::connect(&socket, &SocketAddrUnix::new(SOCKET).unwrap()).unwrap();
        if !held {
            net::send(
                &socket,
                b"malformed-public-fixture",
                net::SendFlags::NOSIGNAL,
            )
            .unwrap();
        }
        let end = Instant::now() + Duration::from_secs(7);
        let mut bytes = [0; 16 * 1024];
        let mut observed_offer = false;
        loop {
            match net::recv(&socket, &mut bytes, net::RecvFlags::DONTWAIT) {
                Ok((0, _)) | Err(rustix::io::Errno::CONNRESET) => {
                    assert!(
                        !held || observed_offer,
                        "held peer reached actual root offer"
                    );
                    return;
                }
                Ok(_) => {
                    if held && !observed_offer {
                        observed_offer = true;
                        println!("held-peer-opened");
                    }
                }
                Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => (),
                Err(error) => panic!("raw fixture receive refused: {error:?}"),
            }
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    #[test]
    #[ignore = "exact nonroot fixture subprocess only"]
    fn helper_unprivileged_client() {
        assert!(!getuid().is_root() && getgid().as_raw() != 0);
        assert_eq!(
            fs::read("/owned-attempt-service-fixture").unwrap(),
            b"owned-source-only-v1\n"
        );
        let mode = std::env::var("WBG_SERVICE_FIXTURE_MODE").unwrap();
        if mode == "held" || mode == "malformed" {
            raw_client(mode == "held");
        } else {
            assert!(matches!(mode.as_str(), "charged" | "refused"));
            let service = NativeAuthenticationAttemptServiceV1::from_directory(
                File::open("/run/wobbegong-attempts-v1").unwrap(),
                "attempt.sock",
            )
            .unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            let Ok(mut client) = service.begin_debit(SCOPE, end) else {
                assert_eq!(mode, "refused");
                println!("actual-client-observed");
                return;
            };
            loop {
                match client.poll_debit() {
                    Ok(Some(debit)) => {
                        assert_eq!(mode, "charged");
                        debit.consume_matching(&SCOPE, getuid().as_raw()).unwrap();
                        assert!(client.poll_debit().is_err());
                        break;
                    }
                    Err(_) => {
                        assert_eq!(mode, "refused");
                        break;
                    }
                    Ok(None) => (),
                }
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        println!("actual-client-observed");
    }
}
