//! Test-binary-only private bus. No system/session bus address from the environment
//! is used, no keyring is opened, and the fixture never suspends the OS.
use super::*;
use std::fmt::Write as _;
use std::fs::{DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};

const FIXTURE_PATH: &str = "/org/freedesktop/login1/session/fixture";

struct PrivateBus {
    root: PathBuf,
    child: Option<Child>,
}
impl Drop for PrivateBus {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
impl PrivateBus {
    async fn start() -> Self {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).unwrap();
        let suffix = random
            .iter()
            .fold(String::with_capacity(32), |mut text, byte| {
                write!(text, "{byte:02x}").unwrap();
                text
            });
        let root = PathBuf::from(format!("/tmp/wobbegong-logind-fixture-{suffix}"));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let mut bus = Self { root, child: None };
        let config = format!(
            "<busconfig><type>session</type><listen>{}</listen><auth>EXTERNAL</auth><policy context=\"default\"><allow own=\"*\"/><allow send_destination=\"*\"/><allow receive_sender=\"*\"/></policy></busconfig>",
            bus.address()
        );
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(bus.root.join("bus.conf"))
            .unwrap();
        file.write_all(config.as_bytes()).unwrap();
        drop(file);
        bus.child = Some(
            Command::new("dbus-daemon")
                .arg("--nofork")
                .arg("--nopidfile")
                .arg(format!(
                    "--config-file={}",
                    bus.root.join("bus.conf").display()
                ))
                .env_clear()
                .current_dir(&bus.root)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("private fixture daemon starts"),
        );
        for _ in 0..100 {
            if bus.root.join("bus").exists() {
                return bus;
            }
            assert!(
                bus.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "private fixture daemon failed; no ambient fallback"
            );
            sleep(Duration::from_millis(10)).await;
        }
        panic!("private fixture bus did not become ready");
    }
    fn address(&self) -> String {
        format!("unix:path={}/bus", self.root.display())
    }
    async fn connect(&self) -> Connection {
        zbus::connection::Builder::address(self.address().as_str())
            .max_queued(std::num::NonZeroUsize::new(QUEUE_CAPACITY).unwrap())
            .method_timeout(CALL_LIMIT)
            .build()
            .await
            .expect("connect only to owned fixture bus")
    }
}

struct Fixture {
    uid: AtomicU32,
    #[cfg(feature = "native-linux-core-unlock-context-evidence")]
    account_case: AtomicU32,
    incarnation_stamp: AtomicU64,
    leader: AtomicU32,
    client_pid: AtomicU32,
    client_lookups: AtomicU32,
    owner_lookups: AtomicU32,
    pause_owner_lookup: AtomicBool,
    pause_client_lookup: AtomicBool,
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    pause_client_after_second_inhibitor: AtomicBool,
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    client_after_second_inhibitor_held: AtomicBool,
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    pipes_active_owner: AtomicU32,
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    pipes_last_owner: AtomicU32,
    moved_client: AtomicBool,
    remote: AtomicBool,
    locked: AtomicBool,
    sleeping: AtomicBool,
    lock_during_lookup: AtomicBool,
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    lookup_locks_emitted: AtomicU32,
    moved: AtomicBool,
    refuse_inhibit: AtomicBool,
    require_prior_inhibitors_released: AtomicBool,
    pipes: Mutex<Vec<UnixStream>>,
}
impl Fixture {
    fn new(uid: u32) -> Self {
        Self {
            uid: AtomicU32::new(uid),
            #[cfg(feature = "native-linux-core-unlock-context-evidence")]
            account_case: AtomicU32::new(0),
            incarnation_stamp: AtomicU64::new(42),
            leader: AtomicU32::new(123),
            client_pid: AtomicU32::new(0),
            client_lookups: AtomicU32::new(0),
            owner_lookups: AtomicU32::new(0),
            pause_owner_lookup: AtomicBool::new(false),
            pause_client_lookup: AtomicBool::new(false),
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            pause_client_after_second_inhibitor: AtomicBool::new(false),
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            client_after_second_inhibitor_held: AtomicBool::new(false),
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            pipes_active_owner: AtomicU32::new(0),
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            pipes_last_owner: AtomicU32::new(0),
            moved_client: AtomicBool::new(false),
            remote: AtomicBool::new(false),
            locked: AtomicBool::new(false),
            sleeping: AtomicBool::new(false),
            lock_during_lookup: AtomicBool::new(false),
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            lookup_locks_emitted: AtomicU32::new(0),
            moved: AtomicBool::new(false),
            refuse_inhibit: AtomicBool::new(false),
            require_prior_inhibitors_released: AtomicBool::new(false),
            pipes: Mutex::new(Vec::new()),
        }
    }
    fn count(&self) -> usize {
        let pipes = self.pipes.lock().unwrap();
        #[cfg(feature = "native-linux-core-profile-attachment-tests")]
        {
            self.pipes_active_owner.store(1, Ordering::SeqCst);
            self.pipes_last_owner.store(1, Ordering::SeqCst);
        }
        let count = pipes.len();
        #[cfg(feature = "native-linux-core-profile-attachment-tests")]
        self.pipes_active_owner.store(0, Ordering::SeqCst);
        count
    }
    // Private RPC rendezvous, not a membership result. The old monitor/source
    // has retired before the second inhibitor; PID0 startup snapshots bypass
    // this cut. Never retain the pipes mutex while the RPC is held.
    #[cfg(feature = "native-linux-core-profile-attachment-tests")]
    async fn wait_for_second_client_lookup(&self, pid: u32) {
        if self
            .pause_client_after_second_inhibitor
            .load(Ordering::SeqCst)
            && pid != 0
            && pid == self.client_pid.load(Ordering::SeqCst)
            && self.count() == 2
        {
            self.client_after_second_inhibitor_held
                .store(true, Ordering::SeqCst);
            while self
                .pause_client_after_second_inhibitor
                .load(Ordering::SeqCst)
            {
                sleep(Duration::from_millis(25)).await;
            }
        }
    }
    fn released(&self, index: usize) -> bool {
        let mut pipes = self.pipes.lock().unwrap();
        if index >= pipes.len() {
            return false;
        }
        matches!(pipes[index].read(&mut [0_u8; 1]), Ok(0))
    }
}
struct ManagerFixture(Arc<Fixture>);
#[zbus::interface(name = "org.freedesktop.login1.Manager")]
#[allow(clippy::unused_self)] // D-Bus properties require an instance.
impl ManagerFixture {
    #[zbus(name = "GetSessionByPID")]
    async fn get_session_by_pid(
        &self,
        pid: u32,
        #[zbus(connection)] connection: &Connection,
    ) -> zbus::fdo::Result<OwnedObjectPath> {
        if pid != 0 && pid != self.0.client_pid.load(Ordering::SeqCst) {
            return Err(zbus::fdo::Error::InvalidArgs(
                "caller credentials required".into(),
            ));
        }
        if pid != 0 {
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            self.0.wait_for_second_client_lookup(pid).await;
            self.0.client_lookups.fetch_add(1, Ordering::SeqCst);
            while self.0.pause_client_lookup.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(25)).await;
            }
        } else {
            self.0.owner_lookups.fetch_add(1, Ordering::SeqCst);
            while self.0.pause_owner_lookup.load(Ordering::SeqCst) {
                sleep(Duration::from_millis(25)).await;
            }
        }
        if self.0.lock_during_lookup.swap(false, Ordering::SeqCst) {
            connection
                .emit_signal(None::<&str>, FIXTURE_PATH, SESSION, "Lock", &())
                .await?;
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            self.0.lookup_locks_emitted.fetch_add(1, Ordering::SeqCst);
        }
        let moved = if pid == 0 {
            self.0.moved.load(Ordering::SeqCst)
        } else {
            self.0.moved_client.load(Ordering::SeqCst)
        };
        Ok(if moved {
            "/org/freedesktop/login1/session/other"
        } else {
            FIXTURE_PATH
        }
        .try_into()
        .unwrap())
    }
    #[zbus(property)]
    fn preparing_for_sleep(&self) -> bool {
        self.0.sleeping.load(Ordering::SeqCst)
    }
    #[zbus(property)]
    fn inhibit_delay_max_u_sec(&self) -> u64 {
        5_000_000
    }
    fn inhibit(&self, what: &str, who: &str, why: &str, mode: &str) -> zbus::fdo::Result<OwnedFd> {
        if what != "sleep"
            || who != "Wobbegong"
            || why != "Drop endpoint custody before sleep"
            || mode != "delay"
            || self.0.refuse_inhibit.load(Ordering::SeqCst)
        {
            return Err(zbus::fdo::Error::AccessDenied(
                "fixture inhibitor refused".into(),
            ));
        }
        let (held, peer) = UnixStream::pair()
            .map_err(|_| zbus::fdo::Error::Failed("fixture pipe failed".into()))?;
        peer.set_nonblocking(true).unwrap();
        let mut pipes = self.0.pipes.lock().unwrap();
        #[cfg(feature = "native-linux-core-profile-attachment-tests")]
        {
            self.0.pipes_active_owner.store(2, Ordering::SeqCst);
            self.0.pipes_last_owner.store(2, Ordering::SeqCst);
        }
        if self
            .0
            .require_prior_inhibitors_released
            .load(Ordering::SeqCst)
            && pipes
                .iter_mut()
                .any(|prior| !matches!(prior.read(&mut [0_u8; 1]), Ok(0)))
        {
            #[cfg(feature = "native-linux-core-profile-attachment-tests")]
            self.0.pipes_active_owner.store(0, Ordering::SeqCst);
            return Err(zbus::fdo::Error::AccessDenied(
                "prior fixture inhibitor retained".into(),
            ));
        }
        pipes.push(peer);
        #[cfg(feature = "native-linux-core-profile-attachment-tests")]
        self.0.pipes_active_owner.store(0, Ordering::SeqCst);
        Ok(std::os::fd::OwnedFd::from(held).into())
    }
}
struct SessionFixture(Arc<Fixture>);
#[zbus::interface(name = "org.freedesktop.login1.Session")]
#[allow(clippy::unused_self)] // D-Bus properties require an instance.
impl SessionFixture {
    #[zbus(property)]
    fn id(&self) -> &'static str {
        "fixture"
    }
    #[zbus(property)]
    fn name(&self) -> &'static str {
        #[cfg(feature = "native-linux-core-unlock-context-evidence")]
        {
            match self.0.account_case.load(Ordering::SeqCst) {
                0 => "fixture",
                1 => "other",
                _ => "",
            }
        }
        #[cfg(not(feature = "native-linux-core-unlock-context-evidence"))]
        "fixture"
    }
    #[zbus(property)]
    fn timestamp_monotonic(&self) -> u64 {
        self.0.incarnation_stamp.load(Ordering::SeqCst)
    }
    #[zbus(property)]
    fn leader(&self) -> u32 {
        self.0.leader.load(Ordering::SeqCst)
    }
    #[zbus(property)]
    fn scope(&self) -> &'static str {
        "session-7.scope"
    }
    #[zbus(property)]
    fn seat(&self) -> (&'static str, OwnedObjectPath) {
        (
            "seat0",
            "/org/freedesktop/login1/seat/seat0".try_into().unwrap(),
        )
    }
    #[zbus(property, name = "VTNr")]
    fn vt_nr(&self) -> u32 {
        1
    }
    #[zbus(property)]
    fn user(&self) -> (u32, OwnedObjectPath) {
        (
            self.0.uid.load(Ordering::SeqCst),
            "/org/freedesktop/login1/user/fixture".try_into().unwrap(),
        )
    }
    #[zbus(property)]
    fn remote(&self) -> bool {
        self.0.remote.load(Ordering::SeqCst)
    }
    #[zbus(property, name = "Type")]
    fn kind(&self) -> &'static str {
        "wayland"
    }
    #[zbus(property)]
    fn class(&self) -> &'static str {
        "user"
    }
    #[zbus(property)]
    fn active(&self) -> bool {
        true
    }
    #[zbus(property)]
    fn state(&self) -> &'static str {
        "active"
    }
    #[zbus(property)]
    fn locked_hint(&self) -> bool {
        self.0.locked.load(Ordering::SeqCst)
    }
    #[zbus(property)]
    fn idle_hint(&self) -> bool {
        false
    }
}

async fn service(bus: &PrivateBus) -> (Connection, Arc<Fixture>, u32) {
    let connection = bus.connect().await;
    let uid = bus_user(&connection, connection.unique_name().unwrap().as_str())
        .await
        .unwrap();
    let data = Arc::new(Fixture::new(uid));
    connection
        .object_server()
        .at(MANAGER_PATH, ManagerFixture(data.clone()))
        .await
        .unwrap();
    connection
        .object_server()
        .at(FIXTURE_PATH, SessionFixture(data.clone()))
        .await
        .unwrap();
    connection.request_name(SERVICE).await.unwrap();
    (connection, data, uid)
}

async fn wait_until(condition: impl FnMut() -> bool) {
    wait_until_labeled(condition, "bounded fixture condition").await;
}

// Static test phase only; never include native identifiers or fixture values.
async fn wait_until_labeled(mut condition: impl FnMut() -> bool, phase: &'static str) {
    timeout(Duration::from_secs(5), async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(phase);
}

// A driver can record completion and exit while the polling waiter sleeps.
// Preserve that actual result and recheck the sticky witness after select has
// dropped the waiter. The caller must not poll a completed driver again.
#[cfg(feature = "native-linux-core-profile-attachment-tests")]
async fn wait_for_detach_completion_or_exit<F: std::future::Future>(
    drive: std::pin::Pin<&mut F>,
    mut completed: impl FnMut() -> bool,
) -> Option<F::Output> {
    let result = tokio::select! {
        biased;
        () = wait_until_labeled(&mut completed, "detach-normal-completed") => return None,
        result = drive => result,
    };
    assert!(completed(), "driver ended before detach completion");
    Some(result)
}

#[cfg(feature = "native-linux-core-profile-attachment-tests")]
mod detach_fixture_tests {
    use super::*;
    use std::future::{pending, poll_fn};
    use std::task::Poll;

    #[derive(Debug, PartialEq, Eq)]
    enum PipeMutexProbe {
        Available,
        Contended { active: u32, last: u32 },
        Poisoned { last: u32 },
    }

    async fn pipe_mutex_probe(source: &Fixture, timeout: Duration) -> PipeMutexProbe {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match source.pipes.try_lock() {
                Ok(guard) => {
                    drop(guard);
                    return PipeMutexProbe::Available;
                }
                Err(std::sync::TryLockError::Poisoned(guard)) => {
                    drop(guard.into_inner());
                    return PipeMutexProbe::Poisoned {
                        last: source.pipes_last_owner.load(Ordering::SeqCst),
                    };
                }
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return PipeMutexProbe::Contended {
                    active: source.pipes_active_owner.load(Ordering::SeqCst),
                    last: source.pipes_last_owner.load(Ordering::SeqCst),
                };
            }
            tokio::time::sleep(Duration::from_millis(1).min(deadline - now)).await;
        }
    }

    fn source_with_inhibitors(count: usize) -> (Fixture, Vec<UnixStream>) {
        let source = Fixture::new(1000);
        source.client_pid.store(42, Ordering::SeqCst);
        let mut held = Vec::new();
        for _ in 0..count {
            let (owner, peer) = UnixStream::pair().unwrap_or_else(|error| {
                let category = match error.raw_os_error() {
                    Some(23) => "system-file-table-limit",
                    Some(24) => "descriptor-limit",
                    _ => "other",
                };
                panic!("native fixture inhibitor socket pair failed; category={category}");
            });
            source.pipes.lock().unwrap().push(peer);
            held.push(owner);
        }
        (source, held)
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn second_lookup_cut_requires_armed_exact_client_and_second_inhibitor() {
        for (armed, count, pid) in [
            (false, 2, 42),
            (true, 0, 42),
            (true, 1, 42),
            (true, 3, 42),
            (true, 2, 0),
            (true, 2, 41),
        ] {
            let (source, _held) = source_with_inhibitors(count);
            source
                .pause_client_after_second_inhibitor
                .store(armed, Ordering::SeqCst);
            let started = tokio::time::Instant::now();
            timeout(
                Duration::from_millis(1),
                source.wait_for_second_client_lookup(pid),
            )
            .await
            .unwrap();
            assert!(
                !source
                    .client_after_second_inhibitor_held
                    .load(Ordering::SeqCst)
            );
            assert_eq!(started.elapsed(), Duration::ZERO);
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn second_lookup_cut_holds_real_lookup_until_explicit_release() {
        let (source, _held) = source_with_inhibitors(2);
        source
            .pause_client_after_second_inhibitor
            .store(true, Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        let mut lookup = Box::pin(source.wait_for_second_client_lookup(42));
        assert!(
            !source
                .client_after_second_inhibitor_held
                .load(Ordering::SeqCst)
        );
        poll_fn(|cx| {
            assert!(lookup.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert!(
            source
                .client_after_second_inhibitor_held
                .load(Ordering::SeqCst)
        );
        let mutex_probe = pipe_mutex_probe(&source, Duration::from_millis(250)).await;
        assert!(
            mutex_probe == PipeMutexProbe::Available,
            "RPC retained inhibitor mutex; probe={mutex_probe:?}"
        );
        source
            .pause_client_after_second_inhibitor
            .store(false, Ordering::SeqCst);
        lookup.await;
        assert_eq!(started.elapsed(), Duration::from_millis(25));
        assert!(
            source
                .client_after_second_inhibitor_held
                .load(Ordering::SeqCst)
        );
        source.wait_for_second_client_lookup(42).await;
        assert_eq!(started.elapsed(), Duration::from_millis(25));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn actual_second_lookup_rpc_releases_pipe_mutex_before_pause() {
        let bus = PrivateBus::start().await;
        let (_service, source, _) = service(&bus).await;
        source.client_pid.store(42, Ordering::SeqCst);
        let mut held = Vec::new();
        for _ in 0..2 {
            let (owner, peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            source.pipes.lock().unwrap().push(peer);
            held.push(owner);
        }
        source
            .pause_client_after_second_inhibitor
            .store(true, Ordering::SeqCst);
        let client = bus.connect().await;
        let proxy = zbus::Proxy::new(&client, SERVICE, MANAGER_PATH, MANAGER)
            .await
            .unwrap();
        let call = proxy.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(42_u32,));
        tokio::pin!(call);
        tokio::select! {
            result = &mut call => panic!("second lookup returned before release: {result:?}"),
            () = wait_until_labeled(
                || source.client_after_second_inhibitor_held.load(Ordering::SeqCst),
                "actual-second-client-lookup-paused",
            ) => (),
        }
        assert_eq!(
            pipe_mutex_probe(&source, Duration::from_millis(250)).await,
            PipeMutexProbe::Available,
            "the paused actual D-Bus lookup retained the inhibitor mutex"
        );
        source
            .pause_client_after_second_inhibitor
            .store(false, Ordering::SeqCst);
        let path = timeout(Duration::from_secs(1), &mut call)
            .await
            .expect("actual second lookup completes after release")
            .unwrap();
        assert_eq!(path.as_str(), FIXTURE_PATH);
        assert_eq!(source.client_lookups.load(Ordering::SeqCst), 1);
        drop(held);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pipe_mutex_probe_waits_for_transient_contention_and_rejects_retained_lock() {
        let source = Arc::new(Fixture::new(1000));
        let contender_source = Arc::clone(&source);
        let (locked, confirmed) = std::sync::mpsc::channel();
        let contender = std::thread::spawn(move || {
            let guard = contender_source.pipes.lock().unwrap();
            contender_source
                .pipes_active_owner
                .store(3, Ordering::SeqCst);
            contender_source.pipes_last_owner.store(3, Ordering::SeqCst);
            locked.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(10));
            contender_source
                .pipes_active_owner
                .store(0, Ordering::SeqCst);
            drop(guard);
        });
        confirmed.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(
            pipe_mutex_probe(&source, Duration::from_millis(250)).await
                == PipeMutexProbe::Available,
            "probe rejected a short competing fixture operation"
        );
        contender.join().unwrap();

        let retained_source = Arc::clone(&source);
        let (retained_locked, retained_confirmed) = std::sync::mpsc::channel();
        let (release_retained, retained_release) = std::sync::mpsc::channel();
        let retained = std::thread::spawn(move || {
            let guard = retained_source.pipes.lock().unwrap();
            retained_source
                .pipes_active_owner
                .store(3, Ordering::SeqCst);
            retained_source.pipes_last_owner.store(3, Ordering::SeqCst);
            retained_locked.send(()).unwrap();
            retained_release
                .recv_timeout(Duration::from_secs(1))
                .unwrap();
            retained_source
                .pipes_active_owner
                .store(0, Ordering::SeqCst);
            drop(guard);
        });
        retained_confirmed
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert_eq!(
            pipe_mutex_probe(&source, Duration::from_millis(25)).await,
            PipeMutexProbe::Contended { active: 3, last: 3 },
            "probe accepted a mutex retained for its full observation window"
        );
        release_retained.send(()).unwrap();
        retained.join().unwrap();

        let poisoned = Arc::new(Fixture::new(1000));
        let poisoned_source = Arc::clone(&poisoned);
        let panic_owner = std::thread::spawn(move || {
            let _guard = poisoned_source.pipes.lock().unwrap();
            poisoned_source
                .pipes_active_owner
                .store(3, Ordering::SeqCst);
            poisoned_source.pipes_last_owner.store(3, Ordering::SeqCst);
            panic!("deliberate fixture mutex poison control");
        });
        assert!(panic_owner.join().is_err());
        assert_eq!(
            pipe_mutex_probe(&poisoned, Duration::from_millis(25)).await,
            PipeMutexProbe::Poisoned { last: 3 },
            "probe conflated mutex poisoning with active lock ownership"
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn preexisting_completion_does_not_poll_driver() {
        let mut drive = Box::pin(poll_fn(|_| -> Poll<()> {
            panic!("unexpected driver poll")
        }));
        assert_eq!(
            wait_for_detach_completion_or_exit(drive.as_mut(), || true).await,
            None
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn simultaneous_driver_exit_retains_success_and_error_exactly_once() {
        for actual in [Ok(7), Err(13)] {
            let completed = AtomicBool::new(false);
            let polls = AtomicU32::new(0);
            let mut drive = Box::pin(poll_fn(|_| {
                assert_eq!(polls.fetch_add(1, Ordering::SeqCst), 0);
                completed.store(true, Ordering::SeqCst);
                Poll::Ready(actual)
            }));
            assert_eq!(
                wait_for_detach_completion_or_exit(drive.as_mut(), || completed
                    .load(Ordering::SeqCst))
                .await,
                Some(actual)
            );
            assert_eq!(polls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    #[should_panic(expected = "driver ended before detach completion")]
    async fn driver_exit_cannot_substitute_for_completion() {
        let mut drive = Box::pin(std::future::ready(Ok::<(), ()>(())));
        let _ = wait_for_detach_completion_or_exit(drive.as_mut(), || false).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn completion_wait_keeps_original_poll_interval() {
        let started = tokio::time::Instant::now();
        let mut checks = 0;
        let mut drive = Box::pin(pending::<()>());
        let result = wait_for_detach_completion_or_exit(drive.as_mut(), || {
            checks += 1;
            checks == 2
        })
        .await;
        assert_eq!(result, None);
        assert_eq!(checks, 2);
        assert_eq!(started.elapsed(), Duration::from_millis(10));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn completion_wait_keeps_original_deadline() {
        let started = tokio::time::Instant::now();
        let result = tokio::spawn(async {
            let mut drive = Box::pin(pending::<()>());
            wait_for_detach_completion_or_exit(drive.as_mut(), || false).await
        })
        .await;
        let panic = result.unwrap_err().into_panic();
        assert_eq!(
            panic.downcast_ref::<String>().map(String::as_str),
            Some("detach-normal-completed: Elapsed(())")
        );
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn labeled_fixture_wait_accepts_immediate_condition_without_delay() {
    let started = tokio::time::Instant::now();
    wait_until_labeled(|| true, "fixed wait test phase").await;
    assert_eq!(started.elapsed(), Duration::ZERO);
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn labeled_fixture_wait_keeps_original_poll_interval() {
    let started = tokio::time::Instant::now();
    let mut polls = 0;
    wait_until_labeled(
        || {
            polls += 1;
            polls == 3
        },
        "fixed wait test phase",
    )
    .await;
    assert_eq!(polls, 3);
    assert_eq!(started.elapsed(), Duration::from_millis(20));
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn labeled_fixture_wait_keeps_deadline_and_fixed_failure_label() {
    let started = tokio::time::Instant::now();
    let result = tokio::spawn(wait_until_labeled(|| false, "fixed wait test phase")).await;
    let panic = result.unwrap_err().into_panic();
    assert_eq!(
        panic.downcast_ref::<String>().map(String::as_str),
        Some("fixed wait test phase: Elapsed(())")
    );
    assert_eq!(started.elapsed(), Duration::from_secs(5));
}

fn start_fixture(
    local: &LocalSet,
    connection: Connection,
    expected_uid: u32,
) -> (
    NativeLifecycleControllerV1,
    NativeLogindGuardV1,
    oneshot::Receiver<Result<(), NativeLogindErrorV1>>,
) {
    let (controller, observer) =
        NativeLifecycleControllerV1::start_in(local, Duration::from_secs(10)).unwrap();
    start_bound_fixture(
        local,
        connection,
        expected_uid,
        controller,
        observer,
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        None,
    )
}

// Test-only composition of the exact selected owner and its own observer. Never
// available to downstream callers or used by the fixed-system constructor.
pub(in super::super) fn start_bound_fixture(
    local: &LocalSet,
    connection: Connection,
    expected_uid: u32,
    controller: NativeLifecycleControllerV1,
    observer: NativeLifecycleObserverV1,
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")] profile: Option<
        std::rc::Rc<super::super::profiles::Binding>,
    >,
) -> (
    NativeLifecycleControllerV1,
    NativeLogindGuardV1,
    oneshot::Receiver<Result<(), NativeLogindErrorV1>>,
) {
    let status = controller.status.clone();
    let (stop, stopped) = oneshot::channel();
    let (ready, started) = oneshot::channel();
    let (client, queries) = mpsc::channel(1);
    let source = observer.clone();
    let source = async move {
        adapter(
            connection,
            expected_uid,
            &source,
            status,
            stopped,
            ready,
            queries,
        )
        .await
    };
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    let source = super::super::profiles::RetainedSourceTask::new(source, profile);
    let task = local.spawn_local(source);
    let guard = NativeLogindGuardV1 {
        observer,
        stop: Some(stop),
        task: Some(task),
        client,
        #[cfg(feature = "native-linux-client-session-evidence")]
        status: controller.status.clone(),
        #[cfg(feature = "native-linux-client-session-evidence")]
        owner: controller.requests.downgrade(),
    };
    (controller, guard, started)
}

fn opted_in() -> bool {
    std::env::var_os("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST").is_some_and(|v| v == "1")
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_sleep_releases_and_resume_reacquires_before_active_without_unlock() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (service, data, uid) = service(&bus).await;
            let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut views = controller.subscribe_state().unwrap();
            let initial = views.next().await.unwrap();
            assert_eq!(initial.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(initial.sequence(), 1);
            assert!(!initial.is_terminal());
            assert_eq!(controller.observations.borrow().value, Observed::Active);
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(data.count(), 1);
            assert!(!data.released(0));
            data.sleeping.store(true, Ordering::SeqCst);
            service
                .emit_signal(
                    None::<&str>,
                    MANAGER_PATH,
                    MANAGER,
                    "PrepareForSleep",
                    &(true,),
                )
                .await
                .unwrap();
            wait_until(|| data.released(0)).await;
            assert_eq!(controller.observations.borrow().value, Observed::Suspending);
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            let suspending = timeout(Duration::from_secs(2), views.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(suspending.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(suspending.sequence() > initial.sequence());
            assert!(!suspending.is_terminal());
            data.sleeping.store(false, Ordering::SeqCst);
            service
                .emit_signal(
                    None::<&str>,
                    MANAGER_PATH,
                    MANAGER,
                    "PrepareForSleep",
                    &(false,),
                )
                .await
                .unwrap();
            wait_until(|| {
                data.count() == 2 && controller.observations.borrow().value == Observed::Active
            })
            .await;
            assert!(!data.released(1));
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            let resumed = timeout(Duration::from_secs(2), views.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(resumed.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(resumed.sequence() > suspending.sequence());
            assert!(!resumed.is_terminal());
            guard.shutdown().await.unwrap();
            wait_until(|| data.released(1)).await;
            let terminal = timeout(Duration::from_secs(2), views.next())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
            assert!(terminal.sequence() > resumed.sequence());
            assert!(terminal.is_terminal());
            assert!(views.next().await.is_none());
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_rejects_remote_wrong_uid_and_inhibitor_refusal() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            for mode in 0..3 {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                if mode == 0 {
                    data.remote.store(true, Ordering::SeqCst);
                }
                if mode == 2 {
                    data.refuse_inhibit.store(true, Ordering::SeqCst);
                }
                let (controller, guard, started) = start_fixture(
                    &local,
                    bus.connect().await,
                    if mode == 1 { uid ^ 1 } else { uid },
                );
                assert_eq!(
                    started.await.unwrap(),
                    Err(match mode {
                        0 => NativeLogindErrorV1::UnsupportedSession,
                        1 => NativeLogindErrorV1::SourceUnavailable,
                        _ => NativeLogindErrorV1::InhibitorAccessDenied,
                    })
                );
                assert_eq!(data.count(), 0);
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert!(guard.shutdown().await.is_err());
                controller.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_interleaved_lock_and_owner_or_session_loss_never_restore_authority() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            for mode in 0..2 {
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                data.lock_during_lookup.store(true, Ordering::SeqCst);
                wait_until(|| controller.observations.borrow().value == Observed::SessionLocked)
                    .await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                // Stale false LockedHint must not undo the observed Lock request.
                sleep(Duration::from_millis(1100)).await;
                assert_eq!(
                    controller.observations.borrow().value,
                    Observed::SessionLocked
                );
                if mode == 0 {
                    service.release_name(SERVICE).await.unwrap();
                } else {
                    data.moved.store(true, Ordering::SeqCst);
                }
                wait_until(|| controller.state() == FirstDeviceUnlockStateV1::Unavailable).await;
                assert!(guard.shutdown().await.is_err());
                assert!(data.released(0));
                controller.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_same_owner_path_id_incarnation_changes_revoke_before_shutdown() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            for change_stamp in [true, false] {
                let bus = PrivateBus::start().await;
                let (service, data, uid) = service(&bus).await;
                let owner = bus_owner(&service).await.unwrap();
                let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                assert_eq!(controller.observations.borrow().value, Observed::Active);
                assert_eq!(data.count(), 1);
                assert!(!data.released(0));

                if change_stamp {
                    data.incarnation_stamp.store(43, Ordering::SeqCst);
                } else {
                    data.leader.store(124, Ordering::SeqCst);
                }
                wait_until(|| controller.observations.borrow().value == Observed::SourceLost).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                wait_until(|| data.released(0)).await;
                assert_eq!(bus_owner(&service).await.unwrap(), owner);
                assert!(!data.moved.load(Ordering::SeqCst));
                assert_eq!(data.uid.load(Ordering::SeqCst), uid);
                assert_eq!(SessionFixture(data.clone()).id(), "fixture");
                assert_eq!(
                    session_path(&service, owner.as_str())
                        .await
                        .unwrap()
                        .as_str(),
                    FIXTURE_PATH
                );
                assert_eq!(
                    controller.status.borrow().state,
                    FirstDeviceUnlockStateV1::Locked
                );
                assert!(controller.status.borrow().idle_deadline.is_none());

                assert!(guard.shutdown().await.is_err());
                controller.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn quiescence_requires_current_owner_acknowledgement_and_drops_fixture_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let (controller, observer) =
                super::super::tests::seeded(&local, Duration::from_secs(10));
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            observer.observe(Observed::Suspending);
            quiesce(&observer, &mut controller.status.clone(), MAX_CLEANUP)
                .await
                .unwrap();
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(
                controller.status.borrow().revision,
                observer.sender.borrow().revision
            );
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn stale_locked_projection_is_not_a_cleanup_acknowledgement() {
    let local = LocalSet::new();
    let (_controller, observer) =
        NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
    let (_sender, mut status) = watch::channel(Status {
        revision: 0,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Locked,
        idle_deadline: None,
    });
    assert_eq!(
        quiesce(&observer, &mut status, MAX_CLEANUP).await,
        Err(NativeLogindErrorV1::CleanupUnconfirmed)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_guard_or_controller_drop_revokes_and_releases_owned_inhibitor() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            for mode in 0..2 {
                let bus = PrivateBus::start().await;
                let root = bus.root.clone();
                let (service, data, uid) = service(&bus).await;
                let (controller, guard, started) = start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut views = controller.subscribe_state().unwrap();
                assert!(!views.next().await.unwrap().is_terminal());
                if mode == 0 {
                    drop(guard);
                    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                    wait_until(|| data.released(0)).await;
                    controller.shutdown().await;
                } else {
                    drop(controller);
                    wait_until(|| data.released(0)).await;
                    assert!(guard.shutdown().await.is_err());
                }
                let terminal = timeout(Duration::from_secs(2), views.next())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert!(terminal.is_terminal());
                assert!(views.next().await.is_none());
                drop(service);
                drop(bus);
                assert!(!root.exists(), "owned fixture directory cleaned");
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn private_fd_is_held_until_matching_cleanup_ack_or_bounded_failure() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local.run_until(async {
        for acknowledge in [true, false] {
            let (controller, observer) = NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
            observer.observe(Observed::Suspending);
            let (sender, mut status) = watch::channel(Status { revision: 0, epoch: 0, state: FirstDeviceUnlockStateV1::Locked, idle_deadline: None });
            let (held, mut peer) = UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let mut lease = InhibitorLease { observer: observer.clone(), fd: Some(std::os::fd::OwnedFd::from(held).into()) };
            let release = local.spawn_local(async move { lease.release_after_quiescence(&mut status, MAX_CLEANUP).await });
            tokio::task::yield_now().await;
            assert!(matches!(peer.read(&mut [0_u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
            sender.send_replace(Status { revision: 0, epoch: 0, state: FirstDeviceUnlockStateV1::Locked, idle_deadline: None });
            tokio::task::yield_now().await;
            assert!(matches!(peer.read(&mut [0_u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
            if acknowledge {
                sender.send_replace(Status { revision: observer.sender.borrow().revision, epoch: 0, state: FirstDeviceUnlockStateV1::Locked, idle_deadline: None });
                assert_eq!(release.await.unwrap(), Ok(()));
            } else {
                tokio::time::advance(MAX_CLEANUP).await;
                assert_eq!(release.await.unwrap(), Err(NativeLogindErrorV1::CleanupUnconfirmed));
                assert_eq!(observer.sender.borrow().value, Observed::SourceLost);
            }
            assert_eq!(peer.read(&mut [0_u8; 1]).unwrap(), 0);
            controller.shutdown().await;
        }
    }).await;
}

#[cfg(feature = "native-linux-client-session-tests")]
#[path = "client_fixture_tests.rs"]
mod client_tests;

#[cfg(feature = "native-linux-client-launcher-evidence")]
#[path = "startup_fixture_tests.rs"]
mod retained_startup_tests;

#[cfg(feature = "native-linux-client-attachment-tests")]
#[path = "attachment_fixture_tests.rs"]
pub(super) mod attachment_tests;

#[cfg(feature = "native-linux-profile-lifecycle-evidence")]
#[path = "profile_fixture_tests.rs"]
mod profile_tests;

#[cfg(feature = "native-linux-core-profile-evidence")]
#[path = "core_profile_fixture_tests.rs"]
mod core_profile_tests;

#[cfg(feature = "native-linux-core-unlock-context-tests")]
#[path = "unlock_context_fixture_tests.rs"]
pub(super) mod unlock_context_tests;

#[cfg(feature = "native-linux-core-attempt-composition-tests")]
#[path = "attempt_composition_fixture_tests.rs"]
mod attempt_composition_tests;

#[cfg(all(
    feature = "native-linux-authentication-host-tests",
    feature = "native-linux-core-unlock-context-tests",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "credential_host_fixture_tests.rs"]
mod credential_host_tests;

#[cfg(all(
    feature = "native-linux-core-attempt-composition-tests",
    feature = "native-linux-authentication-host-tests",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
#[path = "abandonment_fixture_source.rs"]
pub(in super::super) mod abandonment_source;
