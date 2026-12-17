//! Real repository ownership with injected lifecycle observations. These tests
//! are part of the fixed private custody runner, not desktop/login1 acceptance.

use std::path::Path;
use std::time::Duration;

use tokio::task::LocalSet;
use tokio::time::{sleep, timeout};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceError, FirstDeviceInitializationV1, FirstDeviceUnlockStateV1,
    NativeFirstDeviceError, NativeFirstDeviceSessionV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeRepositoryConfig, SecretStoreHandle,
};

const BOUND: Duration = Duration::from_secs(15);
const IDLE: Duration = Duration::from_mins(5);

fn redacted<T, E>(result: Result<T, E>, action: &'static str) -> T {
    result.unwrap_or_else(|_| panic!("{action}"))
}

fn configuration(root: &Path, id: u8) -> NativeRepositoryConfig {
    super::config(
        &root.join(format!("lifecycle-native-{id}.db")),
        SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
    )
}

fn fixture_root() -> Option<std::path::PathBuf> {
    let root = super::harness_root()?;
    (std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        == Some(std::ffi::OsStr::new("1")))
    .then_some(root)
}

// Never block the current-thread executor with a synchronous gdbus process:
// the owner must keep running to drop its native repository and bus connection.
async fn released(id: u8) {
    timeout(BOUND, async {
        let connection = redacted(zbus::Connection::session().await, "private bus unavailable");
        let proxy = redacted(
            zbus::fdo::DBusProxy::new(&connection).await,
            "private bus proxy unavailable",
        );
        let name = format!(
            "org.wobbegong.Repository.h{}",
            format!("{id:02x}").repeat(32)
        );
        loop {
            if !redacted(
                proxy
                    .name_has_owner(name.as_str().try_into().unwrap())
                    .await,
                "private ownership observation failed",
            ) {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("native custody release timed out");
}

async fn active(observer: &NativeLifecycleObserverV1) {
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    tokio::task::yield_now().await;
}

async fn same_identity(
    controller: &NativeLifecycleControllerV1,
    receipt: &FirstDeviceInitializationV1,
) {
    let manifest = controller.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
}

async fn locked_manifest(controller: &NativeLifecycleControllerV1) {
    assert!(matches!(
        controller.manifest().await,
        Err(NativeLifecycleErrorV1::Session(
            NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
        ))
    ));
}

async fn independent_unlock(
    config: NativeRepositoryConfig,
    receipt: &FirstDeviceInitializationV1,
    id: u8,
) {
    let mut session = NativeFirstDeviceSessionV1::locked();
    session.unlock(config).await.unwrap();
    let manifest = session.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
    session.lock();
    released(id).await;
}

async fn fixture_mode(mode: &str) {
    timeout(BOUND, async {
        let connection = redacted(zbus::Connection::session().await, "private bus unavailable");
        let proxy = redacted(
            zbus::Proxy::new(
                &connection,
                "org.freedesktop.secrets",
                "/org/freedesktop/secrets",
                "org.wobbegong.TestSecretService",
            )
            .await,
            "private fixture proxy unavailable",
        );
        let result: Result<(), _> = proxy.call("SetMode", &(mode,)).await;
        assert!(result.is_ok(), "private fixture control failed");
    })
    .await
    .expect("private fixture control timed out");
}

// The fixture is process-global and the fixed runner serializes these tests.
// Best-effort panic/cancellation cleanup prevents one failed case leaving later
// cases in a paused mode. Normal success uses the checked async reset.
struct FixtureReset(bool);

impl FixtureReset {
    async fn enter(mode: &str) -> Self {
        let guard = Self(true);
        fixture_mode(mode).await;
        guard
    }

    async fn restore(&mut self) {
        fixture_mode("normal").await;
        self.0 = false;
    }
}

impl Drop for FixtureReset {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::process::Command::new("gdbus")
                .args([
                    "call",
                    "--session",
                    "--timeout",
                    "2",
                    "--dest",
                    "org.freedesktop.secrets",
                    "--object-path",
                    "/org/freedesktop/secrets",
                    "--method",
                    "org.wobbegong.TestSecretService.SetMode",
                    "normal",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

async fn pending_write() {
    timeout(BOUND, async {
        let connection = redacted(zbus::Connection::session().await, "private bus unavailable");
        let proxy = redacted(
            zbus::Proxy::new(
                &connection,
                "org.freedesktop.secrets",
                "/org/freedesktop/secrets",
                "org.wobbegong.TestSecretService",
            )
            .await,
            "private fixture proxy unavailable",
        );
        loop {
            let pending: u32 = redacted(
                proxy.call("PendingWrites", &()).await,
                "private write observation failed",
            );
            if pending > 0 {
                assert_eq!(pending, 1);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("native initialization did not reach paused write");
}

#[tokio::test(flavor = "current_thread")]
async fn native_observations_release_custody_and_never_auto_unlock() {
    let Some(root) = super::harness_root() else {
        return;
    };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let id = 181;
            let config = configuration(&root, id);
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
            active(&observer).await;
            let receipt = controller.create(config.clone()).await.unwrap();
            same_identity(&controller, &receipt).await;
            for observation in [
                NativeLifecycleObservationV1::SessionLocked,
                NativeLifecycleObservationV1::SessionInactive,
                NativeLifecycleObservationV1::Idle,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Unknown,
            ] {
                observer.observe(observation);
                assert!(matches!(
                    controller.manifest().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                released(id).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                independent_unlock(config.clone(), &receipt, id).await;
                active(&observer).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                locked_manifest(&controller).await;
                controller.unlock(config.clone()).await.unwrap();
                same_identity(&controller, &receipt).await;
            }
            // Even a lock immediately followed by Active must revoke old authority.
            observer.observe(NativeLifecycleObservationV1::SessionLocked);
            observer.observe(NativeLifecycleObservationV1::Active);
            released(id).await;
            locked_manifest(&controller).await;
            controller.unlock(config.clone()).await.unwrap();
            observer.lock();
            released(id).await;
            locked_manifest(&controller).await;
            controller.unlock(config.clone()).await.unwrap();
            same_identity(&controller, &receipt).await;
            // Acknowledged manual lock is distinct from the conservative state
            // projection. The external bus-name release is checked separately;
            // the native acknowledgement alone does not prove service cleanup.
            for _ in 0..2 {
                timeout(BOUND, controller.lock()).await.unwrap().unwrap();
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                released(id).await;
                locked_manifest(&controller).await;
                independent_unlock(config.clone(), &receipt, id).await;
                controller.unlock(config.clone()).await.unwrap();
                same_identity(&controller, &receipt).await;
            }
            controller.shutdown().await;
            released(id).await;
            independent_unlock(config, &receipt, id).await;
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_idle_expiry_releases_custody_and_background_polling_does_not_extend_it() {
    let Some(root) = super::harness_root() else {
        return;
    };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let id = 182;
            let config = configuration(&root, id);
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
            active(&observer).await;
            let receipt = controller.create(config.clone()).await.unwrap();
            sleep(Duration::from_secs(4)).await;
            controller.user_activity().await.unwrap();
            // Past the original idle deadline, before the renewed one.
            sleep(Duration::from_secs(7)).await;
            same_identity(&controller, &receipt).await;
            timeout(BOUND, async {
                loop {
                    observer.observe(NativeLifecycleObservationV1::Active);
                    if controller.manifest().await.is_err() {
                        break;
                    }
                    sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .expect("background observations renewed native idle deadline");
            released(id).await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(matches!(
                controller.user_activity().await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            active(&observer).await;
            locked_manifest(&controller).await;
            controller.unlock(config.clone()).await.unwrap();
            same_identity(&controller, &receipt).await;
            controller.shutdown().await;
            released(id).await;
            independent_unlock(config, &receipt, id).await;
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_source_loss_and_observer_drop_release_custody_permanently() {
    let Some(root) = super::harness_root() else {
        return;
    };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for id in [183, 184] {
                let config = configuration(&root, id);
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
                active(&observer).await;
                let receipt = controller.create(config.clone()).await.unwrap();
                if id == 183 {
                    observer.observe(NativeLifecycleObservationV1::SourceLost);
                    active(&observer).await;
                } else {
                    drop(observer);
                }
                released(id).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unavailable);
                assert!(controller.unlock(config.clone()).await.is_err());
                assert!(controller.manifest().await.is_err());
                controller.shutdown().await;
                independent_unlock(config, &receipt, id).await;
            }
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_shutdown_and_controller_drop_release_without_deleting_identity() {
    let Some(root) = super::harness_root() else {
        return;
    };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for id in [185, 186] {
                let config = configuration(&root, id);
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
                active(&observer).await;
                let receipt = controller.create(config.clone()).await.unwrap();
                if id == 185 {
                    controller.shutdown().await;
                } else {
                    drop(controller);
                }
                // The observer is deliberately retained: it cannot keep custody alive.
                released(id).await;
                independent_unlock(config, &receipt, id).await;
                drop(observer);
            }
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn fixture_custody_failures_clear_controller_authority_without_identity_replacement() {
    let Some(root) = fixture_root() else { return };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for (id, mode) in [
                (187, "locked"),
                (188, "unavailable"),
                (189, "missing"),
                (190, "duplicate"),
                (191, "corrupt-read"),
            ] {
                let config = configuration(&root, id);
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
                active(&observer).await;
                let receipt = controller.create(config.clone()).await.unwrap();
                let mut reset = FixtureReset::enter(mode).await;
                let result = controller.manifest().await;
                reset.restore().await;
                assert!(matches!(result, Err(NativeLifecycleErrorV1::Session(_))));
                released(id).await;
                assert_eq!(
                    controller.state(),
                    if id < 189 {
                        FirstDeviceUnlockStateV1::Locked
                    } else {
                        FirstDeviceUnlockStateV1::Fenced
                    }
                );
                if id >= 189 {
                    active(&observer).await;
                    assert!(controller.unlock(config.clone()).await.is_err());
                    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Fenced);
                } else {
                    controller.unlock(config.clone()).await.unwrap();
                    same_identity(&controller, &receipt).await;
                }
                controller.shutdown().await;
                released(id).await;
                independent_unlock(config, &receipt, id).await;
            }
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn fixture_interrupted_initialization_discards_queued_work_and_requires_explicit_continuation()
 {
    let Some(root) = fixture_root() else { return };
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        for id in [192, 193, 194] {
            let config = configuration(&root, id);
            drop(LinuxEncryptedRepository::create_custodied(config.clone()).await.unwrap());
            released(id).await;
            let (controller, observer) = NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
            active(&observer).await;
            let mut reset = FixtureReset::enter("pause-write").await;
            let mut initializing = Box::pin(controller.resume_initialization(config.clone()));
            tokio::select! {
                result = &mut initializing => panic!("native initialization missed paused write: {:?}", result.err()),
                () = pending_write() => {},
            }
            let mut queued = Box::pin(controller.unlock(config.clone()));
            tokio::select! {
                biased;
                _ = &mut queued => panic!("queued native unlock ran while initialization was paused"),
                () = tokio::task::yield_now() => {},
            }
            assert!(matches!(controller.user_activity().await, Err(NativeLifecycleErrorV1::Busy)));
            if id == 192 {
                // Coalesced revoke/active cannot authorize either old request.
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
                assert!(matches!(initializing.await, Err(NativeLifecycleErrorV1::Interrupted)));
            } else if id == 193 {
                drop(initializing);
            } else {
                // A controlled Tokio clock exercises the real pending native
                // operation without altering the system clock or OS settings.
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(31)).await;
                tokio::time::resume();
                assert!(matches!(initializing.await, Err(NativeLifecycleErrorV1::Interrupted)));
            }
            assert!(matches!(queued.await, Err(NativeLifecycleErrorV1::Interrupted)));
            released(id).await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            reset.restore().await; // An error reply is not durable evidence of no effect.
            controller.shutdown().await;
            let failure = LinuxEncryptedRepository::open(config.clone()).await.err().unwrap();
            assert_eq!(failure.code(), wobbegong_secure_repository_linux::ErrorKind::AmbiguousCommit.code());
            released(id).await;
            let (continuation, observation) = NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
            active(&observation).await;
            assert!(continuation.unlock(config.clone()).await.is_err());
            released(id).await;
            continuation.shutdown().await;
            let (continuation, observation) = NativeLifecycleControllerV1::start_in(&local, IDLE).unwrap();
            active(&observation).await;
            assert!(continuation.resume_initialization(config.clone()).await.is_err());
            continuation.shutdown().await;
            released(id).await;
        }
    })).await;
}
