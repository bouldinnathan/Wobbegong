//! Actual private custody plus injected lifecycle events, not desktop authentication.
use super::profile_initialization::private_root;
use std::{
    future::{Future, poll_fn},
    path::Path,
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::{
    task::LocalSet,
    time::{sleep, timeout},
};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceInitializationV1, FirstDeviceUnlockStateV1, NativeFirstDeviceSessionV1,
    NativeLifecycleControllerV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeProfileAttachmentV1, NativeProfileRegistryV1,
    NativeRepositoryConfig, ProfileSlotIntentV1, ProfileSlotV1, SecretStoreHandle,
};

const BOUND: Duration = Duration::from_secs(15);
fn end() -> Instant {
    Instant::now() + Duration::from_secs(30)
}
fn handle(id: u8) -> [u8; 32] {
    let mut bytes = [id; 32];
    let prefix = b"wobbegong-selected-unlock-v1";
    bytes[..prefix.len()].copy_from_slice(prefix);
    bytes
}
async fn released(id: u8) {
    use std::fmt::Write as _;
    let mut name = String::from("org.wobbegong.Repository.h");
    for byte in handle(id) {
        write!(name, "{byte:02x}").unwrap();
    }
    timeout(BOUND, async {
        let connection = zbus::Connection::session().await.unwrap();
        let proxy = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
        while proxy
            .name_has_owner(name.as_str().try_into().unwrap())
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("selected native handle did not retire");
}
fn config(root: &Path, id: u8) -> NativeRepositoryConfig {
    super::config(
        &root.join(format!("selected-unlock-{id}.db")),
        SecretStoreHandle::from_opaque_bytes(handle(id)).unwrap(),
    )
}
fn select(config: &NativeRepositoryConfig) -> (NativeProfileRegistryV1, NativeProfileAttachmentV1) {
    let registry = NativeProfileRegistryV1::new([
        Some((config.clone(), ProfileSlotIntentV1::OpenExisting)),
        None,
        None,
        None,
    ])
    .unwrap();
    let mut owner = registry.attach().unwrap();
    owner.select(ProfileSlotV1::One).unwrap();
    (registry, owner)
}
async fn seed(root: &Path, id: u8) -> (NativeRepositoryConfig, FirstDeviceInitializationV1) {
    let config = config(root, id);
    let mut session = NativeFirstDeviceSessionV1::locked();
    let receipt = session.create(config.clone()).await.unwrap();
    session.lock();
    drop(session);
    released(id).await;
    (config, receipt)
}
async fn active(observer: &NativeLifecycleObserverV1) {
    observer.observe(NativeLifecycleObservationV1::Active);
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
}
async fn same(controller: &NativeLifecycleControllerV1, receipt: &FirstDeviceInitializationV1) {
    let manifest = controller.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
}
async fn independent(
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

#[tokio::test(flavor = "current_thread")]
async fn selected_roles_restore_lock_and_reopen_without_identity_replacement() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let id = 1;
            let (config, receipt) = seed(&root, id).await;
            let (_registry, mut owner) = select(&config);
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            for event in [
                NativeLifecycleObservationV1::SessionLocked,
                NativeLifecycleObservationV1::SessionInactive,
                NativeLifecycleObservationV1::Idle,
                NativeLifecycleObservationV1::Suspending,
                NativeLifecycleObservationV1::Resumed,
                NativeLifecycleObservationV1::Unknown,
            ] {
                active(&observer).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                controller.unlock_selected(&owner, end()).await.unwrap();
                same(&controller, &receipt).await;
                observer.observe(event);
                released(id).await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                assert!(controller.manifest().await.is_err());
            }
            active(&observer).await;
            controller.unlock_selected(&owner, end()).await.unwrap();
            observer.observe(NativeLifecycleObservationV1::SessionLocked);
            observer.observe(NativeLifecycleObservationV1::Active);
            released(id).await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            controller.unlock_selected(&owner, end()).await.unwrap();
            same(&controller, &receipt).await;
            controller.shutdown().await;
            released(id).await;
            owner.deselect().unwrap();
            independent(config, &receipt, id).await;
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn selected_idle_expiry_retires_custody_without_polling_renewal() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let id = 2;
            let (config, receipt) = seed(&root, id).await;
            let (_registry, mut owner) = select(&config);
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_millis(750)).unwrap();
            active(&observer).await;
            controller.unlock_selected(&owner, end()).await.unwrap();
            same(&controller, &receipt).await;
            timeout(BOUND, async {
                loop {
                    observer.observe(NativeLifecycleObservationV1::Active);
                    if controller.manifest().await.is_err() {
                        break;
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .unwrap();
            released(id).await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            controller.unlock_selected(&owner, end()).await.unwrap();
            same(&controller, &receipt).await;
            controller.shutdown().await;
            released(id).await;
            owner.deselect().unwrap();
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn selected_owner_or_registry_loss_refuses_private_roles_and_preserves_identity() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for id in [3, 4] {
                let (config, receipt) = seed(&root, id).await;
                let (mut registry, mut owner) = select(&config);
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
                active(&observer).await;
                controller.unlock_selected(&owner, end()).await.unwrap();
                same(&controller, &receipt).await;
                if id == 3 {
                    owner.close();
                } else {
                    registry.close();
                }
                assert!(controller.manifest().await.is_err());
                assert_ne!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
                assert!(controller.unlock_selected(&owner, end()).await.is_err());
                controller.shutdown().await;
                released(id).await;
                independent(config, &receipt, id).await;
            }
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn selected_empty_custodied_store_never_generates_missing_endpoint_identity() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let id = 5;
            let config = config(&root, id);
            let store = LinuxEncryptedRepository::create_custodied(config.clone())
                .await
                .unwrap();
            let original = store.anchor();
            drop(store);
            released(id).await;
            let (_registry, owner) = select(&config);
            let (controller, observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            active(&observer).await;
            assert!(controller.unlock_selected(&owner, end()).await.is_err());
            assert_ne!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            assert!(controller.manifest().await.is_err());
            controller.shutdown().await;
            released(id).await;
            let store = LinuxEncryptedRepository::open(config.clone())
                .await
                .unwrap();
            assert_eq!(store.anchor(), original);
            drop(store);
            released(id).await;
            let mut independent = NativeFirstDeviceSessionV1::locked();
            assert!(independent.unlock(config).await.is_err());
            drop(independent);
            released(id).await;
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_selected_success_is_refused_after_actual_owner_loss_or_original_expiry() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    for id in [6, 7] {
        let (config, _receipt) = seed(&root, id).await;
        let (_registry, mut owner) = select(&config);
        let (controller, observer) =
            NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
        local.run_until(active(&observer)).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut opening = Box::pin(controller.unlock_selected(&owner, deadline));
        assert!(
            poll_fn(|cx| Poll::Ready(opening.as_mut().poll(cx)))
                .await
                .is_pending()
        );
        local
            .run_until(timeout(BOUND, async {
                while controller.state() != FirstDeviceUnlockStateV1::Unlocked {
                    sleep(Duration::from_millis(5)).await;
                }
            }))
            .await
            .unwrap();
        assert!(Instant::now() < deadline);
        // Native work and publication completed; deliberately do not consume the
        // buffered success until its exact owner or original deadline is lost.
        if id == 6 {
            owner.close();
        } else {
            tokio::time::sleep_until(deadline.into()).await;
        }
        assert!(matches!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
        drop(opening);
        local.run_until(controller.shutdown()).await;
        released(id).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn controller_drop_before_start_after_enqueue_and_after_restore_never_keeps_custody() {
    let Some(root) = private_root() else { return };
    let local = LocalSet::new();
    for id in [8, 9, 10] {
        let (config, receipt) = seed(&root, id).await;
        let (_registry, mut owner) = select(&config);
        let (controller, observer) =
            NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
        local.run_until(active(&observer)).await;
        let mut opening = Box::pin(controller.unlock_selected(&owner, end()));
        if id != 8 {
            assert!(
                poll_fn(|cx| Poll::Ready(opening.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
        }
        if id == 10 {
            local
                .run_until(timeout(BOUND, async {
                    while controller.state() != FirstDeviceUnlockStateV1::Unlocked {
                        sleep(Duration::from_millis(5)).await;
                    }
                    same(&controller, &receipt).await;
                }))
                .await
                .unwrap();
        }
        // The future neither borrows nor retains its actual native controller.
        // It must refuse immediately on its next poll, even with an undriven
        // owner task and an already-buffered successful repository restoration.
        drop(controller);
        assert!(matches!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(_))
        ));
        drop(opening);
        // Real queue/task and native handle cleanup, not a drop-as-erasure claim.
        local.run_until(released(id)).await;
        owner.deselect().unwrap();
        independent(config, &receipt, id).await;
    }
}
