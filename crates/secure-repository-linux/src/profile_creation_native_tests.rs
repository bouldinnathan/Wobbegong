//! Actual SQLCipher/encrypted Secret Service calls only inside the private runner.
use super::super::NativeProfileRegistryV1;
use super::*;
use crate::{LinuxEncryptedRepository, SecretStoreHandle};
use std::{fs, future::poll_fn, task::Poll};
use wobbegong_secure_repository::RepositoryProfile;

fn registry(config: &NativeRepositoryConfig) -> NativeProfileRegistryV1 {
    NativeProfileRegistryV1::test_isolated([
        Some((config.clone(), ProfileSlotIntentV1::CreateNew)),
        None,
        None,
        None,
    ])
    .unwrap()
}

#[tokio::test]
async fn live_owned_creation_returns_same_owner_and_authenticated_empty_custody_when_requested() {
    let Some(root) = crate::platform::profile_creation_test_root() else {
        return;
    };
    let path = root.join("registry-created.db");
    let config = NativeRepositoryConfig::new(
        &path,
        SecretStoreHandle::generate().unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let registry = registry(&config);
    let attachment = registry.attach().unwrap();
    let watch = attachment.observe_lifetime().unwrap();
    let mut returned = attachment
        .create_repository(ProfileSlotV1::One, Instant::now() + CREATION_LIMIT)
        .await
        .unwrap();
    assert!(watch.observes_owner(&returned).unwrap());
    assert_eq!(returned.selection(), Ok(None));
    assert_eq!(
        returned.select(ProfileSlotV1::One).unwrap().intent(),
        ProfileSlotIntentV1::ResumeInitialization
    );
    // No delayed release/retry barrier: success must already retire its exact
    // native writer and cooperative bus reservation before returning ownership.
    let mut repository = LinuxEncryptedRepository::open(config).await.unwrap();
    assert_eq!(repository.anchor().generation().get(), 1);
    repository
        .with_endpoint_wrapping_keys(repository.anchor(), |_, keys| {
            assert!(keys.iter().all(|key| key.iter().any(|byte| *byte != 0)));
            assert!(keys[0] != keys[1] && keys[0] != keys[2] && keys[1] != keys[2]);
        })
        .await
        .unwrap();
    assert!(fs::metadata(&path).unwrap().len() > 0);
    assert!(!registry.is_closed());
}

#[tokio::test]
async fn live_cancel_after_native_file_binding_retains_uncertain_state_when_requested() {
    let Some(root) = crate::platform::profile_creation_test_root() else {
        return;
    };
    let path = root.join("registry-cancelled.db");
    let config = NativeRepositoryConfig::new(
        &path,
        SecretStoreHandle::generate().unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let registry = registry(&config);
    let (creation, config) = Creation::begin(
        registry.attach().unwrap(),
        ProfileSlotV1::One,
        Instant::now() + CREATION_LIMIT,
    )
    .unwrap();
    let mut work = Box::pin(Backend::create_profile(config, &creation.witness));
    let completed = poll_fn(|cx| {
        let result = work.as_mut().poll(cx);
        let bound = creation
            .witness
            .shared
            .state
            .borrow()
            .as_ref()
            .is_some_and(|state| creation.witness.phase(state) == Ok(Phase::FileBound));
        if bound {
            Poll::Ready(result)
        } else {
            assert!(
                result.is_pending(),
                "native creation failed before owned binding"
            );
            Poll::Pending
        }
    })
    .await;
    // Polling stops at the actual binding, whether the remaining native work
    // happened to complete in that poll or still awaited a service response.
    drop(completed);
    drop(work);
    drop(creation);
    assert!(registry.is_closed());
    assert!(fs::metadata(&path).unwrap().len() > 0);
    assert!(registry.attach().is_err());
    // No retry, deletion, inferred OpenExisting or successful initialization.
}

#[tokio::test]
async fn live_registry_revocation_during_native_startup_refuses_when_requested() {
    let Some(root) = crate::platform::profile_creation_test_root() else {
        return;
    };
    let path = root.join("registry-revoked.db");
    let config = NativeRepositoryConfig::new(
        &path,
        SecretStoreHandle::generate().unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let mut registry = registry(&config);
    let mut work = Box::pin(
        registry
            .attach()
            .unwrap()
            .create_repository(ProfileSlotV1::One, Instant::now() + CREATION_LIMIT),
    );
    let first = poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await;
    assert!(
        first.is_pending(),
        "native startup did not yield before revocation"
    );
    registry.close();
    assert!(work.await.is_err());
    assert!(registry.is_closed());
    assert!(!path.exists());
}
