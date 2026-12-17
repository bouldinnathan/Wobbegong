//! A database copy is not authority to recreate an unlocked identity.
use super::*;

#[tokio::test]
async fn copied_database_refuses_unlock_and_preserves_original_identity() {
    let Some(root) = harness_root() else { return };
    let original = path(&root, "copy-restore-original.db");
    let copied = path(&root, "copy-restore-relocated.db");
    assert!(!original.exists() && !copied.exists());
    let handle_bytes = [61; 32];
    let handle = SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap();
    let original_config = config(&original, handle);
    let mut source = NativeFirstDeviceSessionV1::locked();
    let receipt = source.create(original_config.clone()).await.unwrap();
    source.lock();
    wait_for_handle_release(handle_bytes).await;
    let committed = std::fs::read(&original).unwrap();
    assert_ne!(committed.len(), 0);
    std::fs::copy(&original, &copied).unwrap();
    assert_eq!(std::fs::read(&copied).unwrap(), committed);

    let copied_config = config(
        &copied,
        SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap(),
    );
    let mut refused = NativeFirstDeviceSessionV1::locked();
    assert!(refused.unlock(copied_config).await.is_err());
    assert_eq!(refused.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_eq!(std::fs::read(&copied).unwrap(), committed);
    assert_eq!(std::fs::read(&original).unwrap(), committed);
    drop(refused);
    wait_for_handle_release(handle_bytes).await;

    let mut reopened = NativeFirstDeviceSessionV1::locked();
    reopened.unlock(original_config).await.unwrap();
    let manifest = reopened.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
    drop(reopened);
    wait_for_handle_release(handle_bytes).await;
    std::fs::remove_file(copied).unwrap();
    std::fs::remove_file(original).unwrap();
}
