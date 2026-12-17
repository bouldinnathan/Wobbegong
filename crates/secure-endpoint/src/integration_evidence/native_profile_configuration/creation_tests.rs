use super::*;

#[tokio::test(flavor = "current_thread")]
async fn pending_creation_is_nonmutating_and_cancellation_is_terminal() {
    let _serial = REGISTRY.lock().unwrap();
    let tree = Tree::new();
    let path = tree.configuration();
    let before = disk::read(&path).unwrap();
    let owner = NativeProfileConfigurationV1::open(&path).unwrap();
    let mut pending = owner
        .prepare_creation(ProfileSlotV1::One, deadline())
        .unwrap();
    let context = pending.context_commitment().unwrap();
    assert_eq!(pending.context_commitment().unwrap(), context);
    let description = pending.consent_description().unwrap();
    assert_eq!(description.slot(), ProfileSlotV1::One);
    assert_eq!(description.operation_reference(), &context);
    assert_eq!(
        format!("{pending:?}"),
        "NativeProfileCreationIntentV1([REDACTED])"
    );
    assert_bytes(&path, &before);
    assert!(!tree.0.join("profile.db").exists());
    pending.cancel();
    assert!(pending.check_current().is_err());
    assert!(pending.context_commitment().is_err());
    assert!(pending.consent_description().is_err());
    assert_bytes(&path, &before);
    assert!(!tree.0.join("profile.db").exists());
}

#[tokio::test(flavor = "current_thread")]
async fn pending_creation_refuses_wrong_slot_and_expired_request() {
    let _serial = REGISTRY.lock().unwrap();
    let tree = Tree::new();
    let path = tree.configuration();
    for (slot, until) in [
        (ProfileSlotV1::Two, deadline()),
        (ProfileSlotV1::One, Instant::now()),
    ] {
        let owner = NativeProfileConfigurationV1::open(&path).unwrap();
        assert!(owner.prepare_creation(slot, until).is_err());
    }
    assert!(!tree.0.join("profile.db").exists());
}

#[tokio::test(flavor = "current_thread")]
async fn pending_creation_cannot_revive_after_configuration_replacement() {
    let _serial = REGISTRY.lock().unwrap();
    let tree = Tree::new();
    let path = tree.configuration();
    let owner = NativeProfileConfigurationV1::open(&path).unwrap();
    let mut pending = owner
        .prepare_creation(ProfileSlotV1::One, deadline())
        .unwrap();
    let parked = tree.0.join("parked");
    disk::rename(&path, &parked).unwrap();
    tree.configuration();
    assert!(pending.check_current().is_err());
    disk::remove_file(&path).unwrap();
    disk::rename(&parked, &path).unwrap();
    assert!(pending.check_current().is_err());
    assert!(!tree.0.join("profile.db").exists());
}
