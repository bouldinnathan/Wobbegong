use super::*;
use crate::integration_evidence::tests::{repository, storage_keys};
use std::{
    future::Future,
    task::{Context, Waker},
};

#[test]
fn genesis_preflight_and_prepared_owner_fit_existing_work_allowance() {
    crate::integration_evidence::restored_roles::check_genesis().unwrap();
    assert!(std::mem::size_of::<Prepared>() < 32 * 1024);
}

#[test]
fn actual_creation_future_values_fit_fixed_scratch_without_polling_native_io() {
    use super::super::native_custody::NativeFirstDeviceSessionV1;
    use wobbegong_secure_repository::RepositoryProfile;
    use wobbegong_secure_repository_linux::{NativeRepositoryConfig, SecretStoreHandle};
    let config = NativeRepositoryConfig::new(
        "/unpolled-genesis-fixture/state.db",
        SecretStoreHandle::from_opaque_bytes([71; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let mut session = NativeFirstDeviceSessionV1::locked();
    let create = session.create(config.clone());
    assert!(std::mem::size_of_val(&create) < 32 * 1024);
    drop(create);
    let resume = session.resume_initialization(config);
    assert!(std::mem::size_of_val(&resume) < 32 * 1024);
    drop(resume);
    assert_eq!(
        session.state(),
        super::super::FirstDeviceUnlockStateV1::Locked
    );
}

#[test]
#[allow(clippy::too_many_lines)] // One isolated real-pool lifecycle, with no native test provider.
fn actual_genesis_capacity_and_lifetime_in_isolated_process() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_GENESIS_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_genesis_capacity_and_lifetime_in_isolated_process"
        );
        let name = name.strip_prefix("wobbegong_secure_endpoint::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "isolated genesis admission case failed"
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("actual genesis admission passed")
        );
        return;
    }
    // Process isolation keeps the real fixed pool independent of unrelated
    // libtest workers; it does not provide a runtime-selected pool or permit.
    let mut model = repository();
    let original = model.anchor();
    let keys = storage_keys();
    let blocked = native_role_admission::working().unwrap();
    assert!(matches!(
        prepare(&model, original, &keys),
        Err(FirstDeviceError::InvalidState)
    ));
    assert_eq!(model.anchor(), original);
    drop(blocked);

    let prepared = prepare(&model, original, &keys).unwrap();
    let unpolled = async move { drop(prepared) };
    assert!(native_role_admission::working().is_err());
    drop(unpolled);
    assert!(native_role_admission::working().is_ok());

    let prepared = prepare(&model, original, &keys).unwrap();
    prepared
        .value
        .transaction
        .check_backing_limit_v1(crate::integration_evidence::restored_roles::WORKING_BYTES)
        .unwrap();
    assert!(native_role_admission::working().is_err());
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        drop(prepared);
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    assert!(native_role_admission::working().is_ok());

    let prepared = prepare(&model, original, &keys).unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(prepared);
    });
    ready_rx.recv().unwrap();
    assert!(native_role_admission::working().is_err());
    release_tx.send(()).unwrap();
    worker.join().unwrap();
    assert!(native_role_admission::working().is_ok());

    // A real model commit verifies crypto/serialization compatibility and the
    // lease transition. It is not native custody/SQL or durable-commit evidence.
    let prepared = prepare(&model, original, &keys).unwrap();
    let working = prepared.working;
    let value = prepared.value;
    model.transact(value.transaction).unwrap();
    assert!(super::super::native_custody::restore_roles(&model, model.anchor(), &keys).is_err());
    drop(working);
    let restored =
        super::super::native_custody::restore_roles(&model, model.anchor(), &keys).unwrap();
    assert_eq!(restored.roles.device, value.device);
    assert_eq!(
        restored
            .history
            .current_manifest()
            .manifest()
            .identity_root(),
        value.identity
    );
    assert!(matches!(
        prepare(&model, model.anchor(), &keys),
        Err(FirstDeviceError::AlreadyInitialized)
    ));
    assert!(native_role_admission::working().is_ok());
    drop(restored);
    println!("actual genesis admission passed");
}
