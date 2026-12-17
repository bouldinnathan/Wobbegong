//! Parent-owned namespace death at genuine pending IPC, then native readback.

use super::runtime_loss_tests::reach_pending;
use super::*;

const CUT: &str = "native-managed-namespace-cut.ready";
const EXPECTED: &str = "native-managed-namespace.expected";
const VERIFIED: &str = "native-managed-namespace-verified.ready";

fn selected_root(marker: &str) -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_NAMESPACE_LOSS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return None;
    }
    test_root(marker)
}

fn cut(kind: Kind, id: u16) {
    let Some(root) = selected_root(CUT) else {
        return;
    };
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    let owner = local.block_on(&executor, reach_pending(&local, &root, id, kind, false));
    let expected = owner
        .namespace_cut_record()
        .expect("native namespace cut not pending");
    complete(&root, EXPECTED, &expected);
    complete(
        &root,
        "native-managed-namespace-cut.pending",
        b"native-managed-namespace-cut-v1\n",
    );
    checked(fs::rename(
        root.join("native-managed-namespace-cut.pending"),
        root.join(CUT),
    ));
    // The fixed parent must observe the published cut and end this namespace.
    // There is deliberately no successful test return/completion substitute.
    // Publication and parking happen outside block_on. Neither the actual reply
    // future nor lifecycle timers can advance after this pending-cut record.
    owner.hold_for_namespace_loss();
}

fn expectation(root: &Path) -> [u8; 64] {
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(root.join(EXPECTED)),
    );
    let metadata = checked(file.metadata());
    let owner = checked(fs::metadata(root)).uid();
    assert!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == owner
            && metadata.mode() & 0o7777 == 0o600
            && metadata.len() == 64,
        "namespace expectation refused"
    );
    let mut bytes = Vec::new();
    checked(Read::by_ref(&mut file).take(65).read_to_end(&mut bytes));
    checked(bytes.try_into().map_err(|_| ()))
}

fn verify(kind: Kind, id: u16) {
    let Some(root) = selected_root(VERIFIED) else {
        return;
    };
    let expected = expectation(&root);
    let id = receiver_id(kind, id);
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    executor.block_on(async {
        incoming_released(id).await;
        let config = config(&root, id);
        match kind {
            Kind::First => {
                let mut owner = NativeFirstDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                owner.lock();
            }
            Kind::Recovered => {
                let mut owner = NativeRecoveredDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                owner.lock();
            }
        }
        incoming_released(id).await;
        let mut repository = checked(LinuxEncryptedRepository::open(config).await);
        let anchor = repository.anchor();
        let model = checked(
            repository
                .with_endpoint_wrapping_keys(anchor, |model, keys| {
                    let _keys = checked(EvidenceStorageKeys::new(keys[0], keys[1], keys[2]));
                    model.clone()
                })
                .await,
        );
        let encoded = checked(encode_snapshot_v1(&model));
        assert!(
            Sha256::digest(encoded.as_bytes()).as_slice() == &expected[..32],
            "namespace loss changed the expected sealed journal"
        );
        let operation = checked(DurableOperationId::from_opaque_bytes(
            expected[32..].try_into().unwrap(),
        ));
        assert!(
            model
                .carrier_call(operation, 1)
                .is_some_and(|record| record.claim().is_some()),
            "namespace loss cleared the unfinished claim"
        );
        assert_eq!(model.verified_device_ack_count(operation), 0);
        drop(repository);
        incoming_released(id).await;
    });
    complete(&root, VERIFIED, b"native-managed-namespace-verified-v1\n");
}

const fn receiver_id(kind: Kind, base: u16) -> u16 {
    match kind {
        Kind::First => base,
        Kind::Recovered => base + 1,
    }
}

#[test]
fn recovered_namespace_restart_selects_the_actual_receiver() {
    assert_eq!(receiver_id(Kind::First, 4200), 4200);
    assert_eq!(receiver_id(Kind::Recovered, 4203), 4204);
}

#[test]
fn unpolled_local_runtime_does_not_convert_a_held_cut_into_timeout_cleanup() {
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    let (started, ready) = tokio::sync::oneshot::channel();
    let task = local.spawn_local(async move {
        checked(started.send(()));
        sleep(Duration::from_millis(1)).await;
        7
    });
    local.block_on(&executor, async { checked(ready.await) });
    std::thread::sleep(Duration::from_millis(10));
    let completed_while_unpolled = task.is_finished();
    drop(local);
    drop(executor);
    assert!(!completed_while_unpolled);
    let outside = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    assert!(
        outside
            .block_on(task)
            .is_err_and(|error| error.is_cancelled())
    );
}

#[test]
fn native_namespace_cut_first() {
    cut(Kind::First, 4200);
}
#[test]
fn native_namespace_cut_recovered() {
    cut(Kind::Recovered, 4203);
}
#[test]
fn native_namespace_verify_first() {
    verify(Kind::First, 4200);
}
#[test]
fn native_namespace_verify_recovered() {
    verify(Kind::Recovered, 4203);
}
