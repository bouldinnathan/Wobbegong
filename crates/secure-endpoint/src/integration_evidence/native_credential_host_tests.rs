//! Actual host/process ownership. No authentication, desktop or custody proof.
#[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
#[path = "native_abandonment_authentication_tests.rs"]
mod fresh_authentication_tests;
use super::super::profiles::tests::{Files, PROFILE_TEST, registry};
use super::*;
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read};
use wobbegong_secure_client_session::{ClientChildStopV1, LinuxClientChildV1, StoragePoolV1};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

fn artifact(name: &str) -> LinuxClientExecutableV1 {
    let test = std::env::current_exe().unwrap();
    let path = test.parent().unwrap().parent().unwrap().join(name);
    let mut bytes = Vec::new();
    File::open(&path)
        .unwrap()
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 64 * 1024 * 1024);
    LinuxClientExecutableV1::stage_authorized_local_build(
        File::open(path).unwrap(),
        Sha256::digest(bytes).into(),
    )
    .unwrap()
}
fn start(
    owner: &mut HostOwner,
    attachment: &mut LinuxClientAttachmentV1,
    desktop: &TrustedDesktopWaylandV1,
) -> Result<()> {
    owner.start(
        attachment,
        artifact("wobbegong-authentication-ceremony-host"),
        artifact("wobbegong-authentication-prompt-peer-fixture"),
        artifact("wobbegong-native-authentication-worker"),
        artifact("wobbegong-authentication-ceremony-host"),
        desktop,
        ([1; 32], [2; 32]),
    )
}
fn drive(mut step: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(4);
    while !step() {
        assert!(
            Instant::now() < deadline,
            "bounded host supervision did not finish"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[derive(Clone, Copy)]
enum Cut {
    SharedCleanup,
    ForeignAttachment,
    StorageLoss,
    Reconfigure,
    LateCleanup,
}

fn run(cut: Cut) {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let desktop = TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap();
    let mut pool = StoragePoolV1::new().unwrap();
    let mut child = || {
        LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
            LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
                artifact("wobbegong-client-unlock-context-peer-fixture"),
                &desktop,
            )
            .unwrap(),
            pool.attach().unwrap(),
            registry.attach().unwrap(),
        )
    };
    let mut attachment = child();
    let mut foreign = child();
    let mut owner = HostOwner::default();
    start(&mut owner, &mut attachment, &desktop).unwrap();
    drive(|| owner.check(&mut attachment).unwrap());
    assert!(!owner.failed());
    let retained = owner.clone();
    let weak = Rc::downgrade(owner.0.as_ref().unwrap());
    match cut {
        Cut::SharedCleanup => {
            owner.begin_cleanup();
            drop(owner);
            assert!(weak.upgrade().is_some());
        }
        Cut::ForeignAttachment => {
            assert!(owner.check(&mut foreign).is_err());
            assert!(owner.check(&mut attachment).is_err());
            assert!(owner.failed());
            drop(owner);
        }
        Cut::StorageLoss => {
            pool.close();
            assert!(owner.check(&mut attachment).is_err());
            assert!(owner.failed());
            drop(owner);
        }
        Cut::Reconfigure => {
            assert!(start(&mut owner, &mut attachment, &desktop).is_err());
            // This private method refuses replacement; supervisor handles the
            // enclosing attachment's stop. The original child stays owned.
            owner.begin_cleanup();
            drop(owner);
        }
        Cut::LateCleanup => {
            owner.begin_cleanup();
            std::thread::sleep(Duration::from_millis(2100));
            owner.begin_cleanup();
            drop(owner);
        }
    }
    retained.begin_cleanup();
    drive(|| retained.poll_cleanup());
    assert_eq!(retained.late(), matches!(cut, Cut::LateCleanup));
    assert!(retained.0.as_ref().unwrap().borrow().phase == Phase::Joined);
    retained.begin_cleanup();
    assert!(retained.poll_cleanup());
    assert_eq!(retained.late(), matches!(cut, Cut::LateCleanup));
    drop(retained);
    assert!(weak.upgrade().is_none());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert_eq!(foreign.shutdown(), ClientChildStopV1::DirectChildReaped);
}

#[test]
#[ignore = "requires exact own-build host, false-account prompt and chat fixtures"]
fn credential_host_owner_cleanup_survives_shared_borrow_drop() {
    run(Cut::SharedCleanup);
}
#[test]
#[ignore = "requires exact own-build host, false-account prompt and chat fixtures"]
fn credential_host_owner_refuses_foreign_actual_attachment_irreversibly() {
    run(Cut::ForeignAttachment);
}
#[test]
#[ignore = "requires exact own-build host, false-account prompt and chat fixtures"]
fn credential_host_owner_storage_loss_stops_actual_paired_host() {
    run(Cut::StorageLoss);
}
#[test]
#[ignore = "requires exact own-build host, false-account prompt and chat fixtures"]
fn credential_host_owner_cannot_replace_configured_process() {
    run(Cut::Reconfigure);
}

#[test]
#[ignore = "requires exact own-build host, false-account prompt and chat fixtures"]
fn credential_host_owner_cleanup_lateness_survives_repeated_stop_and_join() {
    run(Cut::LateCleanup);
}
