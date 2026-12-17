//! Controlled native replies with actual dedicated child; no real custody/human grant.
#[path = "native_profile_contact_commit_tests.rs"]
mod commit_tests;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "native_profile_contact_supervision_tests.rs"]
mod supervision_tests;
use super::*;
use crate::integration_evidence::{NativeContactPromptProgressV1, NativeProfileContactPromptV1};
use std::time::{Duration as RealDuration, Instant as RealInstant};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientExecutableV1, TrustedDesktopWaylandV1,
};

// Keep the preparation-only bucket deliberately synthetic. The prompt must
// independently sample the actual OS clock and validate the signed expiry.
fn read_expiring(
    f: &mut Fixture,
    expiry: Option<u64>,
) -> (
    CoreContactComparisonHandoffV1,
    NativeProfileContactReadV1,
    Instant,
    [u8; 16],
) {
    use crate::integration_evidence::native_contact_prompt::invite_time::ContactTime;
    let mut time = ContactTime::new(RealInstant::now() + RealDuration::from_secs(5)).unwrap();
    let requested = time.invitation(InviteDirectionV1::Offer).unwrap();
    let expiry = expiry.unwrap_or(requested.expiry_bucket().get());
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let statement =
        expiring_contact_invite_statement_v1(root, [0x71; 32], expiry, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [0x71; 32],
        expiry,
        InviteDirectionV1::Offer,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let (_, history) = inputs();
    let encoded = encode_canonical_contact_invite_v1(&invite);
    let (intake, work, name) = work(f, encoded.as_bytes(), &history);
    let ceiling = Instant::now() + work.remaining().unwrap();
    let read = NativeProfileContactReadV1::prepare(
        &f.native,
        &f.intent,
        work,
        InviteDirectionV1::Offer,
        800,
    )
    .unwrap();
    (intake, read, ceiling, name)
}
fn read(
    f: &mut Fixture,
) -> (
    CoreContactComparisonHandoffV1,
    NativeProfileContactReadV1,
    Instant,
    [u8; 16],
) {
    read_expiring(f, None)
}

fn prepared(
    f: &mut Fixture,
    intake: &CoreContactComparisonHandoffV1,
    result: &mut NativeProfileContactComparisonV1,
) -> (
    CoreContactConfirmationHandoffV1,
    NativeProfileContactPromptV1,
) {
    let (confirmation, work, _) = start(f, intake, result);
    let ceremony = result
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    let owner =
        NativeProfileContactPromptV1::prepare_native(ceremony, &f.native, &f.intent).unwrap();
    (confirmation, owner)
}
fn artifact(path: &std::path::Path) -> LinuxClientExecutableV1 {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .unwrap()
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 64 * 1024 * 1024);
    LinuxClientExecutableV1::stage_authorized_local_build(
        std::fs::File::open(path).unwrap(),
        Sha256::digest(bytes).into(),
    )
    .unwrap()
}
fn peer() -> LinuxClientExecutableV1 {
    artifact(std::path::Path::new(
        &std::env::var_os("WOBBEGONG_CONTACT_PROMPT_PEER").expect("explicit own fixture required"),
    ))
}
fn desktop() -> TrustedDesktopWaylandV1 {
    TrustedDesktopWaylandV1::new("/tmp/wobbegong-contact-prompt-fixture").unwrap()
}
fn finish(f: &mut Fixture, owner: &mut NativeProfileContactPromptV1) {
    let deadline = RealInstant::now() + RealDuration::from_secs(5);
    loop {
        match owner.poll_component(&f.native, &f.intent) {
            Ok(NativeContactPromptProgressV1::Reaped) => break,
            Ok(_) => (),
            Err(_) => {
                let cleanup = owner.shutdown();
                panic!("fixed joined fixture refused; cleanup={cleanup:?}");
            }
        }
        assert!(RealInstant::now() < deadline);
        std::thread::sleep(RealDuration::from_millis(1));
    }
}
fn refuse(f: &mut Fixture, owner: &mut NativeProfileContactPromptV1) {
    owner.cancel();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Refused,
            effect: wobbegong_secure_client_contract::response::EffectDispositionV1::NotApplied,
            ..
        }
    ));
    assert_eq!(f.client.consume_view(8), Ok(ViewControlResultV1::NoView));
    ack(&mut f.core, &mut f.client, 7);
    ack(&mut f.core, &mut f.client, 8);
    bounded(|| {
        f.core.poll_once().unwrap();
        !owner.is_core_current().unwrap()
    });
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_time_expired_signed_invite_passes_old_preparation_but_never_admits_prompt()
{
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read_expiring(&mut f, Some(900));
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, work, _) = start(&mut f, &intake, &mut result);
    let ceremony = result
        .prepare_confirmation(&f.native, &f.intent, work)
        .unwrap();
    assert!(NativeProfileContactPromptV1::prepare_native(ceremony, &f.native, &f.intent).is_err());
    f.replies.assert_empty();
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_prompt_precharge_retains_backing_through_refusal_and_native_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    assert_eq!(owner.shutdown(), None);
    refuse(&mut f, &mut owner);
    assert!(owner.poll_component(&f.native, &f.intent).is_err());
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_prompt_original_loss_before_start_never_spawns_a_child() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..7 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
        lose(&mut f, loss).await;
        assert!(
            owner
                .start_component(
                    &f.native,
                    &f.intent,
                    &desktop(),
                    artifact(std::path::Path::new("/usr/bin/true"))
                )
                .is_err()
        );
        assert_eq!(owner.shutdown(), None);
        assert!(owner.poll_component(&f.native, &f.intent).is_err());
        f.core.close();
        drop((result, confirmation, read, intake));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(owner);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/unlock only"]
async fn actual_native_contact_prompt_result_is_retained_without_a_success_or_pin() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
    owner
        .start_component(&f.native, &f.intent, &desktop(), peer())
        .unwrap();
    finish(&mut f, &mut owner);
    assert_eq!(
        owner.poll_component(&f.native, &f.intent).unwrap(),
        NativeContactPromptProgressV1::Reaped
    );
    f.replies.assert_empty();
    assert!(
        owner
            .start_component(&f.native, &f.intent, &desktop(), peer())
            .is_err()
    );
    assert!(owner.poll_component(&f.native, &f.intent).is_err());
    refuse(&mut f, &mut owner);
    assert_eq!(owner.shutdown(), Some(ClientChildStopV1::DirectChildReaped));
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    drop(owner);
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/unlock only"]
async fn actual_native_contact_prompt_lifetime_loss_cancels_and_keeps_child_cleanup_owned() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for completed in [false, true] {
        for loss in 0..7 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (intake, mut read, ceiling, _) = read(&mut f);
            let mut result = retained(&mut read, &mut f, ceiling);
            let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
            owner
                .start_component(&f.native, &f.intent, &desktop(), peer())
                .unwrap();
            if completed {
                finish(&mut f, &mut owner);
            }
            lose(&mut f, loss).await;
            assert!(owner.poll_component(&f.native, &f.intent).is_err());
            assert_eq!(owner.shutdown(), Some(ClientChildStopV1::DirectChildReaped));
            assert!(owner.poll_cleanup().unwrap().0);
            f.core.close();
            drop((result, confirmation, read, intake));
            f.finish(&local).await;
            assert!(StoragePoolV1::new().is_err());
            drop(owner);
            assert!(StoragePoolV1::new().is_ok());
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_contact_prompt_rejects_foreign_native_or_unlock_and_cannot_restore() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for foreign_native in [false, true] {
        let files = Files::new();
        let registry = registry(
            &files,
            &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ],
        );
        let local = LocalSet::new();
        let mut a = Fixture::new(&local, &registry);
        let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
        let (intake, mut read, ceiling, _) = read(&mut a);
        let mut result = retained(&mut read, &mut a, ceiling);
        let weak = Rc::downgrade(a.native.binding.as_ref().unwrap());
        let strong = weak.strong_count();
        let (confirmation, mut owner) = prepared(&mut a, &intake, &mut result);
        assert_eq!(weak.strong_count(), strong);
        assert!(
            owner
                .start_component(
                    if foreign_native { &b.native } else { &a.native },
                    if foreign_native { &a.intent } else { &b.intent },
                    &desktop(),
                    artifact(std::path::Path::new("/usr/bin/true"))
                )
                .is_err()
        );
        assert!(owner.poll_component(&a.native, &a.intent).is_err());
        assert_eq!(owner.shutdown(), None);
        a.replies.assert_empty();
        b.replies.assert_empty();
        a.core.close();
        b.core.close();
        drop((result, confirmation, read, intake));
        a.finish(&local).await;
        b.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(owner);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires explicit own-build dedicated contact peer; controlled native/unlock only"]
async fn actual_native_contact_prompt_post_spawn_loss_and_unwind_keep_the_child_owned() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for unwind in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let original = *f.native.controller.as_ref().unwrap().status.borrow();
        let (status, receive) = tokio::sync::watch::channel(original);
        f.native.controller.as_mut().unwrap().status = receive;
        let (intake, mut read, ceiling, _) = read(&mut f);
        let mut result = retained(&mut read, &mut f, ceiling);
        let (confirmation, mut owner) = prepared(&mut f, &intake, &mut result);
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.start_component_then(&f.native, &f.intent, &desktop(), peer(), || {
                assert!(!unwind, "controlled post-spawn unwind");
                status.send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked);
            })
        }));
        if unwind {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.unwrap().is_err());
        }
        status.send_replace(original);
        assert!(owner.poll_component(&f.native, &f.intent).is_err());
        assert_eq!(owner.shutdown(), Some(ClientChildStopV1::DirectChildReaped));
        assert!(owner.poll_cleanup().unwrap().0);
        f.replies.assert_empty();
        f.core.close();
        drop((result, confirmation, read, intake));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(owner);
        assert!(StoragePoolV1::new().is_ok());
    }
}
