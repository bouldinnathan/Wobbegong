// Actual ordinary supervisor, two GTK/PAM ceremonies and protected debits.
// Account/PAM, GUI input, login1, key service and desktop are controlled fixtures.
use super::*;
use crate::integration_evidence::{
    ClientContactCandidateV1, ClientContactComparisonV1, ContactJournalEntryV1,
    ContactJournalRequestV1, EvidenceStorageKeys, NativeAuthenticationAttemptServiceV1,
    NativeFirstDeviceSessionV1, NativeProfileRoleV1, NativeRecoveredDeviceSessionV1,
    client_contact, contact_confirmation_intent,
    device_bound_history::open_identity_history_record_v2,
    encode_canonical_contact_invite_v1,
    recovery_faults::{self, Point},
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, DeviceId, ExpiringContactInviteV1, InviteDirectionV1,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::{CanonicalIdentityHistoryV2, encode_identity_history_v2};
use wobbegong_secure_repository::{
    ContactConfirmationPhaseV1, ContactConfirmationRecordV1, RepositoryProfile,
};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeProfileRegistryV1, NativeRepositoryConfig, SecretStoreHandle,
};

async fn seed(config: &NativeRepositoryConfig) {
    let mut first = NativeFirstDeviceSessionV1::locked();
    first.create(config.clone()).await.unwrap();
    first.lock();
    drop(first);
    custody_released().await;
    seed_operation(config).await;
    custody_released().await;
}

async fn seed_operation(config: &NativeRepositoryConfig) {
    // Deliberately controlled Prepared seed, sealed with this actual store's
    // keys. It grants no account result, consent, output or mutation authority.
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let direction = InviteDirectionV1::Offer;
    let statement = expiring_contact_invite_statement_v1(root, [71; 32], 900, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [71; 32],
        900,
        direction,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let verified =
        verify_expiring_contact_v1(root, root.safety_code(), &invite, direction, 800).unwrap();
    let invite = encode_canonical_contact_invite_v1(&invite);
    let candidate =
        ClientContactCandidateV1::from_canonical(invite.as_bytes(), history.as_bytes()).unwrap();
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    let anchor = repository.anchor();
    let mut plan = repository
        .with_endpoint_wrapping_keys(anchor, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).unwrap();
            let current =
                client_contact::inspect(model, model.anchor(), &candidate, direction, 800, &keys)
                    .unwrap();
            let comparison = ClientContactComparisonV1::from_current(candidate, current);
            let local = open_identity_history_record_v2(model, &keys).unwrap();
            contact_confirmation_intent::prepare_start(
                model,
                model.anchor(),
                &local,
                &comparison,
                verified,
                contact_confirmation_intent::Identity::fresh([0x98; 32]).unwrap(),
                &keys,
            )
            .unwrap()
        })
        .await
        .unwrap();
    repository
        .commit_transaction(anchor, plan.take_transaction().unwrap())
        .await
        .unwrap();
    drop(repository);
}

async fn selected_custody_released(recovered: bool) {
    if recovered {
        crate::integration_evidence::first_device::native_custody::recovery_tests::released(89).await;
    } else {
        custody_released().await;
    }
}

struct Stored {
    generation: u64,
    record: ContactConfirmationRecordV1,
    authenticated: ContactJournalEntryV1,
    bytes: Vec<u8>,
}
async fn stored(config: &NativeRepositoryConfig, recovered: bool) -> Stored {
    selected_custody_released(recovered).await;
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    repository
        .verify_secure_state(repository.anchor())
        .await
        .unwrap();
    let authenticated = repository
        .with_endpoint_wrapping_keys(repository.anchor(), |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).unwrap();
            let page = contact_confirmation_intent::recovery::read(
                model,
                model.anchor(),
                &ContactJournalRequestV1::first(),
                &keys,
            )
            .unwrap();
            let (mut entries, cursor) = page.into_parts();
            assert!(entries.len() == 1 && cursor.is_none());
            entries.pop().unwrap()
        })
        .await
        .unwrap();
    let model = repository.contract_model().unwrap();
    assert_eq!(model.contact_confirmations().count(), 1);
    assert_eq!(model.pinned_contact_histories().count(), 0);
    let value = Stored {
        generation: model.anchor().generation().get(),
        record: model.contact_confirmations().next().unwrap().clone(),
        authenticated,
        bytes: wobbegong_secure_repository::encode_snapshot_v1(model)
            .unwrap()
            .as_bytes()
            .to_vec(),
    };
    drop(repository);
    selected_custody_released(recovered).await;
    value
}

// Readback uses genuine decoded recovered roles and authenticated native storage.
// It is not a replacement account/consent receipt or another admitted GUI action.
async fn recovered_readback(
    config: &NativeRepositoryConfig,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    expected: &Stored,
) {
    selected_custody_released(true).await;
    let mut owner = NativeRecoveredDeviceSessionV1::locked();
    owner.unlock(config.clone()).await.unwrap();
    assert!(owner.identity_history().await.unwrap().eq(history));
    assert!(owner.local_device().await.unwrap().eq(&device));
    let credential = history.current_manifest().manifest().device(device).unwrap();
    assert!(!credential.is_revoked() && !credential.is_recovery_capable());
    assert!(history.current_manifest().manifest().genesis_device().ne(&device));
    let page = owner.list_contact_confirmations_v1(&ContactJournalRequestV1::first()).await.unwrap();
    let (entries, cursor) = page.into_parts();
    assert!(entries.len() == 1 && cursor.is_none());
    assert!(expected.authenticated.same_snapshot(&entries[0]));
    owner.lock();
    drop(owner);
    selected_custody_released(true).await;
}

async fn recovered_seed(files: &Files) -> (NativeRepositoryConfig, CanonicalIdentityHistoryV2, DeviceId, Stored) {
    use crate::integration_evidence::first_device::native_custody::recovery_tests::recovered_native_fixture;
    let (config, history, device, _) = Box::pin(recovered_native_fixture(&files.path(""), 88)).await;
    Box::pin(seed_operation(&config)).await;
    let before = stored(&config, true).await;
    Box::pin(recovered_readback(&config, &history, device, &before)).await;
    (config, history, device, before)
}

// A new child, attachment, sources and account ceremony. The only persistent
// input is the same configured recovered store; no old GUI name/consent survives.
async fn reopen_gtk(local: &LocalSet, config: &NativeRepositoryConfig, expected: &Stored) {
    use super::super::super::super::super::{
        unlock_attempt as attempts, unlock_context as retained, unlock_prompt as prompts,
    };
    // All prior owners have joined before this idle test scheduling interval.
    // No admitted request or authority is kept alive across the real cooldown.
    sleep(Duration::from_secs(31)).await;
    std::fs::write("/prompt-step", b"").unwrap();
    std::fs::write("/prompt-release", b"").unwrap();
    std::fs::write("/native-peer-step", b"reopen-authenticate\n").unwrap();
    wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"reopen-ready\n",
        "joined-reopen-counter-ready-timeout").await;
    let registry = NativeProfileRegistryV1::new([
        Some((config.clone(), ProfileSlotIntentV1::OpenExisting)), None, None, None,
    ]).unwrap();
    let mut competitor = registry.attach().unwrap();
    let bootstrap_bus = PrivateBus::start().await;
    let source_bus = PrivateBus::start().await;
    let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
    let (source_service, source, source_uid) = service(&source_bus).await;
    let (controller, guard, started) = start_fixture(local, bootstrap_bus.connect().await, bootstrap_uid);
    started.await.unwrap().unwrap();
    let desktop = wobbegong_secure_client_session::TrustedDesktopWaylandV1::new("/display/wayland-0").unwrap();
    let mut child = child_on_desktop(&desktop);
    let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
    bootstrap.client_pid.store(pid, Ordering::SeqCst);
    source.client_pid.store(pid, Ordering::SeqCst);
    let mut pool = StoragePoolV1::new().unwrap();
    let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
        child, pool.attach().unwrap(), registry.attach().unwrap());
    let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
    supervisor.configure_profile_roles([Some(NativeProfileRoleV1::RecoveredDevice), None, None, None]).unwrap();
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    let service = || NativeAuthenticationAttemptServiceV1::from_directory(
        File::open(socket.parent().unwrap()).unwrap(), "socket").unwrap();
    let policy = (staged_digest("/usr/lib/security/pam_unix.so"), staged_digest("/usr/bin/unix_chkpwd"));
    supervisor.configure_unlock_attempt_service(service()).unwrap();
    supervisor.configure_unlock_prompt(staged_artifact("/test"), staged_artifact("/worker"),
        staged_artifact("/exec-helper"), desktop.clone(), policy).unwrap();
    supervisor.configure_credential_host(staged_artifact("/host"), staged_artifact("/test"),
        staged_artifact("/worker"), staged_artifact("/exec-helper"), &desktop, policy).unwrap();
    supervisor.configure_fresh_authentication_service(service()).unwrap();
    supervisor.enable_authenticated_unlock_on_trusted_desktop(desktop).unwrap();
    let mut drive = Box::pin(supervisor.run_peer_renderer_fixture(local, Duration::from_secs(120),
        (source_bus.connect().await, source_uid)));
    tokio::select! {
        result = &mut drive => panic!("fresh recovered GTK prompt refused: {result:?}"),
        () = wait_until_labeled(|| std::fs::read("/prompt-step").unwrap() == b"worker-checked\n", "joined-prompt-timeout") => (),
    }
    assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCDAPCDAPCD");
    assert_eq!(retained::fixture_completed_scopes(false), 1, "old unlock cannot admit a fresh peer");
    assert!(competitor.select(ProfileSlotV1::One).is_err());
    std::fs::write("/prompt-release", b"continue\n").unwrap();
    tokio::select! {
        result = &mut drive => panic!("fresh recovered GTK journal refused: {result:?}"),
        () = wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"reopen-history-cleared\n",
            "joined-reopen-history-timeout") => (),
    }
    assert_eq!(retained::fixture_check_counts(false), (2, 2));
    assert_eq!(retained::fixture_completed_scopes(false), 2);
    assert_eq!(attempts::fixture_counts(false), (3, 3, 3));
    assert_eq!(prompts::fixture_counts(false), (2, 2, 0));
    assert_eq!(fixture_counts(false), (2, 2));
    drop(drive);
    let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
    assert!(supervisor.fixture_cleanup_complete() && supervisor.fixture_cleanup_timely());
    let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
    assert_eq!(exits.len(), 4);
    assert!(exits[2..].iter().all(|(source, cleanup)| cleanup.is_none()
        && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))));
    let expected_cleanup = if exits[2..].iter().any(|(source, _)| source.is_some()) {
        NativeProfileCleanupStateV1::CleanupFailed
    } else { NativeProfileCleanupStateV1::Joined };
    assert_eq!(cleanup, Ok(expected_cleanup));
    drop(supervisor);
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    wait_until_labeled(|| bootstrap.released(0) && source.released(0), "joined-source-retirement-timeout").await;
    selected_custody_released(true).await;
    wait_until_labeled(|| competitor.select(ProfileSlotV1::One).is_ok(), "joined-profile-retirement-timeout").await;
    competitor.deselect().unwrap();
    drop((attachment, pool, registry, bootstrap_service, source_service));
    let reopened = stored(config, true).await;
    assert!(reopened.bytes == expected.bytes && reopened.record == expected.record);
    assert!(reopened.authenticated.same_snapshot(&expected.authenticated));
    assert_eq!(reopened.generation, expected.generation, "reading must not retry the operation");
    assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCDAPCDAPCD");
    assert!(StoragePoolV1::new().is_ok());
}

// Fixed test observations only. Never forward file content, protocol names,
// account data or native errors from a failed ceremony to the outer harness.
fn diagnostic_snapshot(started: std::time::Instant) -> [u32; 6] {
    fn marker(path: &str, allowed: &[&[u8]]) -> u32 {
        let mut bytes = Vec::new();
        let Ok(file) = File::open(path) else { return 0 };
        if file.take(65).read_to_end(&mut bytes).is_err() {
            return 0;
        }
        allowed
            .iter()
            .position(|value| *value == bytes)
            .map_or(0, |index| u32::try_from(index + 1).unwrap())
    }
    let (begun, joined, accepted) =
        super::super::super::super::super::unlock_attempt::fixture_counts(false);
    [
        marker(
            "/native-peer-step",
            &[
                b"unlocked-acknowledged\n",
                b"abandonment-requested\n",
                b"abandonment-complete\n",
            ],
        ),
        marker("/prompt-step", &[b"worker-checked\n", b"acknowledged\n"]),
        begun.min(64),
        joined.min(64),
        accepted.min(64),
        u32::try_from(started.elapsed().as_millis().min(100_001)).unwrap(),
    ]
}

#[allow(clippy::too_many_lines)] // Keep concrete owners, positive witnesses and actual cleanup together.
pub(super) async fn run(case: &str) {
    use super::super::super::super::super::{
        unlock_attempt as attempts, unlock_context as retained, unlock_prompt as prompts,
    };
    use std::os::unix::fs::PermissionsExt;
    assert!(matches!(
        case,
        "native-unlock-abandonment"
            | "native-unlock-abandonment-cooldown"
            | "native-unlock-gtk-abandonment"
            | "native-unlock-recovered-abandonment"
            | "native-unlock-recovered-abandonment-cooldown"
            | "native-unlock-recovered-abandonment-before-write"
            | "native-unlock-recovered-abandonment-after-write"
            | "native-unlock-gtk-recovered-abandonment-before-write-reopen"
            | "native-unlock-gtk-recovered-abandonment-after-write-reopen"
    ));
    let cooldown = case.ends_with("-cooldown");
    let reopen = case.ends_with("-reopen");
    let recovered = reopen || case.starts_with("native-unlock-recovered-");
    let diagnostic_started = std::time::Instant::now();
    assert!(opted_in());
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    assert_eq!(
        std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap(),
        "unix:path=/custody/bus"
    );
    let _serial = PROFILE_TEST.lock().unwrap();
    fixture_counts(true);
    prompts::fixture_counts(true);
    attempts::fixture_counts(true);
    retained::fixture_check_counts(true);
    retained::fixture_completed_scopes(true);
    retained::fixture_hold_consumption(false);
    SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        let files = Files::new();
        let (config, identity, before) = if recovered {
            // Preparation precedes source/child/account admission. The root fixture
            // waits on this rendezvous before starting its original accept window.
            let (config, history, device, before) = timeout(Duration::from_secs(90),
                Box::pin(recovered_seed(&files))).await.expect("bounded real recovery seed");
            std::fs::write("/native-peer-step", b"recovered-seeded\n").unwrap();
            (config, Some((history, device)), before)
        } else {
            let config = NativeRepositoryConfig::new(files.path("one.db"),
                SecretStoreHandle::from_opaque_bytes([0x6e; 32]).unwrap(), RepositoryProfile::new(1, 1).unwrap()).unwrap();
            seed(&config).await;
            let before = stored(&config, false).await;
            (config, None, before)
        };
        let diagnostic_started = if recovered { std::time::Instant::now() } else { diagnostic_started };
        assert_eq!(before.record.phase(), ContactConfirmationPhaseV1::Prepared);
        assert!(before.record.result_commit().is_none());
        let registry = NativeProfileRegistryV1::new([
            Some((config.clone(), ProfileSlotIntentV1::OpenExisting)), None, None, None,
        ]).unwrap();
        let mut competitor = registry.attach().unwrap();
        let bootstrap_bus = PrivateBus::start().await;
        let source_bus = PrivateBus::start().await;
        let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
        let (source_service, source, source_uid) = service(&source_bus).await;
        let (controller, guard, started) = start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
        started.await.unwrap().unwrap();
        let desktop = wobbegong_secure_client_session::TrustedDesktopWaylandV1::new("/display/wayland-0").unwrap();
        let mut child = child_on_desktop(&desktop);
        let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
        bootstrap.client_pid.store(pid, Ordering::SeqCst);
        source.client_pid.store(pid, Ordering::SeqCst);
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
            child, pool.attach().unwrap(), registry.attach().unwrap());
        let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
        if recovered {
            supervisor.configure_profile_roles([Some(NativeProfileRoleV1::RecoveredDevice), None, None, None]).unwrap();
        }
        let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
        let service = || NativeAuthenticationAttemptServiceV1::from_directory(
            File::open(socket.parent().unwrap()).unwrap(), "socket").unwrap();
        let policy = (staged_digest("/usr/lib/security/pam_unix.so"), staged_digest("/usr/bin/unix_chkpwd"));
        supervisor.configure_unlock_attempt_service(service()).unwrap();
        supervisor.configure_unlock_prompt(staged_artifact("/test"), staged_artifact("/worker"),
            staged_artifact("/exec-helper"), desktop.clone(), policy).unwrap();
        supervisor.configure_credential_host(staged_artifact("/host"), staged_artifact("/test"),
            staged_artifact("/worker"), staged_artifact("/exec-helper"), &desktop, policy).unwrap();
        supervisor.configure_fresh_authentication_service(service()).unwrap();
        supervisor.enable_authenticated_unlock_on_trusted_desktop(desktop).unwrap();
        // A separately configured test idle window covers the real cooldown.
        // It is chosen before any unlock and never renews an admitted request.
        let mut drive = Box::pin(supervisor.run_peer_renderer_fixture(&local, Duration::from_secs(120),
            (source_bus.connect().await, source_uid)));
        tokio::select! {
            result = &mut drive => panic!("supervised initial prompt refused: {result:?}"),
            () = wait_until_labeled(|| std::fs::read("/prompt-step").unwrap() == b"worker-checked\n", "joined-prompt-timeout") => (),
        }
        assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD");
        assert_eq!(retained::fixture_completed_scopes(false), 0);
        assert!(competitor.select(ProfileSlotV1::One).is_err());
        std::fs::write("/prompt-release", b"continue\n").unwrap();
        tokio::select! {
            result = &mut drive => panic!("supervised initial unlock refused: {result:?}"),
            () = wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"unlocked-acknowledged\n", "joined-final-ack-timeout") => (),
        }
        assert_eq!(retained::fixture_check_counts(false), (1, 1));
        assert_eq!(retained::fixture_completed_scopes(false), 1);
        assert_eq!(attempts::fixture_counts(false), (1, 1, 1));
        let mut cut = match case {
            "native-unlock-recovered-abandonment-before-write"
                | "native-unlock-gtk-recovered-abandonment-before-write-reopen" => Some(recovery_faults::arm(Point::ContactPinPrepared)),
            "native-unlock-recovered-abandonment-after-write"
                | "native-unlock-gtk-recovered-abandonment-after-write-reopen" => Some(recovery_faults::arm(Point::ContactPinCommitted)),
            _ => None,
        };
        std::fs::write("/prompt-step", b"").unwrap();
        std::fs::write("/prompt-release", b"begin-abandonment\n").unwrap();
        if cooldown {
            assert!(timeout(Duration::from_secs(25), &mut drive).await.expect("fresh cooldown refusal must stop the actual supervisor").is_err());
            assert_eq!(std::fs::read("/native-peer-step").unwrap(), b"abandonment-requested\n");
            assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD");
            assert_eq!(std::fs::read("/prompt-step").unwrap().len(), 0);
            assert_eq!(attempts::fixture_counts(false), (2, 2, 1));
        } else if let Some((_, reached)) = &mut cut {
            tokio::select! {
                result = &mut drive => panic!("supervised recovered operation ended before its native cut: {result:?}"),
                result = timeout(Duration::from_secs(70), reached) => result.expect("bounded recovered native cut").unwrap(),
            }
            assert_eq!(std::fs::read("/native-peer-step").unwrap(), b"abandonment-requested\n");
            assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCDAPCD");
            assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
            assert_eq!(attempts::fixture_counts(false), (2, 2, 2));
        } else {
            tokio::select! {
                result = &mut drive => panic!("supervised fresh abandonment refused: {result:?}; {}\nsupervised-abandonment {:?}",
                    super::super::super::super::super::client_content::fixture_phase(),
                    diagnostic_snapshot(diagnostic_started)),
                result = timeout(Duration::from_secs(70), async {
                    while std::fs::read("/native-peer-step").unwrap() != b"abandonment-complete\n" {
                        sleep(Duration::from_millis(2)).await;
                    }
                }) => result.expect("bounded supervised abandonment completion"),
            }
            assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCDAPCD");
            assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
            assert_eq!(attempts::fixture_counts(false), (2, 2, 2));
            tokio::select! {
                result = &mut drive => panic!("supervisor ended before controlled cleanup: {result:?}"),
                () = sleep(Duration::from_millis(250)) => (),
            }
        }
        drop(drive);
        drop(cut);
        let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
        assert!(supervisor.fixture_cleanup_complete());
        assert!(supervisor.fixture_cleanup_timely(), "failed cleanup must not conceal a late join");
        let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
        assert_eq!(exits.len(), 2);
        assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
            && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))));
        // Refusing the actual fresh debit permanently fails its host owner,
        // even when both source tasks retire cleanly. It must stay a failure;
        // independent completion/timeliness assertions above still apply.
        let expected = if cooldown || exits.iter().any(|(source, _)| source.is_some()) {
            NativeProfileCleanupStateV1::CleanupFailed
        } else { NativeProfileCleanupStateV1::Joined };
        assert_eq!(cleanup, Ok(expected));
        drop(supervisor);
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        wait_until_labeled(|| bootstrap.released(0) && source.released(0), "joined-source-retirement-timeout").await;
        selected_custody_released(recovered).await;
        wait_until_labeled(|| competitor.select(ProfileSlotV1::One).is_ok(), "joined-profile-retirement-timeout").await;
        competitor.deselect().unwrap();
        drop((attachment, pool, registry));
        let after = stored(&config, recovered).await;
        let changed = !cooldown && !case.contains("-before-write");
        assert_eq!(after.generation, before.generation + u64::from(changed));
        assert!(after.record.claim().eq(&before.record.claim()));
        assert!(after.record.intent().binding().eq(&before.record.intent().binding()));
        if changed {
            assert!(before.authenticated.matches_abandoned(&after.authenticated));
            assert_eq!(after.record.phase(), ContactConfirmationPhaseV1::Abandoned);
            assert_eq!(after.record.result_commit().unwrap().generation().get(), after.generation);
        } else {
            assert!(after.bytes == before.bytes && after.record == before.record);
            assert!(before.authenticated.same_snapshot(&after.authenticated));
        }
        if let Some((history, device)) = &identity {
            Box::pin(recovered_readback(&config, history, *device, &after)).await;
        }
        let again = stored(&config, recovered).await;
        assert!(again.bytes == after.bytes && again.record == after.record);
        assert!(after.authenticated.same_snapshot(&again.authenticated));
        if let Some((history, device)) = &identity {
            Box::pin(recovered_readback(&config, history, *device, &again)).await;
        }
        assert_eq!(retained::fixture_check_counts(false), (1, 1));
        assert_eq!(retained::fixture_completed_scopes(false), 1);
        assert_eq!(prompts::fixture_counts(false), (1, 1, 0));
        assert_eq!(fixture_counts(false), (1, 1));
        let database = if recovered { "native-recovery-v2-89.db" } else { "one.db" };
        assert_eq!(std::fs::metadata(files.path(database)).unwrap().permissions().mode() & 0o777, 0o600);
        drop(source_service);
        drop(bootstrap_service);
        assert!(StoragePoolV1::new().is_ok());
        if reopen {
            timeout(Duration::from_secs(70), Box::pin(reopen_gtk(&local, &config, &after)))
                .await.expect("bounded newly authenticated GTK reopening");
        }
    })).await;
}
