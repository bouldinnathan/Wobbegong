// Actual ordinary supervisor/GTK contact flow, under controlled OS/input fixtures.
use super::*;
use crate::integration_evidence::{
    ContactInviteRequestV1, NativeAuthenticationAttemptServiceV1, NativeFirstDeviceSessionV1,
    encode_canonical_contact_invite_v1,
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, ExpiringContactInviteV1, InviteDirectionV1, VerifiedContact,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, encode_identity_history_v2,
};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeProfileRegistryV1, NativeRepositoryConfig, SecretStoreHandle,
};

const MESSAGE_CASE: &str = "native-unlock-gtk-content-messages";

async fn wait_for_contact_prompt_worker_checked() {
    let mut observed = "empty";
    let result = timeout(Duration::from_secs(5), async {
        loop {
            let step = std::fs::read("/prompt-step").unwrap();
            observed = match step.as_slice() {
                b"" => "empty",
                b"ready\n" => "ready",
                b"worker-checked\n" => "worker-checked",
                b"acknowledged\n" => "acknowledged",
                b"worker-reaped\n" => "worker-reaped",
                b"entry-refused\n" => "entry-refused",
                b"zero-exit\n" => "zero-exit",
                b"restarting\n" => "restarting",
                b"consent-pending\n" => "consent-pending",
                b"startup-reaped\n" => "startup-reaped",
                _ => "other",
            };
            if step == b"worker-checked\n" {
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    if result.is_err() {
        eprintln!("native-contact-prompt-step={observed}");
        panic!("joined-prompt-timeout");
    }
}

#[path = "client_send_fixture_tests.rs"]
mod send;
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Complete,
    Cancel,
    Expiry,
    SourceLoss,
    DisplayLoss,
    Send,
}
impl Case {
    fn parse(case: &str) -> Self {
        match case {
            "native-unlock-gtk-contact" => Self::Complete,
            "native-unlock-gtk-contact-cancel" => Self::Cancel,
            "native-unlock-gtk-contact-expiry" => Self::Expiry,
            "native-unlock-gtk-contact-source" => Self::SourceLoss,
            "native-unlock-gtk-contact-display-stepped" => Self::DisplayLoss,
            "native-unlock-gtk-contact-send" => Self::Send,
            _ => panic!("unsupported private contact case"),
        }
    }
    fn unchanged(self) -> bool {
        matches!(self, Self::Cancel | Self::Expiry)
    }
    fn lost(self) -> bool {
        matches!(self, Self::SourceLoss | Self::DisplayLoss)
    }
    fn prompts(self) -> [bool; 2] {
        match self {
            Self::Expiry => [false, false],
            Self::Cancel => [true, false],
            _ => [true, true],
        }
    }
}
struct Seed {
    contacts: [VerifiedContact; 2],
    histories: [CanonicalIdentityHistoryV2; 2],
}

fn save(
    round: &str,
    history: &CanonicalIdentityHistoryV2,
    invite: &ExpiringContactInviteV1,
    now: u64,
) -> VerifiedContact {
    let root = history.current_manifest().manifest().identity_root();
    let contact = verify_expiring_contact_v1(
        root,
        root.safety_code(),
        invite,
        InviteDirectionV1::Offer,
        now,
    )
    .unwrap();
    let encoded = encode_canonical_contact_invite_v1(invite);
    std::fs::write(format!("/contact-{round}-invite"), encoded.as_bytes()).unwrap();
    std::fs::write(format!("/contact-{round}-history"), history.as_bytes()).unwrap();
    let bytes = root.safety_code().to_bytes();
    let mut code = String::with_capacity(71);
    for (index, byte) in bytes.iter().enumerate() {
        use std::fmt::Write;
        if index > 0 && index % 4 == 0 {
            code.push(' ');
        }
        write!(code, "{byte:02X}").unwrap();
    }
    assert_eq!(code.len(), 71);
    std::fs::write(format!("/contact-{round}-code"), code).unwrap();
    contact
}

async fn seed(
    files: &Files,
    config: &NativeRepositoryConfig,
    send_expiry: Option<(crate::ExpiryBucket, crate::ExpiryBucket)>,
) -> Seed {
    let mut local = NativeFirstDeviceSessionV1::locked();
    local.create(config.clone()).await.unwrap();
    // Preexisting real native messages belong only to the SECOND contact. The
    // first GUI-confirmed identity is distinct and absent from this store.
    if let Some((current, expiry)) = send_expiry {
        Box::pin(content::seed_for_send(
            files,
            &mut local,
            MESSAGE_CASE,
            current,
            expiry,
        ))
        .await;
    } else {
        Box::pin(content::seed(files, &mut local, MESSAGE_CASE)).await;
    }
    local.lock();
    drop(local);
    custody_released().await;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 300;
    let expiry = now.checked_add(12).unwrap();
    let identity = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = identity.manifest.identity_root();
    let first = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&identity.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let statement =
        expiring_contact_invite_statement_v1(root, [71; 32], expiry, InviteDirectionV1::Offer)
            .unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [71; 32],
        expiry,
        InviteDirectionV1::Offer,
        signing(61).sign(&statement).to_bytes(),
    )
    .unwrap();
    let first_contact = save("first", &first, &invite, now);
    let peer_config = NativeRepositoryConfig::new(
        files.path("content-one.db"),
        SecretStoreHandle::from_opaque_bytes([0x71; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let mut peer = NativeFirstDeviceSessionV1::locked();
    peer.unlock(peer_config).await.unwrap();
    let second = peer.identity_history().await.unwrap();
    let invite = peer
        .issue_contact_invite_v1(
            &ContactInviteRequestV1::new(
                crate::ExpiryBucket::new(now).unwrap(),
                crate::ExpiryBucket::new(expiry).unwrap(),
                InviteDirectionV1::Offer,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let second_contact = save("second", &second, &invite, now);
    let distinct = first_contact.identity_root() != second_contact.identity_root();
    assert!(distinct);
    peer.lock();
    drop(peer);
    Seed {
        contacts: [first_contact, second_contact],
        histories: [first, second],
    }
}

async fn snapshot(config: &NativeRepositoryConfig) -> (Vec<u8>, usize) {
    custody_released().await;
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    repository
        .verify_secure_state(repository.anchor())
        .await
        .unwrap();
    let model = repository.contract_model().unwrap();
    let result = (
        wobbegong_secure_repository::encode_snapshot_v1(model)
            .unwrap()
            .as_bytes()
            .to_vec(),
        model.pinned_contact_histories().count(),
    );
    drop(repository);
    custody_released().await;
    result
}

async fn readback(config: &NativeRepositoryConfig, seed: &Seed, cancelled: bool, sent: bool) {
    let mut owner = NativeFirstDeviceSessionV1::locked();
    owner.unlock(config.clone()).await.unwrap();
    for (index, contact) in seed.contacts.iter().enumerate() {
        let history = owner.pinned_contact_history_v2(*contact).await.unwrap();
        if cancelled && index == 0 {
            assert!(history.is_none());
        } else {
            assert!(
                history
                    .as_ref()
                    .is_some_and(|h| h == &seed.histories[index])
            );
        }
    }
    verify_messages(&mut owner, seed, cancelled, sent).await;
    owner.lock();
    drop(owner);
    custody_released().await;
}

async fn verify_messages(
    owner: &mut NativeFirstDeviceSessionV1,
    seed: &Seed,
    cancelled: bool,
    sent: bool,
) {
    use crate::integration_evidence::{ClientConversationListRequestV1, MessagePageRequestV1};
    let mut catalogue = owner
        .list_client_conversations_v1(&ClientConversationListRequestV1::new(32, None).unwrap())
        .await
        .unwrap();
    assert_eq!(catalogue.conversations().len(), 2 + usize::from(!cancelled));
    assert!(catalogue.take_next_cursor().is_none());
    let original_bodies = [
        "public supervised content first",
        "public supervised content second",
        "public supervised content third",
        "public supervised content fourth",
        "public supervised content fifth",
    ];
    let mut empty = 0;
    let mut second = false;
    for conversation in catalogue.conversations() {
        let first = conversation.peer_identity() == seed.contacts[0].identity_root();
        second |= conversation.peer_identity() == seed.contacts[1].identity_root();
        let mut page = owner
            .read_message_page_v1(
                &MessagePageRequestV1::for_conversation(conversation, 64, None).unwrap(),
            )
            .await
            .unwrap();
        assert!(page.take_next_cursor().is_none());
        if first {
            assert!(!cancelled && page.messages().is_empty());
            empty += 1;
        } else {
            let mut bodies = original_bodies.to_vec();
            if sent && conversation.peer_identity() == seed.contacts[1].identity_root() {
                bodies.extend(send::BODIES);
            }
            assert_eq!(page.messages().len(), bodies.len());
            let mut observed = vec![false; bodies.len()];
            for item in page.messages() {
                let index = bodies.iter().position(|body| *body == item.body()).unwrap();
                assert!(!std::mem::replace(&mut observed[index], true));
            }
            assert!(observed.into_iter().all(|value| value));
        }
    }
    assert!(second);
    assert_eq!(empty, usize::from(!cancelled));
}

fn prompt_artifacts(expected: [bool; 2]) {
    use std::io::Read;
    for (path, expected) in ["/tmp/contact-first.png", "/tmp/contact-second.png"]
        .into_iter()
        .zip(expected)
    {
        if !expected {
            assert_eq!(
                std::fs::symlink_metadata(path).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            continue;
        }
        let metadata = std::fs::symlink_metadata(path).unwrap();
        assert!(metadata.is_file() && metadata.len() > 8 && metadata.len() <= 4 * 1024 * 1024);
        let mut header = [0; 8];
        File::open(path).unwrap().read_exact(&mut header).unwrap();
        assert_eq!(&header, b"\x89PNG\r\n\x1a\n");
    }
}

pub(super) async fn run(case: &str) {
    use super::super::super::super::super::{
        unlock_attempt as attempts, unlock_context as retained, unlock_prompt as prompts,
    };
    let case = Case::parse(case);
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
    local.run_until(Box::pin(composed(&local, case))).await;
}

// Preserve actual owners together through cleanup and authenticated readback.
#[allow(clippy::too_many_lines)]
async fn composed(local: &LocalSet, case: Case) {
    use super::super::super::super::super::{
        unlock_attempt as attempts, unlock_context as retained, unlock_prompt as prompts,
    };
    let files = Files::new();
    let config = NativeRepositoryConfig::new(
        files.path("one.db"),
        SecretStoreHandle::from_opaque_bytes([0x6e; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let send_expiry = (case == Case::Send).then(|| {
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
            .try_into()
            .unwrap();
        let current = crate::ExpiryBucket::new(now).unwrap();
        let expiry = crate::ExpiryBucket::new(now.checked_add(180_000).unwrap()).unwrap();
        (current, expiry)
    });
    let seed = timeout(
        Duration::from_secs(35),
        Box::pin(seed(&files, &config, send_expiry)),
    )
    .await
    .expect("bounded native contact seed");
    if case == Case::Send {
        timeout(
            Duration::from_secs(15),
            Box::pin(send::seed_route(
                &files,
                &config,
                &seed,
                send_expiry.expect("send case has one captured expiry"),
            )),
        )
        .await
        .expect("bounded native send route seed");
    }
    let before = snapshot(&config).await;
    assert_eq!(before.1, 2);
    readback(&config, &seed, true, false).await;
    std::fs::write("/native-peer-step", b"contact-seeded\n").unwrap();
    wait_until_labeled(
        || std::fs::read("/prompt-release").unwrap() == b"contact-seed-ack\n",
        "joined-contact-seed-timeout",
    )
    .await;
    std::fs::write("/prompt-release", b"").unwrap();
    let registry = NativeProfileRegistryV1::new([
        Some((config.clone(), ProfileSlotIntentV1::OpenExisting)),
        None,
        None,
        None,
    ])
    .unwrap();
    let mut competitor = registry.attach().unwrap();
    let bootstrap_bus = PrivateBus::start().await;
    let source_bus = PrivateBus::start().await;
    let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
    let (source_service, source, source_uid) = service(&source_bus).await;
    let mut source_service = Some(source_service);
    let (controller, guard, started) =
        start_fixture(local, bootstrap_bus.connect().await, bootstrap_uid);
    started.await.unwrap().unwrap();
    let desktop =
        wobbegong_secure_client_session::TrustedDesktopWaylandV1::new("/display/wayland-0")
            .unwrap();
    // Hash every staged executable before the client child and its attachment
    // exist. The attachment starts a fixed 5-second handshake clock; hashing
    // about 60 MB after that point exhausted it in unoptimized builds and
    // surfaced as native-child-clock-refused at unlock-prompt configuration.
    let policy = (
        staged_digest("/usr/lib/security/pam_unix.so"),
        staged_digest("/usr/bin/unix_chkpwd"),
    );
    let prompt_artifact = staged_artifact("/test");
    let worker_artifact = staged_artifact("/worker");
    let exec_artifact = staged_artifact("/exec-helper");
    let contact_prompt_artifact = staged_artifact("/contact-prompt");
    let mut child = child_on_desktop(&desktop);
    let pid = child
        .peer_credentials()
        .unwrap()
        .pid
        .as_raw_nonzero()
        .get()
        .unsigned_abs();
    bootstrap.client_pid.store(pid, Ordering::SeqCst);
    source.client_pid.store(pid, Ordering::SeqCst);
    let mut pool = StoragePoolV1::new().unwrap();
    let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
        child,
        pool.attach().unwrap(),
        registry.attach().unwrap(),
    );
    let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    supervisor
        .configure_unlock_attempt_service(
            NativeAuthenticationAttemptServiceV1::from_directory(
                File::open(socket.parent().unwrap()).unwrap(),
                "socket",
            )
            .unwrap(),
        )
        .unwrap();
    supervisor
        .configure_unlock_prompt(
            prompt_artifact,
            worker_artifact,
            exec_artifact,
            desktop.clone(),
            policy,
        )
        .unwrap();
    supervisor
        .configure_contact_prompt(contact_prompt_artifact, desktop.clone())
        .unwrap();
    supervisor
        .enable_authenticated_unlock_on_trusted_desktop(desktop)
        .unwrap();
    let mut drive = Box::pin(supervisor.run_peer_renderer_fixture(
        local,
        Duration::from_secs(60),
        (source_bus.connect().await, source_uid),
    ));
    tokio::select! {
        result = &mut drive => panic!("contact initial prompt refused: {result:?}"),
        () = wait_for_contact_prompt_worker_checked() => (),
    }
    assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD");
    assert!(competitor.select(ProfileSlotV1::One).is_err());
    std::fs::write("/prompt-release", b"continue\n").unwrap();
    // Unlock completion and the subsequent observation are distinct exchanges,
    // as in the general joined-unlock fixture. Bound each actual phase without
    // renewing any core, authentication or native deadline.
    for final_phase in [false, true] {
        tokio::select! {
            result = &mut drive => panic!("contact initial unlock refused: {result:?}"),
            () = wait_until_labeled(|| {
                let step = std::fs::read("/native-peer-step").unwrap();
                step == b"unlocked-acknowledged\n"
                    || (!final_phase && step == b"unlocked-view-ack\n")
            }, if final_phase { "joined-observation-timeout" } else { "joined-unlock-view-timeout" }) => (),
        }
    }
    std::fs::write("/prompt-release", b"begin-contact\n").unwrap();
    if case == Case::Cancel {
        tokio::select! {
            result = &mut drive => panic!("contact refused before cancellation: {result:?}"),
            () = wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"contact-cancel-ready\n",
                "joined-contact-cancel-readiness-timeout") => (),
        }
        std::fs::write("/prompt-release", b"cancel-contact\n").unwrap();
        assert!(
            timeout(Duration::from_secs(40), &mut drive)
                .await
                .expect("bounded contact cancellation")
                .is_err()
        );
        assert_eq!(
            std::fs::read("/native-peer-step").unwrap(),
            b"contact-cancel-ready\n"
        );
    } else if case.lost() {
        tokio::select! {
            result = &mut drive => panic!("contact workflow failed before requested loss: {result:?}"),
            result = timeout(Duration::from_secs(40), async {
                while std::fs::read("/native-peer-step").unwrap() != b"contact-loss-ready\n" {
                    sleep(Duration::from_millis(2)).await;
                }
            }) => result.expect("bounded contact message readiness"),
        }
        if case == Case::SourceLoss {
            drop(source_service.take());
        } else {
            std::fs::write("/prompt-release", b"retire\n").unwrap();
            // Retain the same driver unpolled only across synchronous display
            // closure/clearing. Its clocks and all native owners keep their age.
            wait_until_labeled(
                || std::fs::read("/native-peer-step").unwrap() == b"contact-display-retired\n",
                "joined-contact-display-retirement-timeout",
            )
            .await;
        }
        assert!(
            timeout(Duration::from_secs(8), &mut drive)
                .await
                .expect("bounded contact source/display loss")
                .is_err()
        );
    } else {
        let completed = if case == Case::Expiry {
            &b"contact-expired\n"[..]
        } else if case == Case::Send {
            &b"contact-send-complete\n"[..]
        } else {
            &b"contact-complete\n"[..]
        };
        tokio::select! {
            result = &mut drive => {
                super::super::super::super::super::client_content::report_fixture_send_stage();
                panic!("ordinary contact workflow refused: {result:?}; {}",
                    super::super::super::super::super::client_content::fixture_phase())
            },
            result = timeout(Duration::from_secs(40), async {
                while std::fs::read("/native-peer-step").unwrap() != completed {
                    sleep(Duration::from_millis(2)).await;
                }
            }) => result.unwrap_or_else(|_| {
                super::super::super::super::super::client_content::report_fixture_send_stage();
                super::super::super::super::super::contact_supervision::report_fixture_message_state();
                panic!(
                    "bounded actual GTK contact completion timed out; {}",
                    super::super::super::super::super::client_content::fixture_phase()
                )
            }),
        }
        tokio::select! {
            result = &mut drive => panic!("contact supervisor ended before cleanup: {result:?}"),
            () = sleep(Duration::from_millis(250)) => (),
        }
    }
    drop(drive);
    let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
    assert!(supervisor.fixture_cleanup_complete() && supervisor.fixture_cleanup_timely());
    let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
    assert_eq!(exits.len(), 2);
    assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
        && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))));
    // A refused contact prompt makes the retained owner failure sticky even
    // after actual timely cleanup. It must never turn into a successful join.
    let source_lost = exits.iter().any(|(source, _)| source.is_some());
    if case == Case::SourceLoss {
        assert!(source_lost);
    }
    let expected = if case == Case::Cancel || source_lost {
        NativeProfileCleanupStateV1::CleanupFailed
    } else {
        NativeProfileCleanupStateV1::Joined
    };
    if case == Case::DisplayLoss && !source_lost {
        // Child exit can win before the retained contact guard is polled again.
        // A clean cleanup receipt or sticky guard refusal is possible; neither
        // replaces the actual timely joins/reaping required above and below.
        assert!(matches!(
            cleanup,
            Ok(NativeProfileCleanupStateV1::Joined | NativeProfileCleanupStateV1::CleanupFailed)
        ));
    } else {
        assert_eq!(cleanup, Ok(expected));
    }
    drop(supervisor);
    assert!(attachment.is_closed());
    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
    prompt_artifacts(case.prompts());
    wait_until_labeled(
        || bootstrap.released(0) && source.released(0),
        "joined-source-retirement-timeout",
    )
    .await;
    custody_released().await;
    wait_until_labeled(
        || competitor.select(ProfileSlotV1::One).is_ok(),
        "joined-profile-retirement-timeout",
    )
    .await;
    competitor.deselect().unwrap();
    drop((attachment, pool, registry));
    let after = snapshot(&config).await;
    assert_eq!(after.1, 2 + usize::from(!case.unchanged()));
    assert_eq!(before.0 == after.0, case.unchanged());
    for _ in 0..2 {
        readback(&config, &seed, case.unchanged(), case == Case::Send).await;
        let again = snapshot(&config).await;
        let unchanged = again == after;
        assert!(unchanged);
    }
    assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD");
    assert_eq!(retained::fixture_check_counts(false), (1, 1));
    assert_eq!(retained::fixture_completed_scopes(false), 1);
    assert_eq!(attempts::fixture_counts(false), (1, 1, 1));
    assert_eq!(prompts::fixture_counts(false), (1, 1, 0));
    assert_eq!(fixture_counts(false), (1, 1));
    drop((source_service, bootstrap_service));
    assert!(StoragePoolV1::new().is_ok());
}
