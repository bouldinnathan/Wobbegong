//! Actual own-build child and private login1 source; no real account/desktop.
#![allow(clippy::await_holding_lock)]
use super::super::super::{
    profiles::tests::{Files, PROFILE_TEST, registry},
    unlock_context::fixture_counts,
};

// Diagnostic observations only, never a readiness/control input. Record exact
// adapter and inhibitor-cleanup results so a failed join cannot be called clean.
thread_local! {
    pub(super) static SOURCE_EXITS: std::cell::RefCell<Vec<(Option<NativeLogindErrorV1>, Option<NativeLogindErrorV1>)>> = const { std::cell::RefCell::new(Vec::new()) };
}
pub(in super::super) fn record_source_exit(
    source: Option<NativeLogindErrorV1>,
    cleanup: Option<NativeLogindErrorV1>,
) {
    SOURCE_EXITS.with(|exits| {
        let mut exits = exits.borrow_mut();
        if exits.len() < 8 {
            exits.push((source, cleanup));
        }
    });
}
use super::*;
use sha2::{Digest, Sha256};
use std::{fs::File, os::unix::process::ExitStatusExt};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1, LinuxClientExecutableV1,
    StoragePoolV1,
};
use wobbegong_secure_repository_linux::{ProfileSlotIntentV1, ProfileSlotV1};

fn child() -> LinuxClientChildV1 {
    #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
    return child_on_desktop(
        &wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(
            "/synthetic-unopened-display",
        )
        .unwrap(),
    );
    #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
    LinuxClientChildV1::spawn_authorized_local_peer(artifact(
        "wobbegong-client-unlock-context-peer-fixture",
    ))
    .unwrap()
}

#[cfg(feature = "native-linux-core-attempt-composition-evidence")]
fn child_on_desktop(
    desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
) -> LinuxClientChildV1 {
    LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
        artifact("wobbegong-client-unlock-context-peer-fixture"),
        desktop,
    )
    .unwrap()
}

pub(super) fn artifact(name: &str) -> LinuxClientExecutableV1 {
    let test = std::env::current_exe().unwrap();
    let path = test.parent().unwrap().parent().unwrap().join(name);
    let file = File::open(path).unwrap();
    let mut reader = file.try_clone().unwrap();
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(total <= 64 * 1024 * 1024, "own-build fixture size bound");
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64);
    drop(reader);
    LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into()).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn quiescence_rechecks_terminal_state_when_status_closes_during_wait() {
    use super::super::super::Observation;
    for state in [
        FirstDeviceUnlockStateV1::Locked,
        FirstDeviceUnlockStateV1::Fenced,
        FirstDeviceUnlockStateV1::Unavailable,
        FirstDeviceUnlockStateV1::Unlocked,
    ] {
        let (sender, _receiver) = watch::channel(Observation {
            revision: 0,
            value: Observed::Active,
        });
        let observer = NativeLifecycleObserverV1 {
            sender: std::sync::Arc::new(sender),
        };
        let (sender, mut status) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state,
            idle_deadline: None,
        });
        let mut wait = Box::pin(quiesce(&observer, &mut status, Duration::from_secs(1)));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(wait.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(sender);
        let result = timeout(Duration::from_secs(2), wait)
            .await
            .expect("closed unsafe status must not spin");
        if state == FirstDeviceUnlockStateV1::Unlocked {
            assert_eq!(result, Err(NativeLogindErrorV1::CleanupUnconfirmed));
        } else {
            assert_eq!(result, Ok(()));
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn terminal_safe_status_does_not_extend_the_original_quiescence_deadline() {
    use super::super::super::Observation;
    let (sender, _receiver) = watch::channel(Observation {
        revision: 0,
        value: Observed::Active,
    });
    let observer = NativeLifecycleObserverV1 {
        sender: std::sync::Arc::new(sender),
    };
    let (sender, mut status) = watch::channel(Status {
        revision: 0,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Locked,
        idle_deadline: None,
    });
    let mut wait = Box::pin(quiesce(&observer, &mut status, Duration::from_secs(1)));
    std::future::poll_fn(|cx| {
        assert!(std::future::Future::poll(wait.as_mut(), cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    tokio::time::advance(Duration::from_secs(1)).await;
    drop(sender);
    assert_eq!(wait.await, Err(NativeLogindErrorV1::CleanupUnconfirmed));
}

#[derive(Clone, Copy, Debug)]
enum Cut {
    BorrowDropped,
    Locked,
    SessionReplaced,
    SourceLost,
    StorageLost,
    ChildKilled,
    AccountChanged,
    AccountMalformed,
    AccountUidChanged,
    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    PromptStartupExpired,
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_survives_refresh_then_borrow_drop_retains_cleanup() {
    run(Cut::BorrowDropped).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_lock_fences_bound_request() {
    run(Cut::Locked).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_same_name_new_session_fences_bound_request() {
    run(Cut::SessionReplaced).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_source_loss_fences_bound_request() {
    run(Cut::SourceLost).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_storage_loss_fences_bound_request() {
    run(Cut::StorageLost).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_exact_child_death_fences_bound_request() {
    run(Cut::ChildKilled).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_same_uid_different_account_name_fences_bound_request() {
    run(Cut::AccountChanged).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_malformed_account_name_fences_bound_request() {
    run(Cut::AccountMalformed).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires built unlock-context peer and explicit private-login1 fixture opt-in"]
async fn native_unlock_context_same_name_different_uid_fences_bound_request() {
    run(Cut::AccountUidChanged).await;
}

async fn run(cut: Cut) {
    run_mode(cut, false).await;
}

#[allow(clippy::too_many_lines)] // Keep actual owners and positive-before-negative witnesses together.
async fn run_mode(cut: Cut, prompt_enabled: bool) {
    #[cfg(not(feature = "native-linux-authentication-prompt-evidence"))]
    assert!(!prompt_enabled);
    assert!(
        opted_in(),
        "private-login1 fixture must be explicitly enabled"
    );
    let _serial = PROFILE_TEST.lock().unwrap();
    fixture_counts(true);
    #[cfg(feature = "native-linux-authentication-prompt-evidence")]
    super::super::super::unlock_prompt::fixture_counts(true);
    SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        let files = Files::new();
        let registry = registry(&files, &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ]);
        let mut competitor = registry.attach().unwrap();
        let bootstrap_bus = PrivateBus::start().await;
        let source_bus = PrivateBus::start().await;
        let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
        let (source_service, source, source_uid) = service(&source_bus).await;
        let mut source_service = Some(source_service);
        let (controller, guard, started) = start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
        started.await.unwrap().unwrap();
        let mut child = child();
        let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
        let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
        bootstrap.client_pid.store(pid, Ordering::SeqCst);
        source.client_pid.store(pid, Ordering::SeqCst);
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
            child, pool.attach().unwrap(), registry.attach().unwrap(),
        );
        let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        if prompt_enabled {
            supervisor.configure_unlock_prompt(
                artifact("wobbegong-authentication-held-prompt-fixture"),
                artifact("wobbegong-client-profile-peer-fixture"),
                artifact("wobbegong-client-session-peer-fixture"),
                wobbegong_secure_client_session::TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap(),
                ([8; 32], [9; 32]),
            ).unwrap();
        }
        let mut drive = Box::pin(supervisor.run_fixture(&local, Duration::from_secs(10), (source_bus.connect().await, source_uid), None));
        tokio::select! {
            result = &mut drive => panic!("driver ended before real context capture {cut:?}: {result:?}"),
            () = wait_until(|| fixture_counts(false) == (1, 0)) => (),
        }
        assert_eq!(source.count(), 1);
        assert!(!source.released(0));
        assert!(competitor.select(ProfileSlotV1::One).is_err());
        // A real second membership query must complete without losing the bound
        // context before any fault is introduced. No counter grants admission.
        let lookups = source.client_lookups.load(Ordering::SeqCst);
        tokio::select! {
            result = &mut drive => panic!("driver ended during refresh {cut:?}: {result:?}"),
            () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= lookups + 2) => (),
        }
        tokio::select! {
            result = &mut drive => panic!("driver ended after refresh {cut:?}: {result:?}"),
            () = tokio::time::sleep(Duration::from_millis(30)) => (),
        }
        assert_eq!(fixture_counts(false), (1, 0));
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        assert_eq!(super::super::super::unlock_prompt::fixture_counts(false), (u32::from(prompt_enabled), 0, 0));
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        assert_eq!(super::super::super::unlock_prompt::fixture_account_matches(), prompt_enabled);
        match cut {
            Cut::BorrowDropped => (),
            Cut::Locked => source.locked.store(true, Ordering::SeqCst),
            Cut::SessionReplaced => source.incarnation_stamp.store(43, Ordering::SeqCst),
            Cut::SourceLost => { drop(source_service.take()); }
            Cut::StorageLost => pool.close(),
            Cut::ChildKilled => rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap(),
            Cut::AccountChanged => source.account_case.store(1, Ordering::SeqCst),
            Cut::AccountMalformed => source.account_case.store(2, Ordering::SeqCst),
            Cut::AccountUidChanged => { source.uid.fetch_add(1, Ordering::SeqCst); }
            #[cfg(feature = "native-linux-authentication-prompt-evidence")]
            Cut::PromptStartupExpired => assert!(prompt_enabled),
        }
        if !matches!(cut, Cut::BorrowDropped) {
            assert!(timeout(Duration::from_secs(8), &mut drive).await.expect("fault must end original driver").is_err());
        }
        drop(drive);
        // Even an unpolled cleanup borrow cannot lose the concrete prompt owner.
        // Repeated wait construction must preserve its first stop's deadline.
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        if prompt_enabled {
            drop(supervisor.wait_cleanup(Duration::from_secs(5)));
        }
        let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
        let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
        assert_eq!(exits.len(), 2, "both actual source tasks must terminate");
        assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
            && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))),
            "unclassified source/cleanup failure: {exits:?}");
        // An in-flight membership may observe the dead child/retired reply
        // before stop wins. Keep its genuine SourceLost failure sticky; never
        // rename it Joined. Other cleanup failures/deadlines are not accepted.
        let expected = if exits.iter().any(|(source, _)| source.is_some()) {
            NativeProfileCleanupStateV1::CleanupFailed
        } else { NativeProfileCleanupStateV1::Joined };
        assert_eq!(cleanup, Ok(expected));
        assert_eq!(supervisor.cleanup_state(), expected);
        #[cfg(feature = "native-linux-authentication-prompt-evidence")]
        assert_eq!(super::super::super::unlock_prompt::fixture_counts(false),
            (u32::from(prompt_enabled), u32::from(prompt_enabled), u32::from(prompt_enabled)),
            "every started held prompt must actually be SIGKILLed and reaped");
        drop(supervisor);
        assert!(attachment.is_closed());
        assert_eq!(fixture_counts(false), (1, 1));
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        let status = attachment.poll_exit().unwrap().unwrap();
        assert!(!status.success(), "held fixture must not report orderly completion");
        assert!(status.signal() == Some(9) || status.code() == Some(71));
        wait_until(|| bootstrap.released(0) && source.released(0)).await;
        wait_until(|| competitor.select(ProfileSlotV1::One).is_ok()).await;
        competitor.deselect().unwrap();
        drop(source_service);
        drop(bootstrap_service);
    })).await;
}

#[cfg(feature = "native-linux-authentication-prompt-evidence")]
mod prompt_join {
    use super::*;

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    mod contact {
        include!("client_contact_fixture_tests.rs");
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-authentication-host-tests",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    mod abandonment {
        include!("client_abandonment_fixture_tests.rs");
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    mod content {
        include!("client_content_fixture_tests.rs");
    }

    #[cfg(feature = "native-linux-core-credential-composition-tests")]
    fn staged_artifact(path: &str) -> LinuxClientExecutableV1 {
        let file = File::open(path).unwrap();
        let mut bytes = Vec::new();
        file.try_clone()
            .unwrap()
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 64 * 1024 * 1024);
        LinuxClientExecutableV1::stage_authorized_local_build(file, Sha256::digest(bytes).into())
            .unwrap()
    }

    #[cfg(feature = "native-linux-core-credential-composition-tests")]
    fn staged_digest(path: &str) -> [u8; 32] {
        let mut bytes = Vec::new();
        File::open(path)
            .unwrap()
            .take(64 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .unwrap();
        assert!(bytes.len() <= 64 * 1024 * 1024);
        Sha256::digest(bytes).into()
    }

    #[cfg(feature = "native-linux-core-credential-composition-tests")]
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires the exact synthetic GTK/PAM namespace runner, not host accounts"]
    #[allow(clippy::too_many_lines)] // Keep actual owners and positive-before-negative witnesses together.
    async fn native_credential_composition_in_owned_namespace() {
        use super::super::super::super::unlock_context as retained;
        use super::super::super::super::unlock_prompt as observations;
        assert!(opted_in());
        assert_ne!(
            rustix::process::getuid().as_raw(),
            0,
            "native GUI owner must be nonroot"
        );
        assert_eq!(
            std::fs::read("/synthetic-gtk-authentication-root").unwrap(),
            b"wobbegong-owned-gtk-authentication-v1\n"
        );
        assert!(!std::path::Path::new("/etc/shadow").exists());
        let case = std::fs::read_to_string("/native-case").unwrap();
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if matches!(
            case.as_str(),
            "native-unlock-gtk-contact"
                | "native-unlock-gtk-contact-cancel"
                | "native-unlock-gtk-contact-expiry"
                | "native-unlock-gtk-contact-source"
                | "native-unlock-gtk-contact-display-stepped"
                | "native-unlock-gtk-contact-send"
        ) {
            contact::run(&case).await;
            println!("owned native credential composition passed; exact direct children reaped");
            return;
        }
        #[cfg(all(
            feature = "native-linux-core-unlock-composition-evidence",
            feature = "native-linux-authentication-host-tests",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if matches!(
            case.as_str(),
            "native-unlock-abandonment"
                | "native-unlock-abandonment-cooldown"
                | "native-unlock-gtk-abandonment"
                | "native-unlock-recovered-abandonment"
                | "native-unlock-recovered-abandonment-cooldown"
                | "native-unlock-recovered-abandonment-before-write"
                | "native-unlock-recovered-abandonment-after-write"
                | "native-unlock-gtk-recovered-abandonment-before-write-reopen"
                | "native-unlock-gtk-recovered-abandonment-after-write-reopen"
        ) {
            abandonment::run(&case).await;
            println!("owned native credential composition passed; exact direct children reaped");
            return;
        }
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        if case.starts_with("native-unlock") {
            joined_credential_unlock_case(&case).await;
            println!("owned native credential composition passed; exact direct children reaped");
            return;
        }
        assert!(matches!(
            case.as_str(),
            "native-normal"
                | "native-wrong-password"
                | "native-cancel-ready"
                | "native-lock-after-check"
                | "native-account-after-check"
                | "native-storage-after-check"
                | "native-source-after-check"
                | "native-retained-lock"
                | "native-retained-account"
                | "native-retained-storage"
                | "native-retained-source"
                | "native-retained-cancel"
                | "native-cooldown"
                | "native-expiry"
        ));
        let counter_refused = matches!(case.as_str(), "native-cooldown" | "native-expiry");
        let retained_case = case.starts_with("native-retained-");
        assert!(
            !counter_refused || cfg!(feature = "native-linux-core-attempt-composition-evidence")
        );
        let _serial = PROFILE_TEST.lock().unwrap();
        fixture_counts(true);
        observations::fixture_counts(true);
        retained::fixture_check_counts(true);
        retained::fixture_hold_consumption(retained_case);
        #[cfg(feature = "native-linux-core-attempt-composition-tests")]
        super::super::super::super::unlock_attempt::fixture_counts(true);
        SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
        let local = LocalSet::new();
        local.run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ]);
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let mut source_service = Some(source_service);
            let (controller, guard, started) = start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let desktop = wobbegong_secure_client_session::TrustedDesktopWaylandV1::new("/display/wayland-0").unwrap();
            #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
            let mut child = child_on_desktop(&desktop);
            #[cfg(not(feature = "native-linux-core-attempt-composition-evidence"))]
            let mut child = child();
            let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
            bootstrap.client_pid.store(pid, Ordering::SeqCst);
            source.client_pid.store(pid, Ordering::SeqCst);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
                child, pool.attach().unwrap(), registry.attach().unwrap(),
            );
            let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
            #[cfg(feature = "native-linux-core-attempt-composition-evidence")]
            {
                let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
                supervisor.configure_unlock_attempt_service(
                    crate::integration_evidence::NativeAuthenticationAttemptServiceV1::from_directory(
                        File::open(socket.parent().unwrap()).unwrap(), "socket").unwrap()).unwrap();
            }
            supervisor.configure_unlock_prompt(
                staged_artifact("/test"), staged_artifact("/worker"), staged_artifact("/exec-helper"),
                desktop,
                (staged_digest("/usr/lib/security/pam_unix.so"), staged_digest("/usr/bin/unix_chkpwd")),
            ).unwrap();
            let mut drive = Box::pin(supervisor.run_fixture(&local, Duration::from_secs(10),
                (source_bus.connect().await, source_uid), None));
            if counter_refused {
                assert!(timeout(Duration::from_secs(8), &mut drive).await
                    .expect("counter refusal must retire before credential entry").is_err());
                assert_eq!(std::fs::read("/pam-events").unwrap().len(), 0);
                assert_eq!(std::fs::read("/prompt-step").unwrap().len(), 0);
            } else if case == "native-wrong-password" {
                assert!(timeout(Duration::from_secs(10), &mut drive).await
                    .expect("actual rejection must end the driver").is_err());
                assert_eq!(std::fs::read("/pam-events").unwrap(), b"APD");
                assert_eq!(std::fs::read("/prompt-step").unwrap(), b"worker-reaped\n");
            } else {
                let step: &[u8] = if case == "native-cancel-ready" { b"ready\n" } else { b"worker-checked\n" };
                tokio::select! {
                    result = &mut drive => panic!("native prompt ended before actual credential cut: {result:?}"),
                    () = wait_until(|| std::fs::read("/prompt-step").unwrap() == step) => (),
                }
                assert_eq!(fixture_counts(false), (1, 0));
                assert_eq!(observations::fixture_counts(false), (1, 0, 0));
                assert!(observations::fixture_account_matches());
                assert_eq!(observations::fixture_checks(), 0);
                assert!(competitor.select(ProfileSlotV1::One).is_err());
                let lookups = source.client_lookups.load(Ordering::SeqCst);
                tokio::select! {
                    result = &mut drive => panic!("credential cut lost healthy native refresh: {result:?}"),
                    () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= lookups + 2) => (),
                }
                tokio::select! {
                    result = &mut drive => panic!("credential cut ended after refresh: {result:?}"),
                    () = tokio::time::sleep(Duration::from_millis(30)) => (),
                }
                let expected: &[u8] = if case == "native-cancel-ready" { b"" } else { b"APCD" };
                assert_eq!(std::fs::read("/pam-events").unwrap(), expected);
                assert_eq!(retained::fixture_check_counts(false), (0, 0));
                if retained_case {
                    std::fs::write("/prompt-release", b"continue\n").unwrap();
                    // Observe the real account check bound to the real core
                    // request AFTER exact prompt zero-exit/reaping. No synthetic
                    // success object is supplied; the hook only delays use.
                    tokio::select! {
                        result = &mut drive => panic!("driver ended before retained check: {result:?}"),
                        () = wait_until(|| retained::fixture_check_counts(false) == (1, 0)
                            && observations::fixture_counts(false) == (1, 1, 0)) => (),
                    }
                    assert_eq!(observations::fixture_checks(), 1);
                    assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
                    let lookups = source.client_lookups.load(Ordering::SeqCst);
                    tokio::select! {
                        result = &mut drive => panic!("retained check lost healthy refresh: {result:?}"),
                        () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= lookups + 2) => (),
                    }
                    assert_eq!(retained::fixture_check_counts(false), (1, 0));
                    assert!(competitor.select(ProfileSlotV1::One).is_err());
                }
                match case.as_str() {
                    "native-normal" => std::fs::write("/prompt-release", b"continue\n").unwrap(),
                    "native-lock-after-check" | "native-retained-lock" => source.locked.store(true, Ordering::SeqCst),
                    "native-account-after-check" | "native-retained-account" => source.account_case.store(1, Ordering::SeqCst),
                    "native-storage-after-check" | "native-retained-storage" => pool.close(),
                    "native-source-after-check" | "native-retained-source" => drop(source_service.take()),
                    "native-cancel-ready" | "native-retained-cancel" => (),
                    _ => unreachable!(),
                }
                if case == "native-normal" {
                    tokio::select! {
                        result = &mut drive => panic!("driver ended before encrypted refusal/ACK: {result:?}"),
                        () = wait_until(|| std::fs::read("/native-peer-step").unwrap() == b"unavailable-acknowledged\n") => (),
                    }
                    assert_eq!(observations::fixture_checks(), 1);
                    assert_eq!(retained::fixture_check_counts(false), (1, 1));
                    assert_eq!(fixture_counts(false), (2, 2));
                    assert_eq!(std::fs::read("/prompt-step").unwrap(), b"acknowledged\n");
                } else if !matches!(case.as_str(), "native-cancel-ready" | "native-retained-cancel") {
                    assert!(timeout(Duration::from_secs(8), &mut drive).await
                        .expect("context loss must stop the actual prompt").is_err());
                }
            }
            drop(drive);
            let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
            let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
            assert_eq!(exits.len(), 2);
            assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
                && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))),
                "unclassified actual source/cleanup failure: {exits:?}");
            let expected = if counter_refused || exits.iter().any(|(source, _)| source.is_some()) {
                NativeProfileCleanupStateV1::CleanupFailed
            } else { NativeProfileCleanupStateV1::Joined };
            assert_eq!(cleanup, Ok(expected));
            assert_eq!(supervisor.cleanup_state(), expected);
            let (started, reaped, killed) = observations::fixture_counts(false);
            let admitted = u32::from(!counter_refused);
            assert_eq!((started, reaped), (admitted, admitted));
            #[cfg(feature = "native-linux-core-attempt-composition-tests")]
            assert_eq!(super::super::super::super::unlock_attempt::fixture_counts(false), (1, 1, admitted),
                "actual retained counter worker must join and consume exactly once before any prompt");
            assert_eq!(observations::fixture_checks(), u32::from(case == "native-normal" || retained_case));
            assert_eq!(retained::fixture_check_counts(false),
                (u32::from(case == "native-normal" || retained_case), u32::from(case == "native-normal")));
            if case == "native-normal" || retained_case {
                assert_eq!(killed, 0, "checked prompt completed and exited zero");
            } else {
                assert_eq!(std::fs::read("/native-peer-step").unwrap().len(), 0);
                if counter_refused {
                    assert_eq!(killed, 0);
                } else if case != "native-wrong-password" {
                    assert_eq!(killed, 1, "retained prompt must be killed and actually reaped");
                }
            }
            drop(supervisor);
            assert!(attachment.is_closed());
            let requests = if case == "native-normal" { 2 } else { 1 };
            assert_eq!(fixture_counts(false), (requests, requests));
            if case == "native-normal" {
                assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD",
                    "a second request must not start another authentication transaction");
            }
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let status = attachment.poll_exit().unwrap().unwrap();
            assert!(status.signal() == Some(9) || status.code() == Some(71));
            wait_until(|| bootstrap.released(0) && source.released(0)).await;
            wait_until(|| competitor.select(ProfileSlotV1::One).is_ok()).await;
            competitor.deselect().unwrap();
            drop(source_service);
            drop(bootstrap_service);
        })).await;
        retained::fixture_hold_consumption(false);
        println!("owned native credential composition passed; exact direct children reaped");
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    fn diagnostic_gui_phase(input: impl std::io::Read) -> &'static str {
        let mut bytes = Vec::with_capacity(64);
        if input.take(64).read_to_end(&mut bytes).is_err() {
            return "gtk-unknown";
        }
        [
            "gtk-unlock-stop",
            "gtk-unlock-sent",
            "gtk-unlock-accepted",
            "gtk-unlock-terminal",
            "gtk-unlock-consume",
            "gtk-unlock-await-view",
            "gtk-unlock-read",
            "gtk-unlock-retire",
            "gtk-unlock-await-ack",
            "gtk-lock-requesting",
            "gtk-lock-pending",
            "gtk-display-closed",
            "gtk-display-checked",
            "gtk-display-loss-observed",
            "gtk-observation",
            "gtk-other",
            "gtk-closed",
            "gtk-borrowed",
        ]
        .into_iter()
        .find(|phase| bytes == phase.as_bytes())
        .unwrap_or("gtk-unknown")
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    #[test]
    fn gui_phase_diagnostic_is_bounded_and_never_forwards_unknown_content() {
        for good in ["gtk-unlock-accepted", "gtk-unlock-await-ack", "gtk-closed"] {
            assert_eq!(diagnostic_gui_phase(good.as_bytes()), good);
        }
        for bad in [
            b"".as_slice(),
            b"gtk-unlock-accepted\nprivate suffix",
            b"private prefix gtk-unlock-await-ack",
            b"\xff",
        ] {
            assert_eq!(diagnostic_gui_phase(bad), "gtk-unknown");
        }
        let mut oversized = std::io::Cursor::new([b'x'; 128]);
        assert_eq!(diagnostic_gui_phase(&mut oversized), "gtk-unknown");
        assert_eq!(oversized.position(), 64);
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    async fn custody_released() {
        let connection = zbus::Connection::session().await.unwrap();
        let proxy = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
        let name = format!("org.wobbegong.Repository.h{}", "6e".repeat(32));
        timeout(Duration::from_secs(3), async {
            while proxy
                .name_has_owner(name.as_str().try_into().unwrap())
                .await
                .unwrap()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("actual selected custody handle must be released");
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    #[derive(Debug, Eq, PartialEq)]
    enum DisplayRetirement {
        GuiObserved,
        ForcedAfterLoss,
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    fn display_retirement(
        require_gui: bool,
        step: &[u8],
        loss: &[u8],
        status: std::process::ExitStatus,
    ) -> Option<DisplayRetirement> {
        if loss != b"display-closed\n" {
            return None;
        }
        if step == b"gtk-retired\n" && (status.signal() == Some(9) || status.code() == Some(0)) {
            return Some(DisplayRetirement::GuiObserved);
        }
        // The only alternative is actual loss followed by exact-child kill
        // and reaping, checked by the caller before this classification. A
        // diagnostic label, ordinary exit or marker alone is not sufficient.
        if !require_gui && status.signal() == Some(9) {
            return Some(DisplayRetirement::ForcedAfterLoss);
        }
        None
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    #[test]
    fn display_retirement_requires_exact_loss_and_actual_terminal_outcome() {
        use std::os::unix::process::ExitStatusExt;
        for require_gui in [false, true] {
            for step in [
                b"gtk-retired\n".as_slice(),
                b"unlocked-acknowledged\n",
                b"gtk-retired\nextra",
                b"",
            ] {
                for loss in [
                    b"display-closed\n".as_slice(),
                    b"gtk-display-loss-observed",
                    b"display-closed\nextra",
                    b"",
                ] {
                    for raw in [0, 9, 15, 71 << 8] {
                        let actual = display_retirement(
                            require_gui,
                            step,
                            loss,
                            std::process::ExitStatus::from_raw(raw),
                        );
                        let expected = if loss == b"display-closed\n"
                            && step == b"gtk-retired\n"
                            && matches!(raw, 0 | 9)
                        {
                            Some(DisplayRetirement::GuiObserved)
                        } else if !require_gui && loss == b"display-closed\n" && raw == 9 {
                            Some(DisplayRetirement::ForcedAfterLoss)
                        } else {
                            None
                        };
                        assert_eq!(actual, expected);
                    }
                }
            }
        }
    }

    #[cfg(all(
        feature = "native-linux-core-credential-composition-tests",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    #[allow(clippy::too_many_lines)] // One bounded end-to-end ownership and cleanup witness.
    async fn joined_credential_unlock_case(case: &str) {
        use super::super::super::super::attached_profiles::fixture_prompt_dispatch_counts;
        use super::super::super::super::unlock_context as retained;
        use super::super::super::super::unlock_prompt as observations;
        use crate::integration_evidence::NativeFirstDeviceSessionV1;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        use wobbegong_secure_repository::RepositoryProfile;
        use wobbegong_secure_repository_linux::{
            NativeProfileRegistryV1, NativeRepositoryConfig, SecretStoreHandle,
        };
        assert!(matches!(
            case,
            "native-unlock"
                | "native-unlock-lock"
                | "native-unlock-storage"
                | "native-unlock-account"
                | "native-unlock-source"
                | "native-unlock-idle"
                | "native-unlock-cancel"
                | "native-unlock-missing-key"
                | "native-unlock-content"
                | "native-unlock-content-journal"
                | "native-unlock-content-catalogue"
                | "native-unlock-content-lock"
                | "native-unlock-content-source"
                | "native-unlock-content-invitation-offer"
                | "native-unlock-content-invitation-response"
                | "native-unlock-content-invitation-cancel"
                | "native-unlock-content-invitation-source"
                | "native-unlock-gtk-content"
                | "native-unlock-gtk-content-lock"
                | "native-unlock-gtk-content-source"
                | "native-unlock-gtk-content-display"
                | "native-unlock-gtk-content-display-stepped"
                | "native-unlock-gtk-content-catalogue"
                | "native-unlock-gtk-content-messages"
                | "native-unlock-gtk-content-expiry"
                | "native-unlock-gtk-content-manual-lock"
                | "native-unlock-gtk-content-literal"
                | "native-unlock-gtk-content-expiry-paint"
                | "native-unlock-gtk"
                | "native-unlock-gtk-lock"
                | "native-unlock-gtk-display-close"
                | "native-unlock-gtk-reentrant-display"
                | "native-unlock-gtk-display-close-stepped"
                | "native-unlock-gtk-reentrant-display-stepped"
                | "native-unlock-gtk-manual-lock"
                | "native-unlock-gtk-manual-lock-display"
                | "native-unlock-gtk-manual-lock-display-stepped"
                | "native-unlock-gtk-reunlock"
                | "native-unlock-gtk-reunlock-cooldown"
        ));
        assert!(
            !(case == "native-unlock-content-journal"
                || case.starts_with("native-unlock-content-invitation-"))
                || cfg!(feature = "native-linux-contact-ceremony-prompt-evidence")
        );
        assert_eq!(
            std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap(),
            "unix:path=/custody/bus"
        );
        let _serial = PROFILE_TEST.lock().unwrap();
        fixture_counts(true);
        observations::fixture_counts(true);
        retained::fixture_check_counts(true);
        retained::fixture_completed_scopes(true);
        #[cfg(feature = "native-linux-core-attempt-composition-tests")]
        super::super::super::super::unlock_attempt::fixture_counts(true);
        retained::fixture_hold_consumption(false);
        fixture_prompt_dispatch_counts(true);
        SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
        let local = LocalSet::new();
        local.run_until(Box::pin(async {
            let files = Files::new();
            let config = NativeRepositoryConfig::new(files.path("one.db"),
                SecretStoreHandle::from_opaque_bytes([0x6e; 32]).unwrap(), RepositoryProfile::new(1, 1).unwrap()).unwrap();
            let mut seed = NativeFirstDeviceSessionV1::locked();
            let identity = seed.create(config.clone()).await.unwrap();
            if content::is_case(case) {
                Box::pin(content::seed(&files, &mut seed, case)).await;
            }
            seed.lock();
            drop(seed);
            custody_released().await;
            let mut reopened = NativeFirstDeviceSessionV1::locked();
            timeout(Duration::from_secs(3), reopened.unlock(config.clone())).await
                .expect("seed-reopen-timeout").unwrap();
            if content::is_case(case) {
                content::verify_reopened(&mut reopened, case).await;
            }
            reopened.lock();
            drop(reopened);
            custody_released().await;
            let second = files.path("two.db");
            std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&second).unwrap()
                .write_all(b"synthetic unselected profile").unwrap();
            let registry = NativeProfileRegistryV1::new([
                Some((config.clone(), ProfileSlotIntentV1::OpenExisting)),
                Some((NativeRepositoryConfig::new(second, SecretStoreHandle::from_opaque_bytes([0x6f; 32]).unwrap(),
                    RepositoryProfile::new(1, 1).unwrap()).unwrap(), ProfileSlotIntentV1::OpenExisting)), None, None]).unwrap();
            let mut competitor = registry.attach().unwrap();
            let custody_bus = zbus::Connection::session().await.unwrap();
            let service_control = zbus::Proxy::new(&custody_bus, "org.freedesktop.secrets", "/org/freedesktop/secrets",
                "org.wobbegong.TestSecretService").await.unwrap();
            if case == "native-unlock-missing-key" {
                service_control.call::<_, _, ()>("SetMode", &("missing",)).await.unwrap();
            }
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let mut source_service = Some(source_service);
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
            let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
            let counter = crate::integration_evidence::NativeAuthenticationAttemptServiceV1::from_directory(
                File::open(socket.parent().unwrap()).unwrap(), "socket").unwrap();
            let repeated = matches!(case, "native-unlock-gtk-reunlock" | "native-unlock-gtk-reunlock-cooldown");
            let manual_lock = matches!(case, "native-unlock-gtk-manual-lock" | "native-unlock-gtk-content-manual-lock");
            if repeated {
                supervisor.configure_repeatable_unlock_prompt(counter, staged_artifact("/test"), staged_artifact("/worker"),
                    staged_artifact("/exec-helper"), desktop.clone(),
                    (staged_digest("/usr/lib/security/pam_unix.so"), staged_digest("/usr/bin/unix_chkpwd"))).unwrap();
            } else {
                supervisor.configure_unlock_attempt_service(counter).unwrap();
                supervisor.configure_unlock_prompt(staged_artifact("/test"), staged_artifact("/worker"), staged_artifact("/exec-helper"),
                    desktop.clone(), (staged_digest("/usr/lib/security/pam_unix.so"), staged_digest("/usr/bin/unix_chkpwd"))).unwrap();
            }
            supervisor.enable_authenticated_unlock_on_trusted_desktop(desktop).unwrap();
            // Existing unlock controls retain their five-second idle cut. The
            // four longer content scripts select thirty seconds initially,
            // inside their separate 45-second runner cap. Neither native
            // reads nor observations renew this original completion-time window.
            let idle = Duration::from_secs(if content::is_case(case) { 30 } else { 5 });
            let activity = std::rc::Rc::new(std::cell::Cell::new((0u16, 0u16)));
            let drive_activity = activity.clone();
            let mut inner = Box::pin(supervisor.run_peer_renderer_fixture(&local, idle,
                (source_bus.connect().await, source_uid)));
            // Observe exactly the original future's polls, including Pending.
            // Owning `inner` in the closure preserves driver-drop cleanup.
            let mut drive = Box::pin(std::future::poll_fn(move |context| {
                let began = std::time::Instant::now();
                let result = std::future::Future::poll(inner.as_mut(), context);
                let elapsed = u16::try_from(began.elapsed().as_millis().min(10000)).unwrap();
                let (total, longest) = drive_activity.get();
                drive_activity.set((total.saturating_add(elapsed).min(10000), longest.max(elapsed)));
                result
            }));
            // The parent starts its unchanged short accept clock after setup.
            // No GUI request has been driven yet; all runtime clocks remain live.
            if matches!(case, "native-unlock-gtk-content" | "native-unlock-gtk-content-lock" | "native-unlock-gtk-content-source" | "native-unlock-gtk-content-display-stepped" | "native-unlock-gtk-content-expiry-paint" | "native-unlock-gtk-content-literal") {
                std::fs::write("/native-peer-step", b"joined-driver-ready\n").unwrap();
                wait_until_labeled(
                    || std::fs::read("/prompt-release").unwrap() == b"joined-driver-ack\n",
                    "joined-driver-ready-timeout",
                ).await;
                std::fs::write("/native-peer-step", b"").unwrap();
                std::fs::write("/prompt-release", b"").unwrap();
            }
            tokio::select! {
                result = &mut drive => {
                    // Fixed source locations classify early fixture failure;
                    // do not forward a child transcript or private state.
                    assert_ne!(retained::fixture_counts(false).0, 0,
                        "joined driver ended before retaining the unlock context");
                    assert_ne!(fixture_prompt_dispatch_counts(false).0, 0,
                        "joined driver ended before dispatching the unlock prompt");
                    panic!("joined driver ended before credential check: {result:?}");
                },
                () = wait_until_labeled(|| std::fs::read("/prompt-step").unwrap() == b"worker-checked\n", "joined-prompt-timeout") => (),
            }
            assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD");
            assert_eq!(std::fs::read("/native-peer-step").unwrap().len(), 0);
            assert_eq!(retained::fixture_completed_scopes(false), 0);
            assert!(competitor.select(ProfileSlotV1::One).is_err());
            let phase_began = std::time::Instant::now();
            // First observations after release, in milliseconds; 10001 means
            // unseen. These bounded historical timings never renew a deadline
            // or count as a protocol/native completion witness.
            let mut phase_timings = [10001u16; 4];
            let mut native_timings = [10001u16; 2];
            activity.set((0, 0));
            std::fs::write("/prompt-release", b"continue\n").unwrap();
            if case != "native-unlock-missing-key" {
                // Opening/Unlock ACK and the subsequent subscription/duplicate
                // request are different exchanges. Bound each fixture phase;
                // neither wait resets a core, authentication or native clock.
                for final_phase in [false, true] {
                    tokio::select! {
                        result = &mut drive => panic!("joined driver ended before unlocked view/ACK: {result:?}"),
                        result = timeout(Duration::from_secs(5), async {
                            loop {
                                let old_timings = (phase_timings, native_timings);
                                let counts = retained::fixture_check_counts(false);
                                for (index, count) in [counts.0, counts.1].into_iter().enumerate() {
                                    if count == 1 && native_timings[index] == 10001 {
                                        native_timings[index] = u16::try_from(
                                            phase_began.elapsed().as_millis().min(10000)).unwrap();
                                    }
                                }
                                let gui = File::open("/native-peer-phase")
                                    .map_or("gtk-unknown", diagnostic_gui_phase);
                                if let Some(index) = ["gtk-unlock-accepted", "gtk-unlock-await-view",
                                    "gtk-unlock-await-ack", "gtk-observation"]
                                    .iter().position(|phase| *phase == gui)
                                    && phase_timings[index] == 10001
                                {
                                    phase_timings[index] = u16::try_from(
                                        phase_began.elapsed().as_millis().min(10000)).unwrap();
                                }
                                if old_timings != (phase_timings, native_timings) {
                                    let (active, longest) = activity.get();
                                    std::fs::write("/native-peer-timing", format!(
                                        "unlock-timing-ms {phase_timings:?}\nnative-step-timing-ms [{}, {}, {active}, {longest}]\n",
                                        native_timings[0], native_timings[1])).unwrap();
                                }
                                let step = std::fs::read("/native-peer-step").unwrap();
                                let acknowledged = if final_phase {
                                    step == b"unlocked-acknowledged\n"
                                } else {
                                    matches!(step.as_slice(), b"unlocked-view-ack\n" | b"observation-queued\n"
                                        | b"unlocked-observation-accepted\n" | b"unlocked-observation-ack\n"
                                        | b"unlocked-acknowledged\n")
                                };
                                if acknowledged { break; }
                                sleep(Duration::from_millis(10)).await;
                            }
                        }) => if result.is_err() {
                            let phase = if final_phase { "joined-observation-timeout" } else { "joined-unlock-view-timeout" };
                            let stage = match retained::fixture_check_counts(false) {
                                (0, 0) => "check-not-retained",
                                (1, 0) => "opening-not-consumed",
                                (1, 1) => "opening-consumed",
                                _ => "unexpected-check-count",
                            };
                            let gui = File::open("/native-peer-phase")
                                .map_or("gtk-unknown", diagnostic_gui_phase);
                            panic!("{phase} {stage} {gui}\nunlock-timing-ms {phase_timings:?}");
                        },
                    }
                }
                assert_eq!(retained::fixture_check_counts(false), (1, 1));
                assert_eq!(fixture_counts(false), (1, 0));
                let proxy = zbus::fdo::DBusProxy::new(&custody_bus).await.unwrap();
                let name = format!("org.wobbegong.Repository.h{}", "6e".repeat(32));
                assert!(proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap(), "real custody must remain held after ACK");
                if content::is_case(case) {
                    let prepared = content::invitation_interruption(case).then(|| {
                        crate::integration_evidence::recovery_faults::arm(
                            crate::integration_evidence::recovery_faults::Point::ContactInvitePrepared)
                    });
                    std::fs::write("/prompt-release", b"read-content\n").unwrap();
                    if let Some((guard, mut reached)) = prepared {
                        tokio::select! {
                            result = &mut drive => panic!("invitation driver ended before prepared cut: {result:?}"),
                            result = timeout(Duration::from_secs(8), &mut reached) => {
                                result.expect("prepared invitation checkpoint timed out")
                                    .expect("prepared invitation checkpoint disappeared");
                            },
                        }
                        tokio::select! {
                            result = &mut drive => panic!("invitation driver ended before accepted witness: {result:?}"),
                            () = wait_until_labeled(
                                || std::fs::read("/native-peer-step").unwrap() == b"invitation-pending\n",
                                "prepared-invitation-accepted-timeout") => (),
                        }
                        assert!(proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap(),
                            "prepared invitation must retain actual custody before the loss cut");
                        if case == "native-unlock-content-invitation-cancel" {
                            // Native login1-lock cancellation, not a typed client Lock/ACK.
                            source.locked.store(true, Ordering::SeqCst);
                        } else {
                            drop(source_service.take());
                        }
                        // Pause never resumes when this guard drops. Continue polling
                        // below so original owner checks retire its pending future.
                        drop(guard);
                    } else {
                        tokio::select! {
                            result = &mut drive => panic!("{} driver ended before content delivery: {result:?}",
                                super::super::super::super::client_content::fixture_phase()),
                            () = content::wait_completed(case) => (),
                        }
                        assert!(proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap());
                    }
                }
                match case {
                    "native-unlock-lock" | "native-unlock-gtk-lock" | "native-unlock-content-lock"
                    | "native-unlock-gtk-content-lock" => source.locked.store(true, Ordering::SeqCst),
                    "native-unlock-account" => source.account_case.store(1, Ordering::SeqCst),
                    "native-unlock-storage" => pool.close(),
                    "native-unlock-source" | "native-unlock-content-source"
                    | "native-unlock-gtk-content-source" => drop(source_service.take()),
                    "native-unlock-gtk-display-close" | "native-unlock-gtk-reentrant-display"
                    | "native-unlock-gtk-display-close-stepped" | "native-unlock-gtk-reentrant-display-stepped"
                    | "native-unlock-gtk-content-display" | "native-unlock-gtk-content-display-stepped" => {
                        std::fs::write("/prompt-release", b"retire\n").unwrap();
                    }
                    "native-unlock-gtk-manual-lock" | "native-unlock-gtk-content-manual-lock" | "native-unlock-gtk-manual-lock-display"
                    | "native-unlock-gtk-manual-lock-display-stepped"
                    | "native-unlock-gtk-reunlock" | "native-unlock-gtk-reunlock-cooldown" => {
                        std::fs::write("/prompt-release", b"lock\n").unwrap();
                    }
                    _ => (),
                }
                if manual_lock || repeated {
                    tokio::select! {
                        result = &mut drive => panic!("joined driver ended before manual lock ACK: {result:?}"),
                        () = wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"locked-acknowledged\n", "joined-manual-lock-timeout") => (),
                    }
                    // GTK's checked view/ACK does not by itself prove custody
                    // release. Observe the actual service and retired source.
                    assert!(!proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap(), "manual Lock must release actual custody before its ACK");
                    custody_released().await;
                    assert_eq!(fixture_counts(false), (1, 1));
                    assert!(source.released(0));
                    let retired = SOURCE_EXITS.with(|exits| exits.borrow().clone());
                    assert_eq!(retired.len(), 1);
                    assert_eq!(retired[0], (None, None));
                    assert!(competitor.select(ProfileSlotV1::One).is_err(), "fresh locked owner keeps the selected slot");
                    assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCD", "Lock must not authenticate again");
                    if repeated {
                        if case == "native-unlock-gtk-reunlock" {
                            // The actual first debit happened before the first
                            // prompt. Wait longer than the unchanged 30s cooldown
                            // with this same locked driver continuously polled.
                            tokio::select! {
                                result = &mut drive => panic!("locked driver ended during cooldown: {result:?}"),
                                () = tokio::time::sleep(Duration::from_secs(31)) => (),
                            }
                        }
                        assert_eq!(observations::fixture_counts(false), (1, 1, 0));
                        #[cfg(feature = "native-linux-core-attempt-composition-tests")]
                        assert_eq!(super::super::super::super::unlock_attempt::fixture_counts(false), (1, 1, 1));
                        assert!(!proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap());
                        std::fs::write("/prompt-step", b"").unwrap();
                        std::fs::write("/prompt-release", b"unlock-again\n").unwrap();
                        if case == "native-unlock-gtk-reunlock" {
                            tokio::select! {
                                result = &mut drive => panic!("driver ended before fresh credential check: {result:?}"),
                                () = wait_until_labeled(|| std::fs::read("/prompt-step").unwrap() == b"worker-checked\n", "joined-prompt-timeout") => (),
                            }
                            assert_eq!(std::fs::read("/pam-events").unwrap(), b"APCDAPCD", "second actual PAM ceremony required");
                            assert_eq!(observations::fixture_counts(false), (2, 1, 0));
                            assert!(!proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap(), "fresh prompt result alone cannot open custody");
                            std::fs::write("/prompt-release", b"continue\n").unwrap();
                            tokio::select! {
                                result = &mut drive => panic!("driver ended before fresh unlock ACK: {result:?}"),
                                () = wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"reunlocked-acknowledged\n", "joined-final-ack-timeout") => (),
                            }
                            assert!(proxy.name_has_owner(name.as_str().try_into().unwrap()).await.unwrap());
                            assert_eq!(retained::fixture_check_counts(false), (2, 2));
                            assert_eq!(fixture_counts(false), (2, 1));
                        }
                    }
                }
                if matches!(case, "native-unlock-gtk-manual-lock-display-stepped"
                    | "native-unlock-gtk-display-close-stepped" | "native-unlock-gtk-reentrant-display-stepped") {
                    // Complement the concurrent case; do NOT replace it. Keep
                    // the existing driver owned but unpolled only while GTK
                    // synchronously closes its display and runs all original
                    // retirement assertions. Core/native/idle clocks continue.
                    wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"gtk-retired\n",
                        "joined-stepped-display-timeout").await;
                }
                if case == "native-unlock-gtk-content-display-stepped" {
                    // Complement concurrent message-paint loss. The same native
                    // driver is retained, unpolled only during synchronous GTK
                    // revocation/clearing. No clock, owner or output is renewed.
                    wait_until_labeled(|| std::fs::read("/native-peer-step").unwrap() == b"content-retired\n",
                        "joined-stepped-display-timeout").await;
                }
            }
            if !matches!(case, "native-unlock" | "native-unlock-cancel" | "native-unlock-gtk" | "native-unlock-gtk-reunlock") && !manual_lock && !content::completes_read(case) {
                assert!(timeout(Duration::from_secs(8), &mut drive).await.expect("live unlock loss must close actual owners").is_err());
            }
            drop(drive);
            let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await;
            let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
            assert_eq!(exits.len(), if manual_lock || repeated { 3 } else { 2 });
            assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
                && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))));
            // A started missing-key opening deliberately fences its registry.
            // Joined task destruction cannot turn that poisoned selection into
            // a reusable clean detach or erase its cleanup failure.
            assert_eq!(registry.is_closed(), case == "native-unlock-missing-key");
            let expected = if registry.is_closed() || exits.iter().any(|(source, _)| source.is_some()) {
                NativeProfileCleanupStateV1::CleanupFailed } else { NativeProfileCleanupStateV1::Joined };
            assert_eq!(cleanup, Ok(expected));
            drop(supervisor);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let status = attachment.poll_exit().unwrap().unwrap();
            if matches!(case, "native-unlock-gtk-display-close" | "native-unlock-gtk-reentrant-display"
                | "native-unlock-gtk-manual-lock-display" | "native-unlock-gtk-manual-lock-display-stepped"
                | "native-unlock-gtk-display-close-stepped" | "native-unlock-gtk-reentrant-display-stepped") {
                let gui = File::open("/native-peer-phase")
                    .map_or("gtk-unknown", diagnostic_gui_phase);
                let exit = match (status.signal(), status.code()) {
                    (Some(9), _) => "gtk-child-sigkill",
                    (_, Some(0)) => "gtk-child-zero",
                    (_, Some(71)) => "gtk-child-refused",
                    _ => "gtk-child-other-exit",
                };
                let outcome = display_retirement(case.ends_with("-stepped"),
                    &std::fs::read("/native-peer-step").unwrap(),
                    &std::fs::read("/native-display-loss").unwrap(), status);
                assert!(outcome.is_some(),
                    "joined-display-witness-missing {gui} {exit}");
                // Fixed post-reaping diagnostic only; all remaining custody,
                // source and independent-reopen assertions are still required.
                std::fs::OpenOptions::new().append(true).open("/native-peer-timing").unwrap()
                    .write_all(match outcome.unwrap() {
                        DisplayRetirement::GuiObserved => b"display-outcome gui-observed\n",
                        DisplayRetirement::ForcedAfterLoss => b"display-outcome forced-after-loss\n",
                    }).unwrap();
            } else {
                assert!(status.signal() == Some(9) || status.code() == Some(71));
            }
            let ceremonies = if case == "native-unlock-gtk-reunlock" { 2 } else { 1 };
            let invitation_output_conclusive = if content::is_case(case) {
                content::assert_retirement(case, status)
            } else { true };
            let requests = if repeated { 2 } else { 1 };
            assert_eq!(observations::fixture_counts(false), (ceremonies, ceremonies, 0));
            assert_eq!(observations::fixture_checks(), ceremonies);
            assert_eq!(retained::fixture_check_counts(false), (ceremonies, ceremonies * u32::from(case != "native-unlock-missing-key")));
            assert_eq!(retained::fixture_completed_scopes(false), ceremonies * u32::from(case != "native-unlock-missing-key"));
            assert_eq!(fixture_counts(false), (requests, requests));
            #[cfg(feature = "native-linux-core-attempt-composition-tests")]
            assert_eq!(super::super::super::super::unlock_attempt::fixture_counts(false), (requests, requests, ceremonies));
            wait_until_labeled(|| bootstrap.released(0) && source.released(0), "joined-source-retirement-timeout").await;
            custody_released().await;
            if case == "native-unlock-missing-key" {
                assert_eq!(competitor.select(ProfileSlotV1::One), Err(wobbegong_secure_repository_linux::ProfileRegistryErrorV1::Unavailable));
            } else {
                wait_until_labeled(|| competitor.select(ProfileSlotV1::One).is_ok(), "joined-profile-retirement-timeout").await;
                competitor.deselect().unwrap();
            }
            if case == "native-unlock-missing-key" {
                assert_eq!(std::fs::read("/native-peer-step").unwrap().len(), 0);
                service_control.call::<_, _, ()>("SetMode", &("normal",)).await.unwrap();
            }
            let mut independent = NativeFirstDeviceSessionV1::locked();
            independent.unlock(config).await.unwrap();
            let manifest = independent.manifest().await.unwrap();
            assert_eq!(manifest.identity_root(), identity.identity_root());
            assert_eq!(manifest.genesis_device(), identity.local_device());
            if content::is_case(case) {
                content::verify_reopened(&mut independent, case).await;
            }
            independent.lock();
            drop(independent);
            custody_released().await;
            assert_eq!(std::fs::metadata(files.path("one.db")).unwrap().permissions().mode() & 0o777, 0o600);
            drop(source_service);
            drop(bootstrap_service);
            // Check real scheduling only after all native cleanup and independent
            // reopen assertions. Successful authentication/opening still has to
            // exercise the prompt phase; an absent phase has no work to dispatch.
            let (working, empty) = fixture_prompt_dispatch_counts(false);
            assert!(working > 0, "actual prompt dispatch must remain exercised");
            assert_eq!(empty, 0, "empty prompt phases must not run full scoped checks");
            // Keep unknown output inconclusive, but finish all original cleanup
            // and independent reopen checks before refusing normal completion.
            assert!(invitation_output_conclusive,
                "prepared invitation output remains inconclusive after owner cleanup");
        })).await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_configuration_refusal_and_unpolled_run_never_spawn() {
        assert!(
            opted_in(),
            "private-login1 fixture must be explicitly enabled"
        );
        let _serial = PROFILE_TEST.lock().unwrap();
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                for case in 0..4 {
                    fixture_counts(true);
                    super::super::super::super::unlock_prompt::fixture_counts(true);
                    let files = Files::new();
                    let registry =
                        registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                    let bus = PrivateBus::start().await;
                    let (service, source, uid) = service(&bus).await;
                    let (controller, guard, ready) =
                        start_fixture(&local, bus.connect().await, uid);
                    ready.await.unwrap().unwrap();
                    let mut pool = StoragePoolV1::new().unwrap();
                    let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
                        child(),
                        pool.attach().unwrap(),
                        registry.attach().unwrap(),
                    );
                    let mut supervisor =
                        guard.retain_profile_supervisor(controller, &mut attachment);
                    let configure = |supervisor: &mut NativeProfileSupervisorV1<'_>, bad_pin| {
                        supervisor.configure_unlock_prompt(
                            artifact("wobbegong-authentication-held-prompt-fixture"),
                            artifact("wobbegong-client-profile-peer-fixture"),
                            artifact("wobbegong-client-session-peer-fixture"),
                            wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(
                                "/synthetic-unopened-display",
                            )
                            .unwrap(),
                            (if bad_pin { [0; 32] } else { [8; 32] }, [9; 32]),
                        )
                    };
                    if case == 0 {
                        assert!(configure(&mut supervisor, true).is_err());
                    } else {
                        configure(&mut supervisor, false).unwrap();
                        if case == 1 {
                            assert!(configure(&mut supervisor, false).is_err());
                        } else {
                            drop(supervisor.run_fixture(
                                &local,
                                Duration::from_secs(10),
                                (bus.connect().await, uid),
                                None,
                            ));
                            if case == 3 {
                                assert!(configure(&mut supervisor, false).is_err());
                            }
                        }
                    }
                    assert!(supervisor.fixture_attachment_closed());
                    assert_eq!(
                        supervisor.wait_cleanup(Duration::from_secs(5)).await,
                        Ok(NativeProfileCleanupStateV1::Joined)
                    );
                    assert_eq!(fixture_counts(false), (0, 0));
                    assert_eq!(
                        super::super::super::super::unlock_prompt::fixture_counts(false),
                        (0, 0, 0)
                    );
                    drop(supervisor);
                    assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                    assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                    wait_until(|| source.released(0)).await;
                    drop(service);
                }
            }))
            .await;
    }

    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_cancelled_borrows_retain_direct_child_cleanup() {
        run_mode(Cut::BorrowDropped, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_session_lock_stops_and_reaps_prompt() {
        run_mode(Cut::Locked, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_account_change_stops_and_reaps_prompt() {
        run_mode(Cut::AccountChanged, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_source_loss_stops_and_reaps_prompt() {
        run_mode(Cut::SourceLost, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_storage_loss_stops_and_reaps_prompt() {
        run_mode(Cut::StorageLost, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_chat_child_death_stops_and_reaps_prompt() {
        run_mode(Cut::ChildKilled, true).await;
    }
    #[tokio::test(flavor = "current_thread")]
    #[ignore = "requires own-build held prompt and explicit private-login1 opt-in"]
    async fn native_unlock_prompt_original_startup_limit_stops_and_reaps_prompt() {
        run_mode(Cut::PromptStartupExpired, true).await;
    }
}
