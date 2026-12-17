//! Public synthetic bytes only. Native cases require a separately owned root.

use super::*;
use pam_client2::ConversationHandler;
use std::cell::Cell;

fn password() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(b"public-fixture-password".to_vec())
}

#[test]
fn inputs_refuse_empty_nul_overlong_or_unbounded_usernames() {
    for username in [
        "",
        "root/user",
        "-user",
        "1user",
        "user.name",
        "usér",
        "a\0b",
        "a\nb",
    ] {
        assert_eq!(validate_input(username, &password()), Err(REFUSED));
    }
    assert!(validate_input(&"u".repeat(65), &password()).is_err());
    for bytes in [
        vec![],
        vec![0],
        b"a\0b".to_vec(),
        vec![b'a'; PASSWORD_LIMIT + 1],
    ] {
        assert_eq!(validate_input("fixture-user", &bytes), Err(REFUSED));
    }
    assert!(validate_input("_fixture-19", &vec![0xff; PASSWORD_LIMIT]).is_ok());
    assert!(validate_input(&"u".repeat(64), b"x").is_ok());
}

#[test]
fn bad_input_and_guard_refuse_before_any_pam_context_is_opened() {
    let calls = Cell::new(0);
    let mut guard = || {
        calls.set(calls.get() + 1);
        Err(REFUSED)
    };
    assert_eq!(
        transaction("fixture-user", Zeroizing::new(Vec::new()), &mut guard),
        Err(REFUSED)
    );
    assert_eq!(calls.get(), 0);
    assert_eq!(
        transaction("fixture-user", password(), &mut guard),
        Err(REFUSED)
    );
    assert_eq!(calls.get(), 1);
}

#[test]
fn original_deadline_never_extends_or_accepts_boundary_or_backward_time() {
    let start = Instant::now();
    let end = limit(start).unwrap();
    assert_eq!(end.duration_since(start), CEREMONY_LIMIT);
    assert!(check_time(start, end, start).is_ok());
    assert!(
        check_time(
            start,
            end,
            end.checked_sub(Duration::from_nanos(1)).unwrap()
        )
        .is_ok()
    );
    assert!(check_time(start, end, end).is_err());
    assert!(check_time(start, end, end + Duration::from_nanos(1)).is_err());
    assert!(check_time(start, start, start).is_err());
    assert!(
        check_time(
            start,
            end,
            start.checked_sub(Duration::from_nanos(1)).unwrap()
        )
        .is_err()
    );
    let older_intent = start + Duration::from_secs(5);
    assert_eq!(older_intent.min(end), older_intent);
}

#[test]
fn revocation_clones_are_irreversible_and_diagnostics_are_content_free() {
    let cancellation = NativePamCancellationV1(Arc::new(AtomicBool::new(false)));
    let other = cancellation.clone();
    assert!(cancellation.check().is_ok());
    other.cancel();
    assert!(cancellation.check().is_err());
    cancellation.cancel();
    assert!(other.check().is_err());
    assert_eq!(
        format!("{cancellation:?}"),
        "NativePamCancellationV1([REDACTED])"
    );
    assert_eq!(
        REFUSED.to_string(),
        "native authentication transaction unavailable"
    );
    assert_eq!(format!("{REFUSED:?}"), "NativePamTransactionErrorV1");
    assert!(std::error::Error::source(&REFUSED).is_none());
}

#[test]
fn process_observation_checks_both_sides_without_renewing_deadline_or_cancellation() {
    let start = Instant::now();
    let end = start + Duration::from_secs(1);
    for (before, after, cancel_before, cancel_during, observation_ok, expected, calls) in [
        (start, start, false, false, true, true, 1),
        (end, end, false, false, true, false, 0),
        (start, start, true, false, true, false, 0),
        (start, end, false, false, true, false, 1),
        (
            start,
            start.checked_sub(Duration::from_nanos(1)).unwrap(),
            false,
            false,
            true,
            false,
            1,
        ),
        (start, start, false, true, true, false, 1),
        (start, start, false, false, false, false, 1),
    ] {
        let cancellation = NativePamCancellationV1(Arc::new(AtomicBool::new(cancel_before)));
        let mut observations = 0;
        let observe = || {
            observations += 1;
            if cancel_during {
                cancellation.cancel();
            }
            if observation_ok { Ok(()) } else { Err(REFUSED) }
        };
        let mut times = [before, after].into_iter();
        let result =
            bounded_observation(start, end, &cancellation, observe, || times.next().unwrap());
        assert_eq!(result.is_ok(), expected);
        assert_eq!(observations, calls);
    }
}

#[test]
fn retired_worker_stays_retired_and_drop_revokes_outstanding_handles() {
    let cancellation = NativePamCancellationV1(Arc::new(AtomicBool::new(false)));
    let mut worker = NativePamWorkerV1 {
        process: None,
        started: Instant::now(),
        cancellation: cancellation.clone(),
    };
    assert_eq!(format!("{worker:?}"), "NativePamWorkerV1([REDACTED])");
    assert!(worker.check_environment().is_err());
    assert!(worker.check_environment().is_err());
    assert!(cancellation.check().is_err());
    drop(worker);
    assert!(cancellation.check().is_err());
}

#[test]
fn one_secret_response_is_required_and_cannot_be_rearmed_or_replayed() {
    let mut guard = || Ok(());
    let mut conv = conversation::Conversation::new(&mut guard);
    conv.arm(password()).unwrap();
    let response = conv.prompt_echo_off(c"ignored prompt").unwrap();
    assert_eq!(response.as_bytes(), &*password());
    conv.accepted().unwrap();
    assert!(conv.prompt_echo_off(c"another prompt").is_err());
    assert!(conv.accepted().is_err());
    assert!(conv.arm(password()).is_err());
}

#[test]
fn no_prompt_and_constructor_time_prompt_permanently_refuse() {
    for early_prompt in [false, true] {
        let mut guard = || Ok(());
        let mut conv = conversation::Conversation::new(&mut guard);
        if early_prompt {
            assert!(conv.prompt_echo_off(c"too early").is_err());
        } else {
            conv.arm(password()).unwrap();
        }
        assert!(conv.accepted().is_err());
        assert!(conv.arm(password()).is_err());
        assert!(conv.prompt_echo_off(c"late").is_err());
    }
}

#[test]
fn repeated_arm_drops_pending_secret_and_permanently_refuses() {
    let mut guard = || Ok(());
    let mut conv = conversation::Conversation::new(&mut guard);
    conv.arm(password()).unwrap();
    assert!(conv.arm(password()).is_err());
    assert!(conv.prompt_echo_off(c"prompt").is_err());
    assert!(conv.accepted().is_err());
}

#[test]
fn all_unexpected_conversation_classes_retire_before_or_after_answer() {
    for after_answer in [false, true] {
        for kind in 0..5 {
            let mut guard = || Ok(());
            let mut conv = conversation::Conversation::new(&mut guard);
            conv.arm(password()).unwrap();
            if after_answer {
                conv.prompt_echo_off(c"prompt").unwrap();
            }
            match kind {
                0 => {
                    assert!(conv.prompt_echo_on(c"username").is_err());
                }
                1 => conv.text_info(c"not displayed"),
                2 => conv.error_msg(c"not logged"),
                3 => {
                    assert!(conv.radio_prompt(c"question").is_err());
                }
                _ => {
                    assert!(conv.binary_prompt(0, b"public test").is_err());
                }
            }
            assert!(conv.accepted().is_err());
            assert!(conv.prompt_echo_off(c"late").is_err());
            assert!(conv.arm(password()).is_err());
        }
    }
}

#[test]
fn guard_loss_is_sticky_at_arm_answer_and_completion() {
    for stage in 0..3 {
        let current = Cell::new(true);
        let mut guard = || if current.get() { Ok(()) } else { Err(REFUSED) };
        let mut conv = conversation::Conversation::new(&mut guard);
        if stage > 0 {
            conv.arm(password()).unwrap();
        }
        if stage > 1 {
            conv.prompt_echo_off(c"prompt").unwrap();
        }
        current.set(false);
        match stage {
            0 => assert!(conv.arm(password()).is_err()),
            1 => assert!(conv.prompt_echo_off(c"prompt").is_err()),
            _ => assert!(conv.accepted().is_err()),
        }
        current.set(true);
        assert!(conv.accepted().is_err());
        assert!(conv.prompt_echo_off(c"late").is_err());
    }
}

#[test]
fn invalid_secret_arm_cannot_be_replaced_by_a_later_valid_secret() {
    for value in [vec![], vec![0], vec![b'a'; PASSWORD_LIMIT + 1]] {
        let mut guard = || Ok(());
        let mut conv = conversation::Conversation::new(&mut guard);
        assert!(conv.arm(Zeroizing::new(value)).is_err());
        assert!(conv.arm(password()).is_err());
    }
}

#[test]
fn authentication_and_account_flags_disallow_null_without_session_or_password_changes() {
    assert_eq!(
        FLAGS.bits(),
        (Flag::DISALLOW_NULL_AUTHTOK | Flag::SILENT).bits()
    );
    assert_eq!(
        PASSWORD_LIMIT + 1,
        pam_client2::pam_sys::PAM_MAX_RESP_SIZE as usize
    );
}

// No Context is opened until this checks the disposable chroot and namespace.
// This tests the private fixed transaction, NOT current-UID worker admission,
// pam_unix/unix_chkpwd behavior, real credentials or fresh-human authority.
fn synthetic_root() {
    use std::{fs, os::unix::fs::MetadataExt, path::Path};
    assert_eq!(
        std::env::var("WOBBEGONG_SYNTHETIC_PAM_V1").as_deref(),
        Ok("1")
    );
    assert_eq!(rustix::process::getuid().as_raw(), 0);
    assert_eq!(rustix::process::getpid().as_raw_nonzero().get(), 1);
    let mapping = fs::read_to_string("/proc/self/uid_map").unwrap();
    let fields: Vec<_> = mapping.split_whitespace().collect();
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[0], "0");
    assert_ne!(fields[1], "0");
    assert_eq!(fields[2], "1");
    assert_eq!(
        fs::read_link("/proc/self/exe").unwrap(),
        Path::new("/endpoint-test")
    );
    assert_eq!(fs::metadata("/").unwrap().uid(), 0);
    assert_eq!(
        fs::read("/synthetic-pam-root").unwrap(),
        b"wobbegong-owned-synthetic-pam-v1\n"
    );
    assert_eq!(fs::read("/etc/pam.d/wobbegong-local-auth-v1").unwrap(),
               b"auth required /usr/lib/security/pam_unix.so\naccount required /usr/lib/security/pam_unix.so\n");
    for absent in [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/pam.conf",
        "/etc/pam.d/other",
        "/usr/bin/unix_chkpwd",
    ] {
        assert!(fs::symlink_metadata(absent).is_err());
    }
}

fn events() -> Vec<u8> {
    use std::{fs::File, io::Read};
    let mut bytes = Vec::new();
    File::open("/pam-events")
        .unwrap()
        .take(65)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 64);
    bytes
}

#[test]
#[ignore = "requires owned synthetic PAM chroot; run scripts/run_native_pam_tests.py"]
fn native_synthetic_pam_transaction_matrix() {
    synthetic_root();
    for (user, expected, trace) in [
        ("success", true, "APCD"),
        ("authdeny", false, "APD"),
        ("accountdeny", false, "APCD"),
        ("accountexpired", false, "APCD"),
        ("newtoken", false, "APCD"),
        ("authincomplete", false, "APD"),
        ("accountincomplete", false, "APCD"),
        ("noprompt", false, "AD"),
        ("repeat", false, "APPD"),
        ("echoon", false, "APD"),
        ("info", false, "APD"),
        ("error", false, "APD"),
        ("changedauth", false, "APD"),
        ("changedservice", false, "APD"),
        ("changedaccount", false, "APCD"),
        ("accountprompt", false, "APCPD"),
    ] {
        std::fs::write("/pam-events", b"").unwrap();
        let mut guard = || Ok(());
        assert_eq!(
            transaction(user, password(), &mut guard).is_ok(),
            expected,
            "{user}"
        );
        assert_eq!(events(), trace.as_bytes(), "{user}");
    }
    std::fs::write("/pam-events", b"").unwrap();
    assert!(
        transaction(
            "success",
            Zeroizing::new(b"wrong-public-fixture".to_vec()),
            &mut || Ok(())
        )
        .is_err()
    );
    assert_eq!(events(), b"APD");

    // Every actual guard position, including after pam_end, rejects loss.
    for (stop, trace) in [
        (1, ""),
        (2, ""),
        (3, "APD"),
        (4, "APD"),
        (5, "APCD"),
        (6, "APCD"),
    ] {
        std::fs::write("/pam-events", b"").unwrap();
        let mut calls = 0;
        let mut guard = || {
            calls += 1;
            if calls >= stop { Err(REFUSED) } else { Ok(()) }
        };
        assert!(transaction("success", password(), &mut guard).is_err());
        assert_eq!(calls, stop);
        assert_eq!(events(), trace.as_bytes());
    }
    // Real delayed native returns cannot extend the original deadline.
    for (user, trace) in [("slowauth", "APD"), ("slowaccount", "APCD")] {
        std::fs::write("/pam-events", b"").unwrap();
        let start = Instant::now();
        let deadline = start + Duration::from_millis(40);
        let mut guard = || check_time(start, deadline, Instant::now());
        assert!(transaction(user, password(), &mut guard).is_err());
        assert!(Instant::now() >= deadline);
        assert_eq!(events(), trace.as_bytes());
    }
}
