//! Real private counter boundaries; helper custody/account claims remain synthetic.
use super::*;
#[path = "native_abandonment_custody_counter_tests.rs"]
mod custody_tests;
const HELPER: &str = "integration_evidence::first_device::native_custody::lifecycle::profiles::tests::request_catalogue_tests::journal_requests::delivery_tests::abandonment_tests::delivery_tests::confirmation_tests::composition_tests::helper_native_abandonment_composition";

fn composition(fault: &str) {
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    if fault == "cooldown" {
        ledger.debit(fixture.uid, deadline()).unwrap();
    }
    let before = fixture.bytes();
    let mut child = OwnedChild(
        Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", HELPER, "--nocapture"])
            .env_clear()
            .env("WBG_PEER_SOCKET", fixture.root.join("socket"))
            .env("WBG_PEER_FAULT", fault)
            .uid(fixture.uid)
            .gid(fixture.gid)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    // A required actual connection also rules out a zero-test helper exit.
    let mut pending = Some(fixture.accept(&mut child));
    let mut owner = None;
    if fault.starts_with("pending-") || fault == "expiry" {
        stdfs::write(fixture.root.join("phase"), b"owned-test-accepted\n").unwrap();
    } else {
        let mut channel = ledger
            .begin_encrypted_peer_debit(pending.take().unwrap(), deadline())
            .unwrap();
        if fault == "post-debit-lock" {
            let end = deadline();
            while fixture.bytes() == before {
                assert_eq!(channel.poll_debit(&mut ledger), Ok(false));
                assert!(Instant::now() < end);
                std::thread::sleep(Duration::from_millis(1));
            }
            stdfs::write(fixture.root.join("phase"), b"owned-test-charged\n").unwrap();
            owner = Some(channel);
        } else {
            assert_eq!(
                drive(&mut channel, &mut ledger),
                if fault == "cooldown" {
                    Err(REFUSED)
                } else {
                    Ok(true)
                }
            );
        }
    }
    let end = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "fresh composition child: {fault}");
            break;
        }
        assert!(
            Instant::now() < end,
            "bounded fresh composition cleanup: {fault}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Some(mut channel) = owner {
        assert!(channel.poll_debit(&mut ledger).is_err());
    }
    let charged = fault.starts_with("commit-")
        || matches!(
            fault,
            "admitted"
                | "checked-lock"
                | "checked-account"
                | "post-debit-lock"
                | "legacy-account"
                | "retired"
                | "retired-lock"
                | "retired-account"
                | "retired-borrow"
                | "retired-snapshot"
                | "retiring-page-drop"
        );
    assert_eq!(
        fixture.bytes() != before,
        charged,
        "persisted debit: {fault}"
    );
    if charged || fault == "cooldown" {
        drop(ledger);
        assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    }
}

#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_checked_and_persisted_debit() {
    for fault in [
        "admitted",
        "checked-lock",
        "checked-account",
        "post-debit-lock",
    ] {
        composition(fault);
    }
}
#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_pending_original_losses() {
    for fault in [
        "pending-drop",
        "pending-lock",
        "pending-account",
        "pending-storage",
        "pending-source",
        "pending-child",
        "pending-foreign-child",
        "pending-foreign-desktop",
    ] {
        composition(fault);
    }
}
#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_cooldown_and_original_expiry() {
    for fault in ["cooldown", "expiry"] {
        composition(fault);
    }
}

#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_legacy_account_cannot_consent() {
    composition("legacy-account");
}

#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_retirement_preserves_original_restrictions() {
    for fault in [
        "retired",
        "retired-lock",
        "retired-account",
        "retired-borrow",
        "retired-snapshot",
        "retiring-page-drop",
        "pending-retirement",
    ] {
        composition(fault);
    }
}

#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_commit_original_dispatch() {
    for fault in [
        "commit-success",
        "commit-repeat",
        "commit-foreign-snapshot",
        "commit-after-success",
    ] {
        composition(fault);
    }
}
#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_commit_queued_losses() {
    for fault in [
        "commit-queued-drop",
        "commit-queued-account",
        "commit-queued-snapshot",
        "commit-dead-child",
        "commit-before-account",
    ] {
        composition(fault);
    }
}
#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_commit_storage_and_reply_losses() {
    for fault in [
        "commit-changed-store",
        "commit-buffered-drop",
        "commit-buffered-account",
        "commit-buffered-snapshot",
    ] {
        composition(fault);
    }
}

#[test]
#[ignore = "owned two-identity counter and exact source/host/peer artifacts required"]
fn fresh_composition_commit_rejects_substituted_replies() {
    for fault in ["commit-uncharged-reply", "commit-wrong-entry"] {
        composition(fault);
    }
}
