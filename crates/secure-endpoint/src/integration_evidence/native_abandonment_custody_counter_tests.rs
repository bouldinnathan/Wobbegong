//! Actual persistent operation; the account/consent prompts remain explicit fixtures.
use super::*;
#[path = "native_abandonment_repeat_counter_tests.rs"]
mod repeat_tests;

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_outcome() {
    custody("custody-outcome");
}

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_outcome_drop() {
    custody("custody-outcome-drop");
}

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_outcome_account() {
    custody("custody-outcome-account");
}

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_first() {
    custody("custody-first");
}

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_before_write() {
    custody("custody-before-write");
}

#[test]
#[ignore = "exact private two-identity, custody and own-build fixture runner only"]
fn fresh_composition_custody_after_write() {
    custody("custody-after-write");
}

fn custody(fault: &str) {
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    let root = fixture.root.join("custody");
    stdfs::create_dir(&root).unwrap();
    stdfs::set_permissions(&root, Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::chown(&root, Some(fixture.uid), Some(fixture.gid)).unwrap();
    let mut child = OwnedChild(
        Command::new("/usr/bin/python3")
            .args(["-B", "/app/native_abandonment_custody_fixture.py"])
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
    // Storage seeding precedes the renderer and its original request clocks.
    // This fixture backstop grants no additional time to any admitted operation.
    let end = Instant::now() + Duration::from_secs(30);
    while !root.join("ready").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "custody setup exited"
        );
        assert!(Instant::now() < end, "bounded custody setup");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(stdfs::read(root.join("ready")).unwrap(), b"ready\n");
    let pending = fixture.accept(&mut child);
    let mut channel = ledger
        .begin_encrypted_peer_debit(pending, deadline())
        .unwrap();
    assert_eq!(drive(&mut channel, &mut ledger), Ok(true));
    // The client requires EOF after its authenticated confirmation, as in the
    // original composition fixture. Retaining the socket would stall completion.
    drop(channel);
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "actual custody composition refused");
            break;
        }
        assert!(Instant::now() < end, "bounded custody completion");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_ne!(fixture.bytes(), before);
    assert_eq!(
        stdfs::read(root.join("complete")).unwrap(),
        if fault == "custody-before-write" {
            b"reopened-prepared\n".as_slice()
        } else {
            b"reopened-abandoned\n".as_slice()
        }
    );
    assert!(ledger.debit(fixture.uid, deadline()).is_err());
    drop(ledger);
    assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
}
