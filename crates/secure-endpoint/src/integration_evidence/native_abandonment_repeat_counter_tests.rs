//! Same protected ledger, two actual encrypted debits, unchanged real cooldown.
use super::*;

#[test]
#[ignore = "exact private ordinary-dispatch repeat custody fixture runner only"]
fn fresh_composition_custody_dispatch() {
    exercise("custody-dispatch");
}

#[test]
#[ignore = "exact private two-identity repeat custody and own-build fixture runner only"]
fn fresh_composition_custody_repeat() {
    exercise("custody-repeat");
}

#[test]
#[ignore = "exact private repeat custody namespace wrapper only"]
fn fresh_composition_custody_finish_strong() {
    exercise("custody-finish-strong");
}

#[test]
#[ignore = "exact private repeat custody namespace wrapper only"]
fn fresh_composition_custody_finish_weak() {
    exercise("custody-finish-weak");
}

#[test]
#[ignore = "exact private repeat custody namespace wrapper only"]
fn fresh_composition_custody_finish_locked() {
    exercise("custody-finish-locked");
}

fn exercise(fault: &str) {
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let mut before = fixture.bytes();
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
    // Separate fixture backstop covers two operations and the real cooldown.
    // No admitted request's ceiling, counter interval or allowance is changed.
    let end = Instant::now() + Duration::from_secs(110);
    let mut prior_debit: Option<Instant> = None;
    let repeated = matches!(fault, "custody-repeat" | "custody-dispatch");
    let markers = if repeated {
        ["ready", "ready-2"].as_slice()
    } else {
        ["ready"].as_slice()
    };
    for marker in markers {
        while !root.join(marker).exists() {
            assert!(child.0.try_wait().unwrap().is_none(), "repeat setup exited");
            assert!(Instant::now() < end, "bounded repeat setup");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(stdfs::read(root.join(marker)).unwrap(), b"ready\n");
        if let Some(previous) = prior_debit {
            assert!(previous.elapsed() >= Duration::from_secs(30));
        }
        let pending = fixture.accept(&mut child);
        let mut channel = ledger
            .begin_encrypted_peer_debit(pending, deadline())
            .unwrap();
        assert_eq!(drive(&mut channel, &mut ledger), Ok(true));
        prior_debit = Some(Instant::now());
        drop(channel);
        let after = fixture.bytes();
        assert_ne!(after, before);
        before = after;
        // This refusal must neither refund nor rewrite the consumed allowance.
        assert!(ledger.debit(fixture.uid, deadline()).is_err());
        assert_eq!(fixture.bytes(), before);
    }
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "actual repeat custody composition refused"
            );
            break;
        }
        assert!(Instant::now() < end, "bounded repeat completion");
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(
        stdfs::read(root.join("complete")).unwrap(),
        if repeated {
            b"reopened-two-abandoned\n".as_slice()
        } else {
            b"reopened-one-abandoned\n".as_slice()
        }
    );
    assert!(ledger.debit(fixture.uid, deadline()).is_err());
    drop(ledger);
    assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
}
