// Private initial Unlock and fresh consent debits against the same protected ledger.
use super::*;

fn wait_recovered_seed(child: &mut OwnedChild) -> bool {
    // The real import/readback precedes all account/native admission. This
    // rendezvous starts no debit and cannot extend the original accept clock.
    let prepared_by = Instant::now() + Duration::from_secs(90);
    while stdfs::read("/native-peer-step").unwrap() != b"recovered-seeded\n" {
        if child.0.try_wait().unwrap().is_some() {
            return false;
        }
        assert!(Instant::now() < prepared_by, "bounded genuine recovered preparation");
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

fn wait_reopen(child: &mut OwnedChild, end: Instant) -> bool {
    while stdfs::read("/native-peer-step").unwrap() != b"reopen-authenticate\n" {
        if child.0.try_wait().unwrap().is_some() {
            return false;
        }
        assert!(Instant::now() < end, "bounded fresh GTK reopening");
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

fn charge_reopen(fixture: &Fixture, child: &mut OwnedChild, prior: &[u8]) -> Vec<u8> {
    assert_eq!(fixture.bytes(), prior, "retirement cannot refund or debit");
    stdfs::set_permissions("/prompt-case", Permissions::from_mode(0o644)).unwrap();
    stdfs::write("/prompt-case", b"entry-native-gated").unwrap();
    stdfs::set_permissions("/prompt-case", Permissions::from_mode(0o444)).unwrap();
    stdfs::write("/native-peer-step", b"reopen-ready\n").unwrap();
    let mut ledger = fixture.ledger();
    let fresh = fixture.accept(child);
    let mut channel = ledger.begin_encrypted_peer_debit(fresh, deadline()).unwrap();
    assert_eq!(drive(&mut channel, &mut ledger), Ok(true));
    drop(channel);
    let charged = fixture.bytes();
    assert_ne!(charged, prior, "fresh GTK unlock must charge the protected ledger");
    assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    assert_eq!(fixture.bytes(), charged);
    charged
}

#[allow(clippy::too_many_lines)] // Retain all original charge/refusal/cleanup witnesses together.
pub(super) fn run(case: &str) {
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
    let fixture = fixture();
    let mut ledger = fixture.ledger();
    ledger.provision(fixture.uid, deadline()).unwrap();
    let before = fixture.bytes();
    // New test backstop covers two ceremonies and the actual cooldown. Every
    // original request, pipe, prompt, worker and counter cap remains unchanged.
    let end = Instant::now() + Duration::from_secs(if reopen { 260 } else if recovered { 190 } else { 100 });
    let mut child = OwnedChild(
        Command::new("/native/deps/native-test")
            .args([
                NATIVE,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env_clear()
            .env("PATH", "/usr/bin")
            .env("WOBBEGONG_RUN_LOGIND_FIXTURE_TEST", "1")
            .env("WBG_PEER_SOCKET", fixture.root.join("socket"))
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custody/bus")
            .uid(fixture.uid)
            .gid(fixture.gid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let output = child.0.stdout.take().unwrap();
    let errors = child.0.stderr.take().unwrap();
    nonblocking(&output);
    nonblocking(&errors);
    if recovered && !wait_recovered_seed(&mut child) {
        wait_native(case, &mut child, output, errors, end);
        panic!("recovered owner ended before preparation");
    }
    if recovered {
        assert_eq!(fixture.bytes(), before, "preparation must not debit the protected ledger");
    }
    let first = fixture.accept(&mut child);
    let mut channel = ledger
        .begin_encrypted_peer_debit(first, deadline())
        .unwrap();
    assert_eq!(drive(&mut channel, &mut ledger), Ok(true));
    drop(channel);
    let first_at = Instant::now();
    let first_charge = fixture.bytes();
    assert_ne!(first_charge, before);
    assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    assert_eq!(fixture.bytes(), first_charge);
    while stdfs::read("/native-peer-step").unwrap() != b"abandonment-requested\n" {
        if child.0.try_wait().unwrap().is_some() {
            wait_native(case, &mut child, output, errors, end);
            panic!("native owner ended before its fresh abandonment request");
        }
        assert!(
            Instant::now() < end,
            "bounded supervised abandonment request"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(first_at.elapsed() >= Duration::from_secs(30), !cooldown);
    // Only this mapped-root fixture selects the already existing GTK automation
    // script. The fresh prompt cannot start until the actual second debit below.
    stdfs::set_permissions("/prompt-case", Permissions::from_mode(0o644)).unwrap();
    stdfs::write("/prompt-case", b"entry-abandon-confirm").unwrap();
    stdfs::set_permissions("/prompt-case", Permissions::from_mode(0o444)).unwrap();
    let second = fixture.accept(&mut child);
    let mut channel = ledger
        .begin_encrypted_peer_debit(second, deadline())
        .unwrap();
    assert_eq!(
        drive(&mut channel, &mut ledger),
        if cooldown { Err(REFUSED) } else { Ok(true) }
    );
    drop(channel);
    let second_at = Instant::now();
    let mut persisted = fixture.bytes();
    assert_eq!(persisted != first_charge, !cooldown);
    assert!(fixture.ledger().debit(fixture.uid, deadline()).is_err());
    assert_eq!(fixture.bytes(), persisted);
    if reopen {
        if !wait_reopen(&mut child, end) {
            wait_native(case, &mut child, output, errors, end);
            panic!("native owner ended before fresh GTK reopening");
        }
        assert!(second_at.elapsed() >= Duration::from_secs(30));
        persisted = charge_reopen(&fixture, &mut child, &persisted);
    }
    wait_native(case, &mut child, output, errors, end);
    fixture.ledger().check_health(deadline()).unwrap();
    assert_eq!(
        fixture.bytes(),
        persisted,
        "cleanup cannot refund either actual charge"
    );
    fixture.assert_no_connection();
}
