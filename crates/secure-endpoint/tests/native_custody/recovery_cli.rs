//! One private native harness run exercises the actual recovery executable.

use super::{config, harness_root, path, wait_for_handle_release};
use sha2::{Digest, Sha256};
use std::{
    fmt::Write as _,
    fs::OpenOptions,
    io::{BufRead, BufReader, Read, Write as _},
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Child, Command, Output, Stdio},
};
use wobbegong_secure_endpoint::{
    ExpiryBucket,
    integration_evidence::{
        ContactInviteRequestV1, NativeFirstDeviceSessionV1, OwnedContactPinRequestV1,
    },
};
use wobbegong_secure_identity::{InviteDirectionV1, verify_expiring_contact_v1};
use wobbegong_secure_repository_linux::SecretStoreHandle;

#[cfg(feature = "native-device-recovery-quic-evidence")]
#[path = "recovery_cli_quic.rs"]
mod quic;

const MARKER: &str = "native-recovery-cli.ready";
const MARKER_CONTENT: &[u8] = b"native-recovery-cli-v1\n";
const SOURCE_HANDLE: [u8; 32] = [221; 32];
const TARGET_HANDLE: [u8; 32] = [222; 32];
const PEER_HANDLE: [u8; 32] = [223; 32];
const NEXT_HANDLE: [u8; 32] = [224; 32];

fn hex(bytes: &[u8; 32]) -> String {
    let mut output = String::with_capacity(64);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").unwrap();
    }
    output
}

fn private_write(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn start(configuration: &Path, slot: &str, args: &[&str]) -> Child {
    Command::new("timeout")
        .args([
            "--preserve-status",
            "--kill-after=1s",
            "15s",
            env!("CARGO_BIN_EXE_wobbegong-device-recovery"),
        ])
        .arg("--config")
        .arg(configuration)
        .args(["--slot", slot])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("could not start the private recovery command")
}

fn run(configuration: &Path, slot: &str, args: &[&str], file: &[u8]) -> Output {
    let mut child = start(configuration, slot, args);
    child.stdin.take().unwrap().write_all(file).unwrap();
    child.wait_with_output().unwrap()
}

fn read_field(stdout: &mut impl BufRead, label: &str) -> String {
    let mut line = String::new();
    for _ in 0..8 {
        line.clear();
        assert_ne!(stdout.read_line(&mut line).unwrap(), 0);
        if let Some(value) = line.trim_end().strip_prefix(label) {
            return value.to_owned();
        }
    }
    panic!("the private interactive recovery command did not publish its expected field");
}

fn apply_authority(configuration: &Path, offer_path: &Path, grant_path: &Path, device: &str) {
    let mut requested = start(
        configuration,
        "2",
        &[
            "request-authority",
            "--offer-file",
            offer_path.to_str().unwrap(),
        ],
    );
    let mut stdout = BufReader::new(requested.stdout.take().unwrap());
    assert_eq!(read_field(&mut stdout, "Replacement device ID "), device);
    let offer = std::fs::read(offer_path).unwrap();
    let grant = accepted(run(
        configuration,
        "1",
        &["approve-authority", "--device", device],
        &offer,
    ));
    private_write(grant_path, &grant.stdout);
    let mut stdin = requested.stdin.take().unwrap();
    writeln!(stdin, "{}", grant_path.display()).unwrap();
    let digest = read_field(&mut stdout, "Reviewed authority grant SHA-256 ");
    writeln!(stdin, "{digest}").unwrap();
    drop(stdin);
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    accepted(requested.wait_with_output().unwrap());
    assert!(
        rest.lines()
            .any(|line| line == "Recovery authority active on this device.")
    );
}

fn accepted(output: Output) -> Output {
    assert!(
        output.status.success(),
        "private recovery command refused a valid step"
    );
    output
}

fn field(output: &[u8], label: &str) -> String {
    let text = std::str::from_utf8(output).unwrap();
    text.lines()
        .find_map(|line| line.strip_prefix(label))
        .expect("recovery command field missing")
        .to_owned()
}

#[tokio::test(flavor = "current_thread")]
async fn native_cli_roundtrip() {
    let Some(root) = harness_root() else { return };
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }

    let source = path(&root, "recovery-command-source.db");
    let target = path(&root, "recovery-command-target.db");
    let peer = path(&root, "recovery-command-peer.db");
    let next = path(&root, "recovery-command-next.db");
    let configuration = path(&root, "recovery-command.conf");
    let text = format!(
        "wobbegong.native-profile-launcher.v1\nclient=/private/wbg-fixture\nwayland=/private/wayland-0\nidle_seconds=60\nslot1=open-existing:1:1:{}:{}\nslot2=open-recovered:1:1:{}:{}\nslot3=open-existing:1:1:{}:{}\nslot4=open-recovered:1:1:{}:{}\n",
        hex(&SOURCE_HANDLE),
        source.display(),
        hex(&TARGET_HANDLE),
        target.display(),
        hex(&PEER_HANDLE),
        peer.display(),
        hex(&NEXT_HANDLE),
        next.display(),
    );
    private_write(&configuration, text.as_bytes());

    let mut owner = NativeFirstDeviceSessionV1::locked();
    let source_config = config(
        &source,
        SecretStoreHandle::from_opaque_bytes(SOURCE_HANDLE).unwrap(),
    );
    owner.create(source_config.clone()).await.unwrap();
    let account = owner.manifest().await.unwrap().identity_root();
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    let source_device = hex(&owner
        .manifest()
        .await
        .unwrap()
        .devices()
        .next()
        .unwrap()
        .0
        .to_bytes());
    owner.lock();
    wait_for_handle_release(SOURCE_HANDLE).await;

    let offer = accepted(run(&configuration, "2", &["new-offer"], &[]));
    let device = field(&offer.stderr, "Replacement device ID ");
    let resumed = accepted(run(&configuration, "2", &["resume-offer"], &[]));
    assert_eq!(
        resumed.stdout, offer.stdout,
        "resume changed the signed offer"
    );
    let proposed = accepted(run(&configuration, "1", &["source-review"], &offer.stdout));
    let code = field(&proposed.stdout, "Trusted account code ");
    assert_eq!(code, hex(&account.safety_code().to_bytes()));
    let wrong = "0".repeat(64);
    assert!(
        !run(
            &configuration,
            "1",
            &["approve", "--device", &wrong],
            &offer.stdout
        )
        .status
        .success()
    );
    let transfer = accepted(run(
        &configuration,
        "1",
        &["approve", "--device", &device],
        &offer.stdout,
    ));
    let repeated = accepted(run(
        &configuration,
        "1",
        &["approve", "--device", &device],
        &offer.stdout,
    ));
    assert_eq!(
        repeated.stdout, transfer.stdout,
        "the source reissued a different transfer"
    );

    let proposed = accepted(run(&configuration, "2", &["review"], &transfer.stdout));
    let digest = field(&proposed.stdout, "Reviewed transfer SHA-256 ");
    let displayed_root = field(&proposed.stdout, "Proposed account root ");
    assert_eq!(displayed_root, hex(&account.to_bytes()));
    for (candidate_code, candidate_digest) in [(&wrong, &digest), (&code, &wrong)] {
        assert!(
            !run(
                &configuration,
                "2",
                &[
                    "confirm",
                    "--account-code",
                    candidate_code,
                    "--review-sha256",
                    candidate_digest,
                ],
                &transfer.stdout
            )
            .status
            .success()
        );
    }
    assert!(!run(&configuration, "2", &["status"], &[]).status.success());
    accepted(run(
        &configuration,
        "2",
        &[
            "confirm",
            "--account-code",
            &code,
            "--review-sha256",
            &digest,
        ],
        &transfer.stdout,
    ));
    let status = accepted(run(&configuration, "2", &["status"], &[]));
    assert_eq!(
        field(&status.stdout, "Installed account root "),
        displayed_root
    );
    assert_eq!(field(&status.stdout, "Replacement device ID "), device);

    let next_offer = accepted(run(&configuration, "4", &["new-offer"], &[]));
    assert!(
        !run(&configuration, "2", &["source-review"], &next_offer.stdout)
            .status
            .success()
    );
    apply_authority(
        &configuration,
        &path(&root, "recovery-command-authority.offer"),
        &path(&root, "recovery-command-authority.grant"),
        &device,
    );
    let approved_peer = accepted(run(
        &configuration,
        "2",
        &["source-review"],
        &next_offer.stdout,
    ));
    assert_eq!(field(&approved_peer.stdout, "Trusted account code "), code);

    let mut peer_owner = NativeFirstDeviceSessionV1::locked();
    let peer_config = config(
        &peer,
        SecretStoreHandle::from_opaque_bytes(PEER_HANDLE).unwrap(),
    );
    peer_owner.create(peer_config.clone()).await.unwrap();
    let peer_history = peer_owner.identity_history().await.unwrap();
    let peer_manifest = peer_history.current_manifest().manifest();
    let peer_root = peer_manifest.identity_root();
    let peer_device = hex(&peer_manifest.devices().next().unwrap().0.to_bytes());
    let peer_invite = peer_owner
        .issue_contact_invite_v1(
            &ContactInviteRequestV1::new(
                ExpiryBucket::new(10).unwrap(),
                ExpiryBucket::new(11).unwrap(),
                InviteDirectionV1::Offer,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let verified_peer = verify_expiring_contact_v1(
        peer_root,
        peer_root.safety_code(),
        &peer_invite,
        InviteDirectionV1::Offer,
        10,
    )
    .unwrap();
    peer_owner.lock();
    wait_for_handle_release(PEER_HANDLE).await;
    let peer_devices = accepted(run(
        &configuration,
        "3",
        &["devices", "--include-account-key"],
        &[],
    ));
    let peer_key = field(&peer_devices.stdout, "Account public key ");
    assert_eq!(peer_key, hex(&peer_root.to_bytes()));

    owner.unlock(source_config).await.unwrap();
    owner
        .pin_contact_history_v2(
            &OwnedContactPinRequestV1::new(verified_peer, &peer_history, None).unwrap(),
        )
        .await
        .unwrap();
    let before = owner.identity_history().await.unwrap();
    let direction = InviteDirectionV1::Offer;
    let invite = owner
        .issue_contact_invite_v1(
            &ContactInviteRequestV1::new(
                ExpiryBucket::new(10).unwrap(),
                ExpiryBucket::new(11).unwrap(),
                direction,
            )
            .unwrap(),
        )
        .await
        .unwrap();
    let verified =
        verify_expiring_contact_v1(account, account.safety_code(), &invite, direction, 10).unwrap();
    owner.lock();
    wait_for_handle_release(SOURCE_HANDLE).await;

    let devices = accepted(run(&configuration, "1", &["devices"], &[]));
    assert!(
        String::from_utf8(devices.stdout)
            .unwrap()
            .lines()
            .any(|line| line == format!("{device} active"))
    );
    let signed = accepted(run(
        &configuration,
        "1",
        &["revoke", "--device", &device],
        &[],
    ));
    assert!(
        String::from_utf8(signed.stderr)
            .unwrap()
            .contains("Application by contacts is pending.")
    );
    let retried = accepted(run(
        &configuration,
        "1",
        &["revoke", "--device", &device],
        &[],
    ));
    assert_eq!(retried.stdout, signed.stdout);
    let export = [
        "export-revocation",
        "--contact-key",
        &peer_key,
        "--contact-device",
        &peer_device,
        "--lost-device",
        &device,
    ];
    let original_format = accepted(run(&configuration, "1", &export, &[]));
    let mut request = export.to_vec();
    request.push("--request-receipt");
    let notice = accepted(run(&configuration, "1", &request, &[]));
    assert_ne!(notice.stdout, signed.stdout);
    let retry_notice = accepted(run(&configuration, "1", &request, &[]));
    assert_eq!(retry_notice.stdout, notice.stdout);
    let receive = ["receive-revocation", "--receipt"];
    // An exact notice cannot create a pin or be applied with another device's key.
    assert!(
        !run(&configuration, "3", &receive, &notice.stdout)
            .status
            .success()
    );
    assert!(
        !run(&configuration, "2", &receive, &notice.stdout)
            .status
            .success()
    );
    assert!(
        !run(
            &configuration,
            "1",
            &["approve", "--device", &device],
            &offer.stdout
        )
        .status
        .success()
    );

    let apply = [
        "apply-revocation",
        "--account-code",
        &code,
        "--device",
        &device,
    ];
    assert!(
        !run(&configuration, "3", &apply, &signed.stdout)
            .status
            .success()
    );
    peer_owner.unlock(peer_config.clone()).await.unwrap();
    peer_owner
        .pin_contact_history_v2(&OwnedContactPinRequestV1::new(verified, &before, None).unwrap())
        .await
        .unwrap();
    peer_owner.lock();
    wait_for_handle_release(PEER_HANDLE).await;

    let mut tampered = signed.stdout.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(!run(&configuration, "3", &apply, &tampered).status.success());
    let mut tampered_notice = notice.stdout.clone();
    *tampered_notice.last_mut().unwrap() ^= 1;
    assert!(
        !run(&configuration, "3", &receive, &tampered_notice)
            .status
            .success()
    );
    let applied = accepted(run(&configuration, "3", &receive, &notice.stdout));
    assert!(
        String::from_utf8_lossy(&applied.stderr).contains("Revocation applied on this device.")
    );
    assert!(applied.stdout.starts_with(b"WBGRAK01"));
    let digest = hex(&Sha256::digest(&notice.stdout).into());
    let confirm = [
        "confirm-revocation",
        "--contact-key",
        &peer_key,
        "--contact-device",
        &peer_device,
        "--notice-sha256",
        &digest,
    ];
    let mut wrong_notice = confirm;
    let wrong_digest = hex(&Sha256::digest(&original_format.stdout).into());
    wrong_notice[6] = &wrong_digest;
    assert!(
        !run(&configuration, "1", &wrong_notice, &applied.stdout)
            .status
            .success()
    );
    let mut wrong_device = confirm;
    wrong_device[4] = &device;
    assert!(
        !run(&configuration, "1", &wrong_device, &applied.stdout)
            .status
            .success()
    );
    let mut corrupt_receipt = applied.stdout.clone();
    *corrupt_receipt.last_mut().unwrap() ^= 1;
    assert!(
        !run(&configuration, "1", &confirm, &corrupt_receipt)
            .status
            .success()
    );
    let pending = ["pending-revocations"];
    let queued = accepted(run(&configuration, "1", &pending, &[]));
    assert_eq!(
        queued.stdout,
        format!("{digest} contact={peer_key} device={peer_device} lost={device}\n").as_bytes()
    );
    let confirmed = accepted(run(&configuration, "1", &confirm, &applied.stdout));
    assert_eq!(
        confirmed.stdout,
        b"Verified application receipt for this notice.\n"
    );
    assert_eq!(
        accepted(run(&configuration, "1", &pending, &[])).stdout,
        b"No pending contact revocations.\n"
    );

    let new_notice = accepted(run(&configuration, "1", &request, &[]));
    assert_ne!(new_notice.stdout, notice.stdout);
    accepted(run(&configuration, "1", &confirm, &applied.stdout));
    let new_digest = hex(&Sha256::digest(&new_notice.stdout).into());
    assert!(
        accepted(run(&configuration, "1", &pending, &[]))
            .stdout
            .starts_with(new_digest.as_bytes())
    );
    let mut cancel = export;
    cancel[0] = "cancel-revocation";
    assert_eq!(
        accepted(run(&configuration, "1", &cancel, &[])).stdout,
        b"Pending notice removed from this vault.\n"
    );
    assert_eq!(
        accepted(run(&configuration, "1", &pending, &[])).stdout,
        b"No pending contact revocations.\n"
    );

    let repeated = accepted(run(&configuration, "3", &receive, &notice.stdout));
    assert!(
        String::from_utf8_lossy(&repeated.stderr)
            .contains("Revocation already applied on this device.")
    );
    accepted(run(&configuration, "1", &confirm, &repeated.stdout));
    let prior_format = accepted(run(
        &configuration,
        "3",
        &["receive-revocation"],
        &original_format.stdout,
    ));
    assert_eq!(
        prior_format.stdout,
        b"Revocation already applied on this device.\n"
    );
    for _ in 0..2 {
        let result = accepted(run(&configuration, "3", &apply, &signed.stdout));
        assert_eq!(result.stdout, b"Revocation applied on this device.\n");
    }
    assert!(
        !run(&configuration, "3", &apply, before.as_bytes())
            .status
            .success()
    );
    // A later signed history can make a prior notice redundant without making it a rollback.
    let next_device = field(&next_offer.stderr, "Replacement device ID ");
    accepted(run(
        &configuration,
        "1",
        &["approve", "--device", &next_device],
        &next_offer.stdout,
    ));
    let successor = accepted(run(
        &configuration,
        "1",
        &["revoke", "--device", &next_device],
        &[],
    ));
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    quic::verify_path(
        &root,
        &configuration,
        (&hex(&account.to_bytes()), &source_device),
        (&peer_key, &peer_device),
        &next_device,
    );
    #[cfg(not(feature = "native-device-recovery-quic-evidence"))]
    {
        let mut apply_successor = apply;
        apply_successor[4] = &next_device;
        accepted(run(
            &configuration,
            "3",
            &apply_successor,
            &successor.stdout,
        ));
    }
    let applied_prefix = accepted(run(&configuration, "3", &receive, &notice.stdout));
    assert!(
        String::from_utf8_lossy(&applied_prefix.stderr)
            .contains("Revocation already applied on this device.")
    );
    accepted(run(&configuration, "1", &confirm, &applied_prefix.stdout));

    peer_owner.unlock(peer_config).await.unwrap();
    let retained = peer_owner
        .pinned_contact_history_v2(verified)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.as_bytes(), successor.stdout);
    peer_owner.lock();
    wait_for_handle_release(PEER_HANDLE).await;
    private_write(&path(&root, MARKER), MARKER_CONTENT);
}
