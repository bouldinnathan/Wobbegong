use super::format::{self, ConfiguredRole};
use std::{
    fs::OpenOptions,
    io::{BufRead, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    process::ExitCode,
};
use wobbegong_secure_endpoint::integration_evidence::{
    CONTACT_REVOCATION_RECEIPT_BYTES_V1, MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2,
    MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1, MAX_RECOVERY_TRANSFER_FILE_BYTES_V2,
    NativeRecoveredDeviceSessionV1, RegisteredRecoveryTargetReviewV2,
};
use wobbegong_secure_identity::{DeviceId, IdentityRoot, SafetyCode};
use wobbegong_secure_identity_wire::device_bound::{
    MAX_IDENTITY_HISTORY_BYTES_V2, decode_canonical_identity_history_v2,
};
use wobbegong_secure_recovery_wire::authority::MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1;
use wobbegong_secure_recovery_wire::{CanonicalRecoverySelectionV1, MAX_RECOVERY_OFFER_BYTES_V1};
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, ProfileSlotIntentV1};

#[cfg(feature = "native-device-recovery-quic-evidence")]
#[path = "quic.rs"]
mod quic;

#[cfg(feature = "native-device-recovery-quic-evidence")]
use crate::private_revocation_paths::QueueTargets;

const USAGE: &str = "\
Usage: wobbegong-device-recovery --config ABSOLUTE_FILE --slot N COMMAND\n\
\n\
Replacement slot    new-offer | resume-offer | review | status\n\
                    confirm --account-code CODE --review-sha256 DIGEST\n\
                    request-authority --offer-file ABSOLUTE_NEW_FILE\n\
Trusted source slot source-review [--history FROM THROUGH DM_ID ...]\n\
                    approve --device TARGET_ID [--history FROM THROUGH DM_ID ...]\n\
                    revoke --device LOST_ID | approve-authority --device TARGET_ID\n\
Either opened slot  devices [--include-account-key]\n\
Either opened slot  apply-revocation --account-code CODE --device LOST_ID\n\
Either opened slot  export-revocation --contact-key KEY --contact-device TARGET_ID --lost-device LOST_ID [--request-receipt]\n\
Either opened slot  receive-revocation [--receipt]\n\
Either opened slot  confirm-revocation --contact-key KEY --contact-device TARGET_ID --notice-sha256 DIGEST\n\
Either opened slot  pending-revocations\n\
Either opened slot  cancel-revocation --contact-key KEY --contact-device TARGET_ID --lost-device LOST_ID\n\
\n\
Offers, transfers, revocation notices, and receipts use standard input and output. Account keys, codes, and device IDs use full\n\
64-digit hexadecimal values. History bounds are inclusive local five-minute receipt buckets.\n";

use super::workflow::{
    Approval, History, Result, SourceRecovery, SourceReview, TargetRecovery, current_bucket, hex,
    make_offer, open_recovered, open_source, parse_hex, revoke_lost_device, source_recovery,
    target_recovery,
};

enum Operation {
    #[cfg(feature = "native-device-recovery-desktop")]
    Desktop,
    NewOffer,
    ResumeOffer,
    SourceReview(Option<History>),
    Approve([u8; 32], Option<History>),
    Review,
    Confirm(Approval),
    Status,
    Devices {
        include_account_key: bool,
    },
    Revoke(DeviceId),
    RequestAuthority(PathBuf),
    ApproveAuthority(DeviceId),
    ApplyRevocation {
        account_code: SafetyCode,
        lost_device: DeviceId,
    },
    ExportRevocation {
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
        request_receipt: bool,
    },
    ReceiveRevocation {
        return_receipt: bool,
    },
    ConfirmRevocation {
        contact: IdentityRoot,
        recipient: DeviceId,
        notice_digest: [u8; 32],
    },
    PendingRevocations,
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    SendRevocationOverQuic {
        config: PathBuf,
        lost: DeviceId,
    },
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    QueueRevocationOverQuic {
        config: PathBuf,
        lost: DeviceId,
    },
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    ReceiveRevocationOverQuic(PathBuf),
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    ServeRevocationsOverQuic(PathBuf),
    #[cfg(feature = "native-device-recovery-quic-evidence")]
    RetryRevocationsOverQuic {
        config: PathBuf,
        once: bool,
    },
    CancelRevocation {
        contact: IdentityRoot,
        recipient: DeviceId,
        lost: DeviceId,
    },
}

impl History {
    fn parse(values: &[String]) -> Result<Option<Self>> {
        match values {
            [] => Ok(None),
            [flag, first, last, conversations @ ..]
                if flag == "--history" && !conversations.is_empty() =>
            {
                Ok(Some(Self {
                    first: first.parse().map_err(|_| "Invalid first receipt bucket.")?,
                    last: last.parse().map_err(|_| "Invalid last receipt bucket.")?,
                    conversations: conversations
                        .iter()
                        .map(|value| parse_hex(value))
                        .collect::<Result<_>>()?,
                }))
            }
            _ => Err(USAGE),
        }
    }
}

struct Arguments {
    config: PathBuf,
    slot: usize,
    operation: Operation,
}

impl Arguments {
    fn parse(values: &[String]) -> Result<Self> {
        let [config_flag, config, slot_flag, slot, command, rest @ ..] = values else {
            return Err(USAGE);
        };
        if config_flag != "--config" || slot_flag != "--slot" {
            return Err(USAGE);
        }
        let slot = slot_index(slot)?;
        let operation = match (command.as_str(), rest) {
            #[cfg(feature = "native-device-recovery-desktop")]
            ("desktop", [trust]) if trust == "--trust-configured-wayland-desktop" => {
                Operation::Desktop
            }
            ("new-offer", []) => Operation::NewOffer,
            ("resume-offer", []) => Operation::ResumeOffer,
            ("review", []) => Operation::Review,
            ("confirm", [account_flag, code, digest_flag, digest])
                if account_flag == "--account-code" && digest_flag == "--review-sha256" =>
            {
                Operation::Confirm(Approval {
                    account_code: SafetyCode::from_bytes(parse_hex(code)?),
                    transfer_digest: parse_hex(digest)?,
                })
            }
            ("source-review", options) => Operation::SourceReview(History::parse(options)?),
            ("approve", [flag, id, options @ ..]) if flag == "--device" => {
                Operation::Approve(parse_hex(id)?, History::parse(options)?)
            }
            ("status", []) => Operation::Status,
            ("devices", []) => Operation::Devices {
                include_account_key: false,
            },
            ("devices", [flag]) if flag == "--include-account-key" => Operation::Devices {
                include_account_key: true,
            },
            ("revoke", [flag, id]) if flag == "--device" => {
                Operation::Revoke(DeviceId::from_bytes(parse_hex(id)?))
            }
            ("request-authority", [flag, path]) if flag == "--offer-file" => {
                Operation::RequestAuthority(
                    format::absolute_path(path)
                        .map_err(|_| "Use an absolute path for the new authority offer.")?,
                )
            }
            ("approve-authority", [flag, id]) if flag == "--device" => {
                Operation::ApproveAuthority(DeviceId::from_bytes(parse_hex(id)?))
            }
            ("apply-revocation", [account_flag, code, device_flag, id])
                if account_flag == "--account-code" && device_flag == "--device" =>
            {
                Operation::ApplyRevocation {
                    account_code: SafetyCode::from_bytes(parse_hex(code)?),
                    lost_device: DeviceId::from_bytes(parse_hex(id)?),
                }
            }
            (
                "export-revocation",
                [
                    key_flag,
                    key,
                    device_flag,
                    recipient,
                    lost_flag,
                    lost,
                    options @ ..,
                ],
            ) if key_flag == "--contact-key"
                && device_flag == "--contact-device"
                && lost_flag == "--lost-device" =>
            {
                Operation::ExportRevocation {
                    contact: IdentityRoot::from_bytes(parse_hex(key)?)
                        .map_err(|_| "The contact account key is invalid.")?,
                    recipient: DeviceId::from_bytes(parse_hex(recipient)?),
                    lost: DeviceId::from_bytes(parse_hex(lost)?),
                    request_receipt: match options {
                        [] => false,
                        [flag] if flag == "--request-receipt" => true,
                        _ => return Err(USAGE),
                    },
                }
            }
            ("receive-revocation", []) => Operation::ReceiveRevocation {
                return_receipt: false,
            },
            ("receive-revocation", [flag]) if flag == "--receipt" => Operation::ReceiveRevocation {
                return_receipt: true,
            },
            ("pending-revocations", []) => Operation::PendingRevocations,
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            (
                command @ ("send-revocation-over-quic" | "queue-revocation-over-quic"),
                [path_flag, path, lost_flag, lost],
            ) if path_flag == "--path-config" && lost_flag == "--lost-device" => {
                let config = format::absolute_path(path)
                    .map_err(|_| "Use an absolute private path configuration file.")?;
                let lost = DeviceId::from_bytes(parse_hex(lost)?);
                if command == "queue-revocation-over-quic" {
                    Operation::QueueRevocationOverQuic { config, lost }
                } else {
                    Operation::SendRevocationOverQuic { config, lost }
                }
            }
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            ("receive-revocation-over-quic", [flag, path]) if flag == "--path-config" => {
                Operation::ReceiveRevocationOverQuic(
                    format::absolute_path(path)
                        .map_err(|_| "Use an absolute private path configuration file.")?,
                )
            }
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            ("serve-revocations-over-quic", [flag, path]) if flag == "--path-config" => {
                Operation::ServeRevocationsOverQuic(
                    format::absolute_path(path)
                        .map_err(|_| "Use an absolute private path configuration file.")?,
                )
            }
            #[cfg(feature = "native-device-recovery-quic-evidence")]
            ("retry-revocations-over-quic", [flag, path, tail @ ..]) if flag == "--path-config" => {
                let once = match tail {
                    [] => false,
                    [flag] if flag == "--once" => true,
                    _ => return Err(quic::USAGE),
                };
                Operation::RetryRevocationsOverQuic {
                    config: format::absolute_path(path)
                        .map_err(|_| "Use an absolute private path configuration file.")?,
                    once,
                }
            }
            ("cancel-revocation", [key_flag, key, device_flag, recipient, lost_flag, lost])
                if key_flag == "--contact-key"
                    && device_flag == "--contact-device"
                    && lost_flag == "--lost-device" =>
            {
                Operation::CancelRevocation {
                    contact: IdentityRoot::from_bytes(parse_hex(key)?)
                        .map_err(|_| "The contact account key is invalid.")?,
                    recipient: DeviceId::from_bytes(parse_hex(recipient)?),
                    lost: DeviceId::from_bytes(parse_hex(lost)?),
                }
            }
            (
                "confirm-revocation",
                [key_flag, key, device_flag, recipient, digest_flag, digest],
            ) if key_flag == "--contact-key"
                && device_flag == "--contact-device"
                && digest_flag == "--notice-sha256" =>
            {
                Operation::ConfirmRevocation {
                    contact: IdentityRoot::from_bytes(parse_hex(key)?)
                        .map_err(|_| "The contact account key is invalid.")?,
                    recipient: DeviceId::from_bytes(parse_hex(recipient)?),
                    notice_digest: parse_hex(digest)?,
                }
            }
            _ => return Err(USAGE),
        };
        Ok(Self {
            config: format::absolute_path(config)
                .map_err(|_| "Use an absolute native profile configuration path.")?,
            slot,
            operation,
        })
    }
}

fn slot_index(value: &str) -> Result<usize> {
    match value {
        "1" => Ok(0),
        "2" => Ok(1),
        "3" => Ok(2),
        "4" => Ok(3),
        _ => Err("Select native profile slot 1, 2, 3, or 4."),
    }
}

pub(super) fn run() -> ExitCode {
    let Ok(values) = std::env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect::<std::result::Result<Vec<_>, _>>()
    else {
        eprintln!("Use UTF-8 command arguments.");
        return ExitCode::FAILURE;
    };
    if values.as_slice() == ["--help"] {
        print!("{USAGE}");
        #[cfg(feature = "native-device-recovery-desktop")]
        println!(
            "Desktop recovery    desktop --trust-configured-wayland-desktop\nInteractive menu    wobbegong-device-recovery desktop-select"
        );
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        print!("{}", quic::USAGE);
        return ExitCode::SUCCESS;
    }
    #[cfg(feature = "native-device-recovery-desktop")]
    if values.as_slice() == ["desktop-select"] {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal()
            || !std::io::stdout().is_terminal()
            || !std::io::stderr().is_terminal()
        {
            eprintln!("Open native recovery in a private terminal on your Wayland desktop.");
            return ExitCode::FAILURE;
        }
        if let Err(message) = check_local_user().and_then(|_| desktop_select()) {
            eprintln!("{message}");
            let _ = prompt_line("Press Enter to close.");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    let result = (|| {
        let arguments = Arguments::parse(&values)?;
        check_local_user()?;
        #[cfg(feature = "native-device-recovery-desktop")]
        if matches!(arguments.operation, Operation::Desktop) {
            return run_desktop(&read_config(&arguments.config)?, arguments.slot);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| "Could not start the local recovery runtime.")?;
        runtime.block_on(execute(arguments))
    })();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}

fn read_config(path: &std::path::Path) -> Result<format::Configuration> {
    format::read_configuration(path)
        .map_err(|_| "Could not open the private native profile configuration. Check the path, owner and file permissions (0600).")
}

fn profile_at(
    configuration: &format::Configuration,
    slot: usize,
) -> Result<(&NativeRepositoryConfig, ConfiguredRole)> {
    let (profile, intent) = configuration.profiles[slot]
        .as_ref()
        .ok_or("This profile slot is unused.")?;
    if *intent != ProfileSlotIntentV1::OpenExisting {
        return Err("Use an open-existing source slot or an open-recovered replacement slot.");
    }
    let role = configuration.roles[slot].ok_or("This slot has no configured role.")?;
    Ok((profile, role))
}

#[cfg(feature = "native-device-recovery-desktop")]
fn run_desktop(configuration: &format::Configuration, slot: usize) -> Result<()> {
    let (profile, role) = profile_at(configuration, slot)?;
    let desktop =
        wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(&configuration.desktop)
            .map_err(|_| "Invalid configured Wayland display.")?;
    super::desktop::run(profile.clone(), role, &desktop)
}

#[cfg(feature = "native-device-recovery-desktop")]
fn choose_slot(available: &[usize], answer: &str) -> Result<usize> {
    if let ([only], "") = (available, answer) {
        return Ok(*only);
    }
    let slot = slot_index(answer)?;
    if !available.contains(&slot) {
        return Err("Choose a slot shown in the recovery menu.");
    }
    Ok(slot)
}

#[cfg(feature = "native-device-recovery-desktop")]
fn confirm_desktop(answer: &str) -> bool {
    answer.eq_ignore_ascii_case("yes")
}

#[cfg(all(test, feature = "native-device-recovery-desktop"))]
#[test]
fn recovery_menu_requires_explicit_trust_and_an_eligible_slot() {
    assert_eq!(choose_slot(&[2], ""), Ok(2));
    assert_eq!(choose_slot(&[0, 3], "4"), Ok(3));
    assert!(choose_slot(&[0, 3], "").is_err());
    assert!(choose_slot(&[0, 3], "2").is_err());
    assert!(choose_slot(&[0], "1\nyes").is_err());
    assert!(!confirm_desktop(""));
    assert!(!confirm_desktop("no"));
    assert!(confirm_desktop("yes"));
}

#[cfg(feature = "native-device-recovery-desktop")]
fn trust_desktop() -> Result<bool> {
    println!("Recovery can show private account details on this desktop.");
    let answer = prompt_line(
        "Do you trust this Wayland desktop for this session? Type yes to continue [no].",
    )?;
    Ok(confirm_desktop(&answer))
}

#[cfg(all(
    feature = "native-device-recovery-desktop",
    feature = "native-linux-client-launcher-evidence"
))]
fn replacement_home() -> Result<PathBuf> {
    let home = std::env::var("HOME").map_err(|_| "Open recovery from your home account.")?;
    let home = format::absolute_path(&home).map_err(|_| "Check your home directory.")?;
    Ok(home.join(".wobbegong-recovery"))
}

#[cfg(all(
    feature = "native-device-recovery-desktop",
    feature = "native-linux-client-launcher-evidence"
))]
fn prepare_replacement() -> Result<()> {
    use super::prepare;
    use std::{fs, os::unix::fs::DirBuilderExt};

    let directory = replacement_home()?;
    let output = directory.join("profile.conf");
    if output
        .try_exists()
        .map_err(|_| "Cannot inspect the replacement profile.")?
    {
        return Err("A replacement already exists. Choose resume to open it.");
    }
    let client = std::env::current_exe()
        .map_err(|_| "Cannot locate the installed recovery tools.")?
        .with_file_name("wobbegong-encrypted-profile-client");
    let display = super::desktop::current_display()?;
    println!(
        "Create a replacement in ~/.wobbegong-recovery using this Wayland session. You will still need approval from a trusted device."
    );
    let digest = prompt_line(
        "Paste the independently authorized SHA-256 for the installed native renderer. Press Enter to cancel.",
    )?;
    if digest.is_empty() {
        return Ok(());
    }
    let arguments = prepare::arguments([
        "--prepare-recovery-profile".into(),
        output.into_os_string(),
        "--client".into(),
        client.into_os_string(),
        "--wayland".into(),
        display.into_os_string(),
        "--database".into(),
        directory.join("vault.db").into_os_string(),
        "--authorize-client-sha256".into(),
        digest.into(),
        "--trust-configured-wayland-desktop".into(),
    ])
    .map_err(|_| "Check the 64 lowercase hexadecimal digits and the native installation paths.")?;
    if !trust_desktop()? {
        return Ok(());
    }
    match fs::DirBuilder::new().mode(0o700).create(&directory) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err("Could not create the private replacement directory."),
    }
    let configuration = prepare::run(&arguments).map_err(|_| "Could not prepare the replacement. Check the authorized renderer, directory permissions and existing files. Keep any existing profile.")?;
    run_desktop(&configuration, 0)
}

#[cfg(feature = "native-device-recovery-desktop")]
fn desktop_select() -> Result<()> {
    println!(
        "Wobbegong Native Profile Recovery\nUse a device-bound Linux profile. Browser pairing codes and WBG0 vaults cannot be used here.\nLock or close the regular profile window first."
    );
    #[cfg(feature = "native-linux-client-launcher-evidence")]
    println!(
        "On the replacement computer, type new to prepare a profile or resume to reopen one created by this menu."
    );
    let path = prompt_line(
        "Enter the full path to your native profile.conf file. Press Enter to cancel.",
    )?;
    if path.is_empty() {
        return Ok(());
    }
    let path = match path.as_str() {
        #[cfg(feature = "native-linux-client-launcher-evidence")]
        "new" => return prepare_replacement(),
        #[cfg(feature = "native-linux-client-launcher-evidence")]
        "resume" => replacement_home()?.join("profile.conf"),
        other => format::absolute_path(other)
            .map_err(|_| "Use the full configuration path starting with /.")?,
    };
    // Keep the reviewed configuration in memory, even if the file changes while prompting.
    let configuration = read_config(&path)?;
    let mut available = Vec::new();
    for slot in 0..configuration.profiles.len() {
        if let Ok((_, role)) = profile_at(&configuration, slot) {
            let label = match role {
                ConfiguredRole::FirstDevice => "Trusted first device",
                ConfiguredRole::RecoveredDevice => "Replacement device",
            };
            println!("  {}. {label}", slot + 1);
            available.push(slot);
        }
    }
    let question = match available.as_slice() {
        [] => {
            return Err(
                "Set up an open-existing or open-recovered profile before starting recovery.",
            );
        }
        [_] => "Press Enter to use this slot or type its number.",
        _ => "Type the number of the slot you want to use.",
    };
    let slot = choose_slot(&available, &prompt_line(question)?)?;
    if trust_desktop()? {
        run_desktop(&configuration, slot)
    } else {
        Ok(())
    }
}

async fn execute(arguments: Arguments) -> Result<()> {
    let configuration = read_config(&arguments.config)?;
    let (profile, role) = profile_at(&configuration, arguments.slot)?;
    let profile = profile.clone();
    drop(configuration);
    match (role, arguments.operation) {
        (role, Operation::SourceReview(history)) => source(profile, role, None, history).await,
        (role, Operation::Approve(id, history)) => source(profile, role, Some(id), history).await,
        (
            role,
            Operation::Devices {
                include_account_key,
            },
        ) => devices(profile, role, include_account_key).await,
        (role, Operation::Revoke(device)) => revoke(profile, role, device).await,
        (role, Operation::ApproveAuthority(device)) => {
            approve_authority(profile, role, device).await
        }
        (ConfiguredRole::RecoveredDevice, Operation::RequestAuthority(path)) => {
            request_authority(profile, path).await
        }
        (
            role,
            Operation::ApplyRevocation {
                account_code,
                lost_device,
            },
        ) => apply_revocation(profile, role, account_code, lost_device).await,
        (
            role,
            Operation::ExportRevocation {
                contact,
                recipient,
                lost,
                request_receipt,
            },
        ) => export_revocation(profile, role, contact, recipient, lost, request_receipt).await,
        (role, Operation::ReceiveRevocation { return_receipt }) => {
            receive_revocation(profile, role, return_receipt).await
        }
        (
            role,
            Operation::ConfirmRevocation {
                contact,
                recipient,
                notice_digest,
            },
        ) => confirm_revocation(profile, role, contact, recipient, notice_digest).await,
        (role, Operation::PendingRevocations) => pending_revocations(profile, role).await,
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        (role, Operation::SendRevocationOverQuic { config, lost }) => {
            quic::send(profile, role, &config, lost).await
        }
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        (role, Operation::QueueRevocationOverQuic { config, lost }) => {
            let report = QueueTargets::read(&config)?
                .queue(profile, role, lost)
                .await?;
            println!("{}", report.message());
            if report.unconfirmed > 0 {
                return Err(
                    "Could not confirm every configured contact device's notice is queued.",
                );
            }
            Ok(())
        }
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        (role, Operation::ReceiveRevocationOverQuic(config)) => {
            quic::receive(profile, role, &config).await
        }
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        (role, Operation::ServeRevocationsOverQuic(config)) => {
            quic::serve(profile, role, &config).await
        }
        #[cfg(feature = "native-device-recovery-quic-evidence")]
        (role, Operation::RetryRevocationsOverQuic { config, once }) => {
            quic::retry(profile, role, &config, once).await
        }
        (
            role,
            Operation::CancelRevocation {
                contact,
                recipient,
                lost,
            },
        ) => cancel_revocation(profile, role, contact, recipient, lost).await,
        (ConfiguredRole::RecoveredDevice, Operation::NewOffer) => write_offer(profile, true).await,
        (ConfiguredRole::RecoveredDevice, Operation::ResumeOffer) => {
            write_offer(profile, false).await
        }
        (ConfiguredRole::RecoveredDevice, Operation::Review) => receive(profile, None).await,
        (ConfiguredRole::RecoveredDevice, Operation::Confirm(code)) => {
            receive(profile, Some(code)).await
        }
        (ConfiguredRole::RecoveredDevice, Operation::Status) => recovered_status(profile).await,
        _ => Err("The command does not match the selected source or replacement role."),
    }
}

async fn devices(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    include_account_key: bool,
) -> Result<()> {
    let manifest = match role {
        ConfiguredRole::FirstDevice => open_source(profile).await?.manifest().await.map_err(|_| ()),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .manifest()
            .await
            .map_err(|_| ()),
    }
    .map_err(|_| "Could not read the current signed device list.")?;
    if include_account_key {
        println!(
            "Account public key {}",
            hex(&manifest.identity_root().to_bytes())
        );
    }
    for (id, record) in manifest.devices() {
        let state = if record.is_revoked() {
            "revoked"
        } else {
            "active"
        };
        println!("{} {}", hex(&id.to_bytes()), state);
    }
    Ok(())
}

async fn revoke(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    lost_device: DeviceId,
) -> Result<()> {
    let history = revoke_lost_device(profile, role, lost_device, None).await?;
    eprintln!("Revocation committed here. Application by contacts is pending.");
    write_stdout(history.as_bytes())
}

async fn apply_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    account_code: SafetyCode,
    lost_device: DeviceId,
) -> Result<()> {
    let history = decode_canonical_identity_history_v2(
        &input(MAX_IDENTITY_HISTORY_BYTES_V2)?,
        Default::default(),
    )
    .map_err(|_| "The signed history file is invalid.")?;
    if history
        .current_manifest()
        .manifest()
        .identity_root()
        .safety_code()
        != account_code
    {
        return Err("The file is for a different account.");
    }
    let rejected = "Could not apply the revocation for this verified contact.";
    match role {
        ConfiguredRole::FirstDevice => {
            open_source(profile)
                .await?
                .apply_contact_device_revocation_v2(lost_device, &history)
                .await
                .map_err(|_| rejected)?;
        }
        ConfiguredRole::RecoveredDevice => {
            let mut owner = NativeRecoveredDeviceSessionV1::locked();
            owner
                .unlock(profile)
                .await
                .map_err(|_| "Could not unlock the recovered native account.")?;
            owner
                .apply_contact_device_revocation_v2(lost_device, &history)
                .await
                .map_err(|_| rejected)?;
        }
    }
    println!("Revocation applied on this device.");
    Ok(())
}

async fn export_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    contact: IdentityRoot,
    recipient: DeviceId,
    lost: DeviceId,
    request_receipt: bool,
) -> Result<()> {
    let packet = match role {
        ConfiguredRole::FirstDevice => {
            let mut session = open_source(profile).await?;
            if request_receipt {
                session
                    .seal_contact_revocation_notice_v2(contact, recipient, lost)
                    .await
            } else {
                session
                    .seal_contact_revocation_notice_v1(contact, recipient, lost)
                    .await
            }
            .map_err(|_| ())
        }
        ConfiguredRole::RecoveredDevice => {
            let mut session = open_recovered(profile).await?;
            if request_receipt {
                session
                    .seal_contact_revocation_notice_v2(contact, recipient, lost)
                    .await
            } else {
                session
                    .seal_contact_revocation_notice_v1(contact, recipient, lost)
                    .await
            }
            .map_err(|_| ())
        }
    }
    .map_err(
        |_| "Could not export a signed revocation for that active device of a verified contact.",
    )?;
    if request_receipt {
        eprintln!("Revocation saved for retry. Application by the contact is pending.");
    } else {
        eprintln!(
            "Revocation encrypted for the selected contact device. Application by the contact is pending."
        );
    }
    write_stdout(&packet)
}

async fn receive_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    return_receipt: bool,
) -> Result<()> {
    let packet = input(MAX_CONTACT_REVOCATION_NOTICE_BYTES_V2)?;
    let (outcome, receipt) = match (role, return_receipt) {
        (ConfiguredRole::FirstDevice, return_receipt) => {
            let mut session = open_source(profile).await?;
            if return_receipt {
                session
                    .receive_contact_revocation_with_receipt_v1(&packet)
                    .await
                    .map(|(outcome, receipt)| (outcome, Some(receipt)))
            } else {
                session
                    .receive_contact_revocation_notice_v1(&packet)
                    .await
                    .map(|outcome| (outcome, None))
            }
            .map_err(|_| ())
        }
        (ConfiguredRole::RecoveredDevice, return_receipt) => {
            let mut session = open_recovered(profile).await?;
            if return_receipt {
                session
                    .receive_contact_revocation_with_receipt_v1(&packet)
                    .await
                    .map(|(outcome, receipt)| (outcome, Some(receipt)))
            } else {
                session
                    .receive_contact_revocation_notice_v1(&packet)
                    .await
                    .map(|outcome| (outcome, None))
            }
            .map_err(|_| ())
        }
    }
    .map_err(
        |_| "Could not apply the encrypted revocation for this device and verified contact.",
    )?;
    let status = if outcome.contract_commit().is_some() {
        "Revocation applied on this device."
    } else {
        "Revocation already applied on this device."
    };
    if let Some(receipt) = receipt {
        eprintln!("{status}");
        return write_stdout(&receipt);
    }
    println!("{status}");
    Ok(())
}

async fn confirm_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    contact: IdentityRoot,
    recipient: DeviceId,
    notice_digest: [u8; 32],
) -> Result<()> {
    let receipt = input(CONTACT_REVOCATION_RECEIPT_BYTES_V1)?;
    match role {
        ConfiguredRole::FirstDevice => open_source(profile)
            .await?
            .verify_contact_revocation_receipt_v1(contact, recipient, notice_digest, &receipt)
            .await
            .map_err(|_| ()),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .verify_contact_revocation_receipt_v1(contact, recipient, notice_digest, &receipt)
            .await
            .map_err(|_| ()),
    }
    .map_err(|_| "Could not verify a receipt for that notice and contact device.")?;
    println!("Verified application receipt for this notice.");
    Ok(())
}

async fn pending_revocations(profile: NativeRepositoryConfig, role: ConfiguredRole) -> Result<()> {
    let entries = match role {
        ConfiguredRole::FirstDevice => open_source(profile)
            .await?
            .pending_contact_revocations_v1()
            .await
            .map_err(|_| ()),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .pending_contact_revocations_v1()
            .await
            .map_err(|_| ()),
    }
    .map_err(|_| "Could not read pending revocations from this vault.")?;
    if entries.is_empty() {
        println!("No pending contact revocations.");
    }
    for entry in entries {
        println!(
            "{} contact={} device={} lost={}",
            hex(&entry.notice_digest),
            hex(&entry.contact.to_bytes()),
            hex(&entry.recipient.to_bytes()),
            hex(&entry.lost.to_bytes())
        );
    }
    Ok(())
}

async fn cancel_revocation(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    contact: IdentityRoot,
    recipient: DeviceId,
    lost: DeviceId,
) -> Result<()> {
    let removed = match role {
        ConfiguredRole::FirstDevice => open_source(profile)
            .await?
            .cancel_pending_contact_revocation_v1(contact, recipient, lost)
            .await
            .map_err(|_| ()),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .cancel_pending_contact_revocation_v1(contact, recipient, lost)
            .await
            .map_err(|_| ()),
    }
    .map_err(|_| "Could not cancel the pending notice in this vault.")?;
    println!(
        "{}",
        if removed {
            "Pending notice removed from this vault."
        } else {
            "No matching pending notice."
        }
    );
    Ok(())
}

async fn write_offer(profile: NativeRepositoryConfig, create: bool) -> Result<()> {
    let (device, file) = make_offer(profile, create).await?;
    eprintln!("Replacement device ID {}", hex(&device));
    write_stdout(&file)
}

async fn source(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    approved_device: Option<[u8; 32]>,
    history: Option<History>,
) -> Result<()> {
    let file = input(MAX_RECOVERY_OFFER_BYTES_V1)?;
    match source_recovery(profile, role, approved_device, history, &file).await? {
        SourceRecovery::Review(review) => {
            print_source_review(&review);
            Ok(())
        }
        SourceRecovery::Transfer { account_code, file } => {
            eprintln!("Trusted account code {}", hex(&account_code.to_bytes()));
            write_stdout(&file)
        }
    }
}

fn print_source_review(review: &SourceReview) {
    println!("Replacement device ID {}", hex(&review.device));
    println!(
        "Trusted account code {}",
        hex(&review.account_code.to_bytes())
    );
    print_scope(review.selection.as_ref());
}

async fn approve_authority(
    profile: NativeRepositoryConfig,
    role: ConfiguredRole,
    device: DeviceId,
) -> Result<()> {
    let offer = input(MAX_RECOVERY_AUTHORITY_OFFER_BYTES_V1)?;
    let grant = match role {
        ConfiguredRole::FirstDevice => open_source(profile)
            .await?
            .approve_recovery_authority_v1(&offer, device, current_bucket()?)
            .await
            .map_err(|_| ()),
        ConfiguredRole::RecoveredDevice => open_recovered(profile)
            .await?
            .approve_recovery_authority_v1(&offer, device, current_bucket()?)
            .await
            .map_err(|_| ()),
    }
    .map_err(|_| "Could not grant recovery authority to the approved device.")?;
    eprintln!("Recovery authority grant sealed. The recipient must confirm it.");
    write_stdout(&grant)
}

async fn request_authority(profile: NativeRepositoryConfig, offer_path: PathBuf) -> Result<()> {
    let mut owner = open_recovered(profile).await?;
    let pending = owner
        .begin_recovery_authority_offer_v1(current_bucket()?)
        .await
        .map_err(|_| "Could not request recovery authority for this replacement.")?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(offer_path)
        .and_then(|mut file| {
            file.write_all(pending.offer().as_bytes())?;
            file.sync_all()
        })
        .map_err(|_| "Could not publish the request to a new file.")?;
    println!(
        "Replacement device ID {}",
        hex(&pending.offer().device().to_bytes())
    );
    println!(
        "Share the saved request with the trusted recovery-capable device and keep this terminal open."
    );
    let grant_path = prompt_line("Enter the absolute path of the received grant file.")?;
    let grant_path = format::absolute_path(&grant_path)
        .map_err(|_| "Use an absolute path for the received grant file.")?;
    let mut file = Vec::new();
    format::open_regular(&grant_path)
        .map_err(|_| "Could not open the received grant file.")?
        .take((MAX_RECOVERY_AUTHORITY_GRANT_BYTES_V1 + 1) as u64)
        .read_to_end(&mut file)
        .map_err(|_| "Could not read the received grant file.")?;
    let reviewed = owner
        .review_recovery_authority_grant_v1(&pending, &file, current_bucket()?)
        .await
        .map_err(|_| "The received grant is invalid or expired.")?;
    println!("Reviewed authority grant SHA-256 {}", hex(&reviewed));
    let approved = parse_hex(&prompt_line(
        "Enter the reviewed SHA-256 to activate recovery authority.",
    )?)?;
    owner
        .confirm_recovery_authority_grant_v1(pending, &file, approved, current_bucket()?)
        .await
        .map_err(
            |_| "Could not install the approved authority. Reopen the profile to check its state.",
        )?;
    println!("Recovery authority active on this device.");
    Ok(())
}

fn prompt_line(prompt: &str) -> Result<String> {
    println!("{prompt}");
    std::io::stdout()
        .flush()
        .map_err(|_| "Could not display the prompt.")?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .take(4_097)
        .read_line(&mut line)
        .map_err(|_| "Could not read the confirmation.")?;
    if line.is_empty() || line.len() > 4_096 {
        return Err("The confirmation was empty or too long.");
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

async fn receive(profile: NativeRepositoryConfig, approval: Option<Approval>) -> Result<()> {
    let file = input(MAX_RECOVERY_TRANSFER_FILE_BYTES_V2)?;
    match target_recovery(profile, approval, &file).await? {
        TargetRecovery::Review { review, digest } => {
            print_target_review(&review);
            println!("Reviewed transfer SHA-256 {}", hex(&digest));
        }
        TargetRecovery::Installed {
            messages,
            deletions,
        } => {
            println!(
                "Account recovered. Imported {messages} messages and {deletions} deletion records."
            );
        }
    }
    Ok(())
}

fn print_target_review(review: &RegisteredRecoveryTargetReviewV2) {
    println!(
        "Proposed account root {}",
        hex(&review.identity_root().to_bytes())
    );
    println!(
        "Replacement device ID {}",
        hex(&review.target_device().to_bytes())
    );
    println!("Messages in the proposed transfer {}", review.live_items());
    println!("Get the account code directly from the trusted source before confirming.");
}

async fn recovered_status(profile: NativeRepositoryConfig) -> Result<()> {
    let mut owner = open_recovered(profile).await?;
    let manifest = owner
        .manifest()
        .await
        .map_err(|_| "The replacement account is unavailable.")?;
    let device = owner
        .local_device()
        .await
        .map_err(|_| "The replacement device is unavailable.")?;
    println!(
        "Installed account root {}",
        hex(&manifest.identity_root().to_bytes())
    );
    println!("Replacement device ID {}", hex(&device.to_bytes()));
    if manifest
        .device(device)
        .is_some_and(|record| record.is_recovery_capable())
    {
        println!("Recovery authority active on this device.");
    }
    Ok(())
}

fn print_scope(selection: Option<&CanonicalRecoverySelectionV1>) {
    if let Some(selection) = selection {
        let selection = selection.selection();
        println!(
            "Selected history from {} conversations, receipt buckets {} through {}",
            selection.conversations().len(),
            selection.first_bucket(),
            selection.last_bucket()
        );
    } else {
        println!("Account access only. No contacts or message history will transfer.");
    }
}

fn check_local_user() -> Result<()> {
    use rustix::process::{getegid, geteuid, getgid, getuid};
    if getuid().is_root() || getuid() != geteuid() || getgid() != getegid() {
        return Err("Run recovery as the ordinary owner of the native profile.");
    }
    Ok(())
}

fn input(limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin()
        .lock()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "Could not read the recovery file from standard input.")?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err("The recovery input file is empty or too large.");
    }
    Ok(bytes)
}

fn write_stdout(bytes: &[u8]) -> Result<()> {
    let mut output = std::io::stdout().lock();
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|_| "Could not write the file. Retry the same command.")
}
