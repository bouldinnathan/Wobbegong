//! Explicit local profile parent; authentication is separately opt-in, not production.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "native-profile-launcher/config.rs"]
mod config;

#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-core-unlock-composition-evidence"
))]
use config::format;
#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "native-device-recovery/desktop.rs"]
mod desktop;
#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "native-device-recovery/workflow.rs"]
mod workflow;

#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-device-recovery-quic-evidence",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[allow(dead_code)] // The child-free recovery window queues. The separate command also dials.
#[path = "native-device-recovery/private_paths.rs"]
mod private_revocation_paths;

#[cfg(target_os = "linux")]
#[path = "native-profile-launcher/prepare.rs"]
mod prepare;

#[cfg(target_os = "linux")]
#[path = "native-profile-launcher/closure_feedback.rs"]
mod closure_feedback;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-creation-ceremony-evidence"
))]
#[path = "native-profile-launcher/creation.rs"]
mod creation;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-creation-ceremony-evidence",
    feature = "native-linux-authentication-attempt-service-evidence",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "native-profile-launcher/first_device.rs"]
mod first_device;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-composition-evidence"
))]
#[path = "native-profile-launcher/authentication.rs"]
mod authentication;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-composition-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
#[path = "native-profile-launcher/contact.rs"]
mod contact;

#[cfg(target_os = "linux")]
async fn cleanup_startup(
    startup: &mut wobbegong_secure_endpoint::integration_evidence::NativeLogindStartupV1,
) {
    use std::time::Duration;
    let state = startup.wait_cleanup(Duration::from_secs(5)).await;
    if !state.is_ok_and(
        wobbegong_secure_endpoint::integration_evidence::NativeLogindStartupCleanupV1::is_retired,
    ) {
        // An observation after the original stop bound never restores success.
        let _ = startup.wait_cleanup(Duration::from_secs(2)).await;
    }
}

#[cfg(target_os = "linux")]
async fn cleanup_unattached(
    attachment: &mut wobbegong_secure_client_session::LinuxClientAttachmentV1,
) {
    use std::time::Duration;
    use tokio::time::{Instant, sleep};
    let deadline = Instant::now() + Duration::from_secs(2);
    attachment.request_stop();
    loop {
        if matches!(attachment.poll_exit(), Ok(Some(_))) || Instant::now() >= deadline {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    // Failure callers return nonzero even if the exact child was reaped. Drop
    // retains the existing bounded fallback; this helper issues no cleanup receipt.
}

#[cfg(target_os = "linux")]
async fn drive_supervisor(
    supervisor: &mut wobbegong_secure_endpoint::integration_evidence::NativeProfileSupervisorV1<'_>,
    local: &tokio::task::LocalSet,
    idle: std::time::Duration,
    interrupt: &mut tokio::signal::unix::Signal,
    terminate: &mut tokio::signal::unix::Signal,
    configured: bool,
) -> (bool, bool) {
    use std::time::Duration;
    use wobbegong_secure_endpoint::integration_evidence::NativeProfileCleanupStateV1;
    // Configuration APIs fence on error. Keep this owner and observe its
    // original cleanup even when the driver must never start.
    let (success, cancelled) = if configured {
        let driving = supervisor.run_with_peer_renderer_startup(local, idle);
        tokio::pin!(driving);
        tokio::select! {
            biased;
            _ = interrupt.recv() => (false, true),
            _ = terminate.recv() => (false, true),
            result = &mut driving => (result.is_ok(), false),
        }
    } else {
        (false, false)
    };
    let mut state = supervisor.wait_cleanup(Duration::from_secs(5)).await;
    if !matches!(state, Ok(NativeProfileCleanupStateV1::Joined)) {
        state = supervisor.wait_cleanup(Duration::from_secs(2)).await;
    }
    // Child zero alone is insufficient: retain the checked Detach/ACK/output
    // completion and timely supervisor joins, including configuration failure.
    let joined = matches!(state, Ok(NativeProfileCleanupStateV1::Joined));
    // Explicit shutdown must not open another window. Connection/source loss
    // can present fixed history only after the same timely cleanup check.
    (success && joined, joined && !cancelled)
}

#[cfg(target_os = "linux")]
fn run(
    arguments: &config::Arguments,
    presentation: Option<&closure_feedback::Authorization>,
) -> Result<(), ()> {
    run_checked(arguments, presentation, None)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_lines)] // Keep source readiness, child transfer and borrowed owner lifetimes together.
fn run_checked(
    arguments: &config::Arguments,
    presentation: Option<&closure_feedback::Authorization>,
    reviewed: Option<zeroize::Zeroizing<Vec<u8>>>,
) -> Result<(), ()> {
    use rustix::process::{getegid, geteuid, getgid, getuid};
    use tokio::{
        signal::unix::{SignalKind, signal},
        task::LocalSet,
    };
    use wobbegong_secure_client_session::{
        LinuxClientAttachmentV1, LinuxClientChildV1, LinuxClientExecutableV1, StoragePoolV1,
        TrustedDesktopWaylandV1,
    };
    use wobbegong_secure_endpoint::integration_evidence::NativeLogindStartupV1;
    use wobbegong_secure_repository_linux::NativeProfileRegistryV1;

    if getuid().is_root() || getuid() != geteuid() || getgid() != getegid() {
        return Err(());
    }
    let configuration = if let Some(expected) = reviewed {
        // Only the exact profile reviewed before the interactive prompts
        // may reach this session. Never fall back to a different profile.
        let mut file = config::open_regular(&arguments.config)?;
        let current = config::format::read_document(&mut file)?;
        if current != expected {
            return Err(());
        }
        config::parse(&current)?
    } else {
        config::read_configuration(&arguments.config)?
    };
    let roles = config::native_roles(&configuration);
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    let private_revocation = arguments
        .private_revocation
        .as_ref()
        .map(|(slot, path)| {
            use wobbegong_secure_endpoint::integration_evidence::NativePrivateRevocationDeliveryV1;
            if roles[usize::from(slot.ordinal() - 1)].is_none() {
                return Err(());
            }
            let (paths, _) = private_revocation_paths::read_retry_paths(path).map_err(|_| ())?;
            NativePrivateRevocationDeliveryV1::new(*slot, paths).map_err(|_| ())
        })
        .transpose()?;
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    let private_revocation_reception = arguments
        .private_revocation_reception
        .as_ref()
        .map(|(slot, path)| {
            use wobbegong_secure_endpoint::integration_evidence::NativePrivateRevocationReceptionV1;
            if roles[usize::from(slot.ordinal() - 1)].is_none() {
                return Err(());
            }
            let path = private_revocation_paths::read_path(path).map_err(|_| ())?;
            Ok(NativePrivateRevocationReceptionV1::new(*slot, path))
        })
        .transpose()?;
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    let authentication = arguments
        .authentication
        .as_ref()
        .map(|authorization| authentication::Prepared::stage(authorization, &configuration))
        .transpose()?;
    #[cfg(all(
        feature = "native-device-recovery-desktop",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    let recovery = authentication
        .is_some()
        .then(|| (configuration.profiles.clone(), configuration.roles));
    let executable = LinuxClientExecutableV1::stage_authorized_local_build(
        config::open_regular(&configuration.client)?,
        arguments.authorized_digest,
    )
    .map_err(|_| ())?;
    let desktop = TrustedDesktopWaylandV1::new(&configuration.desktop).map_err(|_| ())?;
    let presentation = presentation
        .map(closure_feedback::Authorization::stage)
        .transpose()?;
    // Preparation precedes active source/child deadlines; nothing here creates
    // a database, accesses a keyring, selects a profile or authenticates a user.
    let mut registry = NativeProfileRegistryV1::new(configuration.profiles).map_err(|_| ())?;
    let profiles = registry.attach().map_err(|_| ())?;
    let mut pool = StoragePoolV1::new().map_err(|_| ())?;
    let storage = pool.attach().map_err(|_| ())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let local = LocalSet::new();
    // Keep these listeners across the runtime handoff, including events arriving
    // during cleanup. They carry cancellation only, not native/private state.
    let (mut interrupt, mut terminate) = {
        let _entered = runtime.enter();
        (
            signal(SignalKind::interrupt()).map_err(|_| ())?,
            signal(SignalKind::terminate()).map_err(|_| ())?,
        )
    };
    let mut closure_notice = None;
    let mut presentation_ready = false;
    #[cfg(all(
        feature = "native-device-recovery-desktop",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    let mut recovery_selection = None;
    let result = runtime.block_on(local.run_until(async {
        // Both cancellation signals are registered before any owned source.
        let mut startup =
            NativeLogindStartupV1::begin(&local, configuration.idle).map_err(|_| ())?;
        let ready = {
            let waiting = startup.wait_ready();
            tokio::pin!(waiting);
            tokio::select! {
                biased;
                _ = interrupt.recv() => false,
                _ = terminate.recv() => false,
                result = &mut waiting => result.is_ok(),
            }
        };
        if !ready {
            cleanup_startup(&mut startup).await;
            return Err(());
        }
        // The native source must be ready BEFORE spawning the child, whose
        // bootstrap deadline is shorter than the source's original startup cap.
        let Ok(child) =
            LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(executable, &desktop)
        else {
            cleanup_startup(&mut startup).await;
            return Err(());
        };
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        let mut attachment = if authentication.is_some() {
            LinuxClientAttachmentV1::start_with_unlock_intent_handoff(child, storage, profiles)
        } else {
            LinuxClientAttachmentV1::start_with_profile_handoff(child, storage, profiles)
        };
        #[cfg(not(feature = "native-linux-core-unlock-composition-evidence"))]
        let mut attachment =
            LinuxClientAttachmentV1::start_with_profile_handoff(child, storage, profiles);
        let completion = {
            let supervisor = startup.take_profile_supervisor(&mut attachment);
            match supervisor {
                Ok(mut supervisor) => {
                    let configured = supervisor.configure_profile_roles(roles).is_ok();
                    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                    let configured = configured
                        && authentication
                            .map(|authentication| {
                                authentication.configure(&mut supervisor, &desktop)
                            })
                            .transpose()
                            .is_ok();
                    #[cfg(all(
                        feature = "native-device-recovery-desktop",
                        feature = "native-linux-core-unlock-composition-evidence"
                    ))]
                    let configured = configured
                        && (recovery.is_none()
                            || supervisor.enable_recovery_after_detach().is_ok());
                    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                    let configured = configured
                        && private_revocation
                            .map(|delivery| {
                                supervisor.configure_private_revocation_delivery(delivery)
                            })
                            .transpose()
                            .is_ok();
                    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
                    let configured = configured
                        && private_revocation_reception
                            .map(|reception| {
                                supervisor.configure_private_revocation_reception(reception)
                            })
                            .transpose()
                            .is_ok();
                    let completion = drive_supervisor(
                        &mut supervisor,
                        &local,
                        configuration.idle,
                        &mut interrupt,
                        &mut terminate,
                        configured,
                    )
                    .await;
                    #[cfg(all(
                        feature = "native-device-recovery-desktop",
                        feature = "native-linux-core-unlock-composition-evidence"
                    ))]
                    if completion.0 {
                        recovery_selection = supervisor.take_recovery_selection();
                    }
                    Some(completion)
                }
                Err(_) => None,
            }
        };
        let result = if let Some((success, joined)) = completion {
            presentation_ready = joined;
            if success { Ok(()) } else { Err(()) }
        } else {
            cleanup_unattached(&mut attachment).await;
            cleanup_startup(&mut startup).await;
            Err(())
        };
        // Retain only fixed history after the supervisor's exclusive borrow ends.
        // This is not evidence that every renderer attempt reached the core.
        closure_notice = attachment.closure_notice();
        result
    }));
    pool.close();
    registry.close();
    drop((pool, registry));
    drop(local);
    drop(runtime);
    // Prepared authentication was consumed by the completed startup future.
    drop((configuration.client, configuration.desktop));
    #[cfg(all(
        feature = "native-device-recovery-desktop",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    if result.is_ok()
        && let Some(slot) = recovery_selection
    {
        let (mut profiles, roles) = recovery.ok_or(())?;
        let index = usize::from(slot.ordinal() - 1);
        let (profile, _) = profiles[index].take().ok_or(())?;
        let role = roles[index].ok_or(())?;
        return desktop::run(profile, role, &desktop).map_err(|message| {
            eprintln!("{message}");
        });
    }
    if result.is_err() {
        // Terminal fallback remains available even without an admitted presenter.
        eprintln!("{}", closure_feedback::message(closure_notice));
        if presentation_ready && let Some(executable) = presentation {
            // This never upgrades the original failed run or its cleanup status.
            let _ = closure_feedback::present(
                executable,
                &desktop,
                closure_notice,
                &mut interrupt,
                &mut terminate,
            );
        }
    }
    result
}

fn refused() -> std::process::ExitCode {
    eprintln!("Native profile launcher refused or stopped without confirmed orderly completion.");
    std::process::ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn help() {
    println!(
        "Opt-in encrypted profile client; ordinary mode stays locked and production remains disabled.\nUsage: wobbegong-native-profile-launcher --config ABSOLUTE_FILE --authorize-client-sha256 INDEPENDENTLY_AUTHORIZED_HEX --trust-configured-wayland-desktop\nPrepare configuration only: wobbegong-native-profile-launcher --prepare-new-profile ABSOLUTE_NEW_CONFIG --client ABSOLUTE_CLIENT --wayland ABSOLUTE_SOCKET --database ABSOLUTE_NEW_DATABASE --authorize-client-sha256 INDEPENDENTLY_AUTHORIZED_HEX --trust-configured-wayland-desktop\nFor a replacement device, use --prepare-recovery-profile with the same options, then create an offer with wobbegong-device-recovery.\nPreparation never creates a database, accesses a keyring or launches a child. No downloads or automatic profile selection. Ordinary mode provides no fresh-human authentication. Explicit authenticated evidence mode can serve bounded conversation and message views; no mode enables production sending."
    );
    println!("{}", closure_feedback::USAGE);
    #[cfg(all(
        feature = "native-linux-profile-creation-ceremony-evidence",
        feature = "native-linux-authentication-attempt-service-evidence",
        feature = "native-device-recovery-desktop",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    println!(
        "Guided native accounts: setup-first-device to create, open-profile to open an existing first or recovered device. Both require a trusted Wayland terminal, independently authorized native tools and an admitted authentication service."
    );
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    println!("{}", authentication::USAGE);
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    println!(
        "Private revocation delivery: append --private-revocation-slot SLOT --private-revocation-paths ABSOLUTE_FILE to the authenticated invocation. Private receiving: append --private-revocation-receiver-slot SLOT --private-revocation-receiver-path ABSOLUTE_FILE. Use delivery flags before receiver flags when both are present."
    );
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    println!("{}", creation::USAGE);
    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    println!("{}", authentication::HOST_USAGE);
    #[cfg(all(
        feature = "native-linux-core-unlock-composition-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    println!("{}", contact::USAGE);
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    {
        let mut values = std::env::args_os().skip(1).peekable();
        let Ok(presentation) = closure_feedback::arguments(&mut values) else {
            return refused();
        };
        if let Some(command @ ("setup-first-device" | "open-profile")) =
            values.peek().and_then(|value| value.to_str())
        {
            let opening = command == "open-profile";
            values.next();
            if values.next().is_some() || presentation.is_some() {
                return refused();
            }
            #[cfg(all(
                feature = "native-linux-profile-creation-ceremony-evidence",
                feature = "native-linux-authentication-attempt-service-evidence",
                feature = "native-device-recovery-desktop",
                feature = "native-linux-core-unlock-composition-evidence"
            ))]
            return if opening {
                first_device::open_profile()
            } else {
                first_device::invoke()
            };
            #[cfg(not(all(
                feature = "native-linux-profile-creation-ceremony-evidence",
                feature = "native-linux-authentication-attempt-service-evidence",
                feature = "native-device-recovery-desktop",
                feature = "native-linux-core-unlock-composition-evidence"
            )))]
            {
                let action = if opening {
                    "Opening a native profile"
                } else {
                    "First-device setup"
                };
                eprintln!("{action} requires the complete --native-profile-tools installation.");
                return std::process::ExitCode::FAILURE;
            }
        } else if values.peek().is_some_and(|value| value == "--help") {
            values.next();
            if values.next().is_none() {
                help();
                return std::process::ExitCode::SUCCESS;
            }
        } else if values
            .peek()
            .is_some_and(|value| value == "--create-profile-config")
        {
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            {
                return creation::invoke(values);
            }
            #[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
            {
                eprintln!(
                    "Account creation refused or completion uncertain; inspect retained state before retrying. No automatic retry or rollback was performed."
                );
                return std::process::ExitCode::FAILURE;
            }
        } else if values.peek().is_some_and(|value| {
            value == "--prepare-new-profile" || value == "--prepare-recovery-profile"
        }) {
            if let Ok(arguments) = prepare::arguments(values)
                && prepare::run(&arguments).is_ok()
            {
                println!("Profile configuration prepared.");
                return std::process::ExitCode::SUCCESS;
            }
            eprintln!(
                "Configuration preparation refused or publication uncertain; existing files were not replaced. Inspect owned configuration before retrying."
            );
            return std::process::ExitCode::FAILURE;
        } else if values
            .peek()
            .is_some_and(|value| value == "--contact-prompt-config")
        {
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            if let Ok(arguments) = contact::arguments(values)
                && run(&arguments, presentation.as_ref()).is_ok()
            {
                return std::process::ExitCode::SUCCESS;
            }
        } else if values
            .peek()
            .is_some_and(|value| value == "--credential-host-config")
        {
            #[cfg(all(
                feature = "native-linux-core-unlock-composition-evidence",
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            if let Ok(arguments) = authentication::host_arguments(values)
                && run(&arguments, presentation.as_ref()).is_ok()
            {
                return std::process::ExitCode::SUCCESS;
            }
        } else if values
            .peek()
            .is_some_and(|value| value == "--authenticated-config")
        {
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            if let Ok(arguments) = authentication::arguments(values)
                && run(&arguments, presentation.as_ref()).is_ok()
            {
                return std::process::ExitCode::SUCCESS;
            }
        } else if let Ok(arguments) = config::arguments(values)
            && run(&arguments, presentation.as_ref()).is_ok()
        {
            return std::process::ExitCode::SUCCESS;
        }
    }
    refused()
}
