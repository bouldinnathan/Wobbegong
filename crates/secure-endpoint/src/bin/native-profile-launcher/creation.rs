//! Explicit ordinary account creation through the fixed native ceremony.
use super::config;
use std::{
    cell::Cell,
    fs::File,
    time::{Duration, Instant},
};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, TrustedDesktopWaylandV1};
use wobbegong_secure_endpoint::integration_evidence::{
    NativeAuthenticationAttemptServiceV1, NativeAuthenticationHostProgressV1,
    NativeAuthenticationHostV1, NativeLifecycleControllerV1, NativeLogindErrorV1,
    NativeProfileConfigurationV1,
};
#[path = "creation_arguments.rs"]
mod arguments;
pub(super) use arguments::parse;

#[derive(Clone, Copy)]
pub(super) enum FailureStage {
    Configuration,
    Programs,
    AttemptService,
    Runtime,
    DesktopSession,
    DesktopSessionError(NativeLogindErrorV1),
    AuthenticationHost,
    Consent,
    Commit,
    CleanupHostLate,
    CleanupHostTimeout,
    CleanupHostObservation,
    CleanupDesktopSession(NativeLogindErrorV1),
    Cancellation,
}
impl FailureStage {
    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Configuration => "profile configuration checks",
            Self::Programs => "authorized program checks",
            Self::AttemptService => "authentication attempt service checks",
            Self::Runtime => "local runtime startup",
            Self::DesktopSession => "local desktop session verification",
            Self::DesktopSessionError(NativeLogindErrorV1::Configuration) => {
                "local desktop lifecycle configuration"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::SourceUnavailable) => {
                "local desktop lifecycle source unavailable"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::UnsupportedSession) => {
                "unsupported local desktop session"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::SourceLost) => {
                "local desktop lifecycle source lost"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorUnavailable) => {
                "local sleep inhibitor transport unavailable"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorAccessDenied) => {
                "local sleep inhibitor access denied"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorInvalidArguments) => {
                "local sleep inhibitor arguments rejected"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorSessionUnavailable) => {
                "local sleep inhibitor session unavailable"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorOperationInProgress) => {
                "local guarded sleep operation already in progress"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorLimitReached) => {
                "local sleep inhibitor limit reached"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorQueueFull) => {
                "local D-Bus message queue full"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusLimitsExceeded) => {
                "local D-Bus LimitsExceeded reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusLimitsExceededNoDetail) => {
                "local D-Bus LimitsExceeded reply without detail"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusQueueDetail) => {
                "local D-Bus queue-limit reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusMatchRuleDetail) => {
                "local D-Bus match-rule limit reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusMessageSizeDetail) => {
                "local D-Bus message-size limit reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusConnectionDetail) => {
                "local D-Bus connection-limit reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusPendingReplyDetail) => {
                "local D-Bus pending-reply limit reply"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorBusRefused) => {
                "local D-Bus inhibitor reply refused"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorUnexpectedReplySource) => {
                "local sleep inhibitor reply from unexpected source"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorRefused) => {
                "local sleep inhibitor request refused"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorLimitUnavailable) => {
                "local sleep inhibitor delay limit unavailable"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::InhibitorDescriptorUnavailable) => {
                "local sleep inhibitor descriptor unavailable"
            }
            Self::DesktopSessionError(NativeLogindErrorV1::CleanupUnconfirmed) => {
                "local desktop cleanup unconfirmed"
            }
            Self::AuthenticationHost => "authentication host startup",
            Self::Consent => "account authentication and creation consent",
            Self::Commit => "native account creation",
            Self::CleanupHostLate => "owned process cleanup exceeded its grace period",
            Self::CleanupHostTimeout => "owned process cleanup timed out",
            Self::CleanupHostObservation => "owned process cleanup could not be observed",
            Self::CleanupDesktopSession(error) => Self::DesktopSessionError(error).description(),
            Self::Cancellation => "cancellation",
        }
    }
}

pub(super) const USAGE: &str = "Create an account (explicit opt-in): --create-profile-config ABSOLUTE_CONFIG --slot 1..4 --host ABSOLUTE_HOST --prompt ABSOLUTE_PROMPT --worker ABSOLUTE_WORKER --exec-helper ABSOLUTE_HELPER --counter-directory ABSOLUTE_DIRECTORY --counter-socket NAME --authorize-client-sha256 REVIEWED_HEX --authorize-host-sha256 REVIEWED_HEX --authorize-prompt-sha256 REVIEWED_HEX --authorize-worker-sha256 REVIEWED_HEX --authorize-exec-sha256 REVIEWED_HEX --authorize-pam-module-sha256 REVIEWED_HEX --authorize-pam-helper-sha256 REVIEWED_HEX --trust-configured-wayland-desktop --trust-configured-authentication-service. Requires a genuine local graphical session, admitted programs/service and fresh creation consent. Success leaves the profile locked; no production sending.";

fn counter_directory(path: &std::path::Path) -> Result<File, ()> {
    use rustix::fs::{self, FileType, Mode, OFlags};
    let trusted = |fd: &rustix::fd::OwnedFd| -> Result<(), ()> {
        let s = fs::fstat(fd).map_err(|_| ())?;
        if FileType::from_raw_mode(s.st_mode) != FileType::Directory
            || s.st_uid != 0
            || s.st_gid != 0
            || s.st_nlink == 0
            || s.st_mode & 0o6000 != 0
            || (s.st_mode & 0o022 != 0 && s.st_mode & 0o1000 == 0)
        {
            return Err(());
        }
        Ok(())
    };
    let path = config::absolute_path(path.to_str().ok_or(())?)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = fs::open(c"/", flags, Mode::empty()).map_err(|_| ())?;
    trusted(&directory)?;
    for part in path.to_str().ok_or(())?[1..].split('/') {
        let next = fs::openat(&directory, part, flags, Mode::empty()).map_err(|_| ())?;
        trusted(&directory)?;
        trusted(&next)?;
        directory = next;
    }
    Ok(File::from(directory))
}

async fn cleanup_host(host: &mut NativeAuthenticationHostV1) -> Result<(), FailureStage> {
    host.begin_cleanup();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observation_failed = false;
    loop {
        match host.poll_cleanup() {
            Ok((true, true)) => return Err(FailureStage::CleanupHostLate),
            Ok((true, false)) => return Ok(()),
            Ok((false, _)) => {}
            Err(_) => observation_failed = true,
        }
        if Instant::now() >= deadline {
            return Err(if observation_failed {
                FailureStage::CleanupHostObservation
            } else {
                FailureStage::CleanupHostTimeout
            });
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn report_cleanup_failure(
    operation_failed: bool,
    phase: &Cell<FailureStage>,
    clean_host: Result<(), FailureStage>,
    clean_source: Result<(), NativeLogindErrorV1>,
) -> Result<(), ()> {
    let host_error = clean_host.err();
    let source_error = clean_source.err();
    if host_error.is_none() && source_error.is_none() {
        return Ok(());
    }
    if operation_failed {
        eprintln!(
            "Account creation operation stopped during {}.",
            phase.get().description()
        );
    }
    if let Some(stage) = host_error {
        if let Some(error) = source_error {
            eprintln!(
                "Additional cleanup check failed during {}.",
                FailureStage::CleanupDesktopSession(error).description()
            );
        }
        phase.set(stage);
    } else if let Some(error) = source_error {
        phase.set(FailureStage::CleanupDesktopSession(error));
    }
    Err(())
}

pub(super) fn run(args: &arguments::Arguments) -> Result<(), FailureStage> {
    run_with_setup(args, || Ok(None))
}

pub(super) fn run_with_setup(
    args: &arguments::Arguments,
    setup: impl FnOnce() -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, ()>,
) -> Result<(), FailureStage> {
    let stage = Cell::new(FailureStage::Configuration);
    run_inner(args, &stage, setup).map_err(|()| stage.get())
}

pub(super) fn invoke(
    values: impl IntoIterator<Item = std::ffi::OsString>,
) -> std::process::ExitCode {
    if let Ok(arguments) = parse(values) {
        match run(&arguments) {
            Ok(()) => {
                println!("Account created; profile remains locked and unselected.");
                return std::process::ExitCode::SUCCESS;
            }
            Err(stage) => {
                eprintln!("Account creation stopped during {}.", stage.description());
            }
        }
    }
    eprintln!(
        "Account creation refused or completion uncertain; inspect retained state before retrying. No automatic retry or rollback was performed."
    );
    std::process::ExitCode::FAILURE
}

fn run_inner(
    args: &arguments::Arguments,
    phase: &Cell<FailureStage>,
    setup: impl FnOnce() -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, ()>,
) -> Result<(), ()> {
    use rustix::process::{getegid, geteuid, getgid, getuid};
    use tokio::{
        signal::unix::{SignalKind, signal},
        task::LocalSet,
    };
    if getuid().is_root() || getuid() != geteuid() || getgid() != getegid() {
        return Err(());
    }
    phase.set(FailureStage::Programs);
    let (host, prompt, worker, exec) = (
        stage(args, 0)?,
        stage(args, 1)?,
        stage(args, 2)?,
        stage(args, 3)?,
    );
    phase.set(FailureStage::AttemptService);
    let service = NativeAuthenticationAttemptServiceV1::from_directory(
        counter_directory(&args.counter_directory)?,
        &args.counter_socket,
    )
    .map_err(|_| ())?;
    phase.set(FailureStage::Configuration);
    // A guided first device publishes only after all helper binaries and
    // the attempt service socket have passed the same checks as manual setup.
    let prepared = setup()?;
    let configuration = match &prepared {
        Some(bytes) => config::parse(bytes)?,
        None => config::read_configuration(&args.configuration)?,
    };
    let desktop = TrustedDesktopWaylandV1::new(&configuration.desktop).map_err(|_| ())?;
    let owner = NativeProfileConfigurationV1::open(&args.configuration).map_err(|_| ())?;
    if let Some(expected) = prepared {
        // The owner holds the writer lock and rechecks its own snapshot on
        // every transition. Refuse a different document before spawning.
        let mut file = config::open_regular(&args.configuration)?;
        if config::format::read_document(&mut file)? != expected {
            return Err(());
        }
    }
    phase.set(FailureStage::Runtime);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    let local = LocalSet::new();
    runtime.block_on(local.run_until(async {
        let mut interrupt = signal(SignalKind::interrupt()).map_err(|_| ())?;
        let mut terminate = signal(SignalKind::terminate()).map_err(|_| ())?;
        phase.set(FailureStage::DesktopSession);
        // Native startup has its own original bound; keep its owners until it
        // returns rather than discarding startup cleanup on a signal race.
        let (controller, mut source) =
            NativeLifecycleControllerV1::start_logind_in(&local, configuration.idle)
                .await
                .map_err(|error| {
                    phase.set(FailureStage::DesktopSessionError(error));
                })?;
        phase.set(FailureStage::AuthenticationHost);
        let host = NativeAuthenticationHostV1::spawn_authorized(
            host,
            prompt,
            worker,
            exec,
            &desktop,
            args.policy,
            Instant::now() + Duration::from_secs(5),
        );
        let Ok(mut host) = host else {
            let _ = source.shutdown().await;
            controller.shutdown().await;
            return Err(());
        };
        let result = {
            let operation = async {
                loop {
                    match host.poll_once().map_err(|_| ())? {
                        NativeAuthenticationHostProgressV1::Ready => break,
                        NativeAuthenticationHostProgressV1::Starting => (),
                        _ => return Err(()),
                    }
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                // Only begin the original creation clock after host pairing.
                // The fixed admission rechecks the held configuration and exact
                // desktop, derives account/context and spends the actual debit.
                phase.set(FailureStage::Configuration);
                let intent = owner
                    .prepare_creation(args.slot, Instant::now() + Duration::from_secs(30))
                    .map_err(|_| ())?;
                phase.set(FailureStage::Consent);
                let admitted = intent
                    .authenticate_creation(args.client, &mut source, &mut host, service)
                    .await
                    .map_err(|_| ())?;
                phase.set(FailureStage::Commit);
                let locked = admitted
                    .commit(&mut source, &mut host)
                    .await
                    .map_err(|_| ())?;
                drop(locked);
                Ok(())
            };
            tokio::pin!(operation);
            tokio::select! {
                biased;
                _ = interrupt.recv() => { phase.set(FailureStage::Cancellation); Err(()) },
                _ = terminate.recv() => { phase.set(FailureStage::Cancellation); Err(()) },
                result = &mut operation => result,
            }
        };
        // Never report success until observed cleanup; a refusal may follow
        // durable creation. No rollback, automatic genesis retry or unlock.
        let clean_host = cleanup_host(&mut host).await;
        let clean_source = source.shutdown().await;
        controller.shutdown().await;
        report_cleanup_failure(result.is_err(), phase, clean_host, clean_source)?;
        result
    }))
}

fn stage(args: &arguments::Arguments, index: usize) -> Result<LinuxClientExecutableV1, ()> {
    LinuxClientExecutableV1::stage_authorized_local_build(
        config::open_regular(&args.programs[index])?,
        args.digests[index],
    )
    .map_err(|_| ())
}

#[cfg(test)]
mod failure_stage_tests {
    use super::FailureStage;
    use wobbegong_secure_endpoint::integration_evidence::NativeLogindErrorV1;

    #[test]
    fn login1_errors_map_to_fixed_content_free_creation_stages() {
        let cases = [
            (
                NativeLogindErrorV1::Configuration,
                "local desktop lifecycle configuration",
            ),
            (
                NativeLogindErrorV1::SourceUnavailable,
                "local desktop lifecycle source unavailable",
            ),
            (
                NativeLogindErrorV1::UnsupportedSession,
                "unsupported local desktop session",
            ),
            (
                NativeLogindErrorV1::SourceLost,
                "local desktop lifecycle source lost",
            ),
            (
                NativeLogindErrorV1::InhibitorUnavailable,
                "local sleep inhibitor transport unavailable",
            ),
            (
                NativeLogindErrorV1::InhibitorAccessDenied,
                "local sleep inhibitor access denied",
            ),
            (
                NativeLogindErrorV1::InhibitorInvalidArguments,
                "local sleep inhibitor arguments rejected",
            ),
            (
                NativeLogindErrorV1::InhibitorSessionUnavailable,
                "local sleep inhibitor session unavailable",
            ),
            (
                NativeLogindErrorV1::InhibitorOperationInProgress,
                "local guarded sleep operation already in progress",
            ),
            (
                NativeLogindErrorV1::InhibitorLimitReached,
                "local sleep inhibitor limit reached",
            ),
            (
                NativeLogindErrorV1::InhibitorRefused,
                "local sleep inhibitor request refused",
            ),
            (
                NativeLogindErrorV1::InhibitorLimitUnavailable,
                "local sleep inhibitor delay limit unavailable",
            ),
            (
                NativeLogindErrorV1::InhibitorDescriptorUnavailable,
                "local sleep inhibitor descriptor unavailable",
            ),
            (
                NativeLogindErrorV1::CleanupUnconfirmed,
                "local desktop cleanup unconfirmed",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(
                FailureStage::DesktopSessionError(error).description(),
                expected
            );
        }
    }

    #[test]
    fn bus_error_categories_map_to_fixed_content_free_creation_stages() {
        let cases = [
            (
                NativeLogindErrorV1::InhibitorQueueFull,
                "local D-Bus message queue full",
            ),
            (
                NativeLogindErrorV1::InhibitorBusLimitsExceeded,
                "local D-Bus LimitsExceeded reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusLimitsExceededNoDetail,
                "local D-Bus LimitsExceeded reply without detail",
            ),
            (
                NativeLogindErrorV1::InhibitorBusQueueDetail,
                "local D-Bus queue-limit reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusMatchRuleDetail,
                "local D-Bus match-rule limit reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusMessageSizeDetail,
                "local D-Bus message-size limit reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusConnectionDetail,
                "local D-Bus connection-limit reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusPendingReplyDetail,
                "local D-Bus pending-reply limit reply",
            ),
            (
                NativeLogindErrorV1::InhibitorBusRefused,
                "local D-Bus inhibitor reply refused",
            ),
            (
                NativeLogindErrorV1::InhibitorUnexpectedReplySource,
                "local sleep inhibitor reply from unexpected source",
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(
                FailureStage::DesktopSessionError(error).description(),
                expected
            );
        }
    }

    #[test]
    fn cleanup_categories_map_to_fixed_content_free_stages() {
        let cases = [
            (
                FailureStage::CleanupHostLate,
                "owned process cleanup exceeded its grace period",
            ),
            (
                FailureStage::CleanupHostTimeout,
                "owned process cleanup timed out",
            ),
            (
                FailureStage::CleanupHostObservation,
                "owned process cleanup could not be observed",
            ),
            (
                FailureStage::CleanupDesktopSession(NativeLogindErrorV1::SourceLost),
                "local desktop lifecycle source lost",
            ),
        ];
        for (stage, expected) in cases {
            assert_eq!(stage.description(), expected);
        }
    }
}
