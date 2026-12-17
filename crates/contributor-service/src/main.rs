#![forbid(unsafe_code)]

use std::env;
use std::ffi::{OsStr, OsString};
use std::fmt::{self, Display, Formatter};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use wobbegong_contributor_control::{
    ConsentAcknowledgements, ContributionMode, ContributionPolicy, ExplicitConsent, ResourceLimits,
};
use wobbegong_contributor_service::{
    ContributorService, ServiceError, ServiceStatus, TornTailStatus, default_state_directory,
};

const USAGE: &str = "\
wobbegong-contributor: durable local control-plane simulation (no runner or network)\n\
\n\
Usage:\n\
  wobbegong-contributor [--state-dir PATH] init\n\
  wobbegong-contributor [--state-dir PATH] status\n\
  wobbegong-contributor [--state-dir PATH] pause --expected-generation N\n\
  wobbegong-contributor [--state-dir PATH] resume --expected-generation N\n\
  wobbegong-contributor [--state-dir PATH] drain --expected-generation N\n\
  wobbegong-contributor [--state-dir PATH] complete-drain --expected-generation N\n\
  wobbegong-contributor [--state-dir PATH] stop\n\
  wobbegong-contributor [--state-dir PATH] activate OPTIONS\n\
\n\
Activation OPTIONS (every item is required):\n\
  --expected-generation N\n\
  --policy-generation N\n\
  --consent-sequence N\n\
  --capacity-cpu-millicores N\n\
  --capacity-memory-bytes N\n\
  --capacity-disk-bytes N\n\
  --capacity-egress-bytes-per-second N\n\
  --foreground-cpu-millicores N\n\
  --foreground-memory-bytes N\n\
  --foreground-disk-bytes N\n\
  --foreground-egress-bytes-per-second N\n\
  --cap-cpu-millicores N\n\
  --cap-memory-bytes N\n\
  --cap-disk-bytes N\n\
  --cap-egress-bytes-per-second N\n\
  --acknowledge-resource-limits\n\
  --acknowledge-control-plane-only\n\
  --acknowledge-no-jobs-or-network\n\
  --acknowledge-no-rewards-or-value\n\
\n\
All numbers are canonical unsigned decimal. `Active` never authorizes work.\n";

fn main() -> ExitCode {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    match run(env::args_os().skip(1), &mut stdout) {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(message)) => {
            let _ = writeln!(stderr, "error: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
        Err(error) => {
            let _ = writeln!(stderr, "error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    arguments: impl IntoIterator<Item = OsString>,
    output: &mut impl Write,
) -> Result<(), CliError> {
    match parse_arguments(arguments)? {
        Invocation::Help => {
            output.write_all(USAGE.as_bytes())?;
            Ok(())
        }
        Invocation::Command {
            state_directory,
            command,
        } => execute(state_directory, command, output),
    }
}

fn execute(
    state_directory: PathBuf,
    command: Command,
    output: &mut impl Write,
) -> Result<(), CliError> {
    match command {
        Command::Init => {
            let service = ContributorService::create(state_directory)?;
            write_status(output, service.status()?)?;
        }
        Command::Status => {
            write_status(output, ContributorService::inspect(state_directory)?)?;
        }
        Command::Activate(activation) => {
            let mut service = ContributorService::open(state_directory)?;
            let policy = ContributionPolicy::new(
                activation.policy_generation,
                activation.capacity.into_limits(),
                activation.foreground.into_limits(),
                activation.cap.into_limits(),
            )?;
            let consent = ExplicitConsent::new(
                activation.consent_sequence,
                activation.policy_generation,
                ConsentAcknowledgements::ALL,
            )?;
            service.activate(activation.expected_generation, policy, consent)?;
            write_status(output, service.status()?)?;
        }
        Command::Pause {
            expected_generation,
        } => {
            let mut service = ContributorService::open(state_directory)?;
            service.pause(expected_generation)?;
            write_status(output, service.status()?)?;
        }
        Command::Resume {
            expected_generation,
        } => {
            let mut service = ContributorService::open(state_directory)?;
            service.resume(expected_generation)?;
            write_status(output, service.status()?)?;
        }
        Command::Drain {
            expected_generation,
        } => {
            let mut service = ContributorService::open(state_directory)?;
            service.begin_drain(expected_generation)?;
            write_status(output, service.status()?)?;
        }
        Command::CompleteDrain {
            expected_generation,
        } => {
            let mut service = ContributorService::open(state_directory)?;
            service.complete_drain(expected_generation)?;
            write_status(output, service.status()?)?;
        }
        Command::Stop => {
            let mut service = ContributorService::open(state_directory)?;
            service.stop()?;
            write_status(output, service.status()?)?;
        }
    }
    Ok(())
}

fn write_status(output: &mut impl Write, status: ServiceStatus) -> io::Result<()> {
    let snapshot = status.snapshot();
    writeln!(output, "format=wobbegong-contributor-status-v1")?;
    writeln!(output, "mode={}", mode_name(snapshot.mode()))?;
    writeln!(output, "controller_generation={}", snapshot.generation())?;
    writeln!(output, "journal_event_records={}", status.event_records())?;
    writeln!(output, "journal_bytes={}", status.journal_bytes())?;
    writeln!(output, "torn_tail={}", torn_tail_name(status.torn_tail()))?;
    writeln!(output, "durability={}", status.durability())?;
    writeln!(output, "rollback_protected={}", status.rollback_protected())?;
    writeln!(
        output,
        "workload_safety_moratorium_active={}",
        status.workload_safety_moratorium_active()
    )?;
    writeln!(
        output,
        "crypto_economic_moratorium_active={}",
        status.crypto_economic_moratorium_active()
    )?;
    writeln!(
        output,
        "workload_execution_available={}",
        status.workload_execution_available()
    )?;
    writeln!(
        output,
        "external_job_intake_available={}",
        status.external_job_intake_available()
    )?;
    writeln!(
        output,
        "network_io_available={}",
        status.network_io_available()
    )?;
    writeln!(
        output,
        "economic_value_available={}",
        status.economic_value_available()
    )?;
    writeln!(output, "consent_active={}", snapshot.consent_is_active())?;
    writeln!(
        output,
        "synthetic_control_intake_open={}",
        snapshot.synthetic_control_intake_open()
    )?;
    writeln!(
        output,
        "last_accepted_consent_sequence={}",
        snapshot.last_accepted_consent_sequence()
    )?;
    writeln!(
        output,
        "last_accepted_policy_generation={}",
        snapshot.last_accepted_policy_generation()
    )?;
    match snapshot.consent_sequence() {
        Some(sequence) => writeln!(output, "active_consent_sequence={sequence}")?,
        None => writeln!(output, "active_consent_sequence=none")?,
    }
    if let Some(policy) = snapshot.policy() {
        writeln!(output, "policy_generation={}", policy.generation())?;
        write_limits(output, "capacity", policy.observed_capacity())?;
        write_limits(output, "foreground", policy.protected_foreground())?;
        write_limits(output, "cap", policy.contribution_caps())?;
    } else {
        writeln!(output, "policy_generation=none")?;
    }
    Ok(())
}

fn write_limits(output: &mut impl Write, prefix: &str, limits: ResourceLimits) -> io::Result<()> {
    writeln!(
        output,
        "{prefix}_cpu_millicores={}",
        limits.cpu_millicores()
    )?;
    writeln!(output, "{prefix}_memory_bytes={}", limits.memory_bytes())?;
    writeln!(output, "{prefix}_disk_bytes={}", limits.disk_bytes())?;
    writeln!(
        output,
        "{prefix}_egress_bytes_per_second={}",
        limits.egress_bytes_per_second()
    )
}

const fn mode_name(mode: ContributionMode) -> &'static str {
    match mode {
        ContributionMode::Off => "off",
        ContributionMode::Active => "active",
        ContributionMode::Paused => "paused",
        ContributionMode::Draining => "draining",
        ContributionMode::Stopped => "stopped",
    }
}

const fn torn_tail_name(status: TornTailStatus) -> &'static str {
    match status {
        TornTailStatus::None => "none",
        TornTailStatus::PresentUnmodified => "present-unmodified",
        TornTailStatus::RepairedOnOpen => "repaired-on-open",
    }
}

#[derive(Debug)]
enum CliError {
    Usage(String),
    Service(ServiceError),
    Control(wobbegong_contributor_control::ControlError),
    Io(io::Error),
}

impl Display for CliError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => formatter.write_str(message),
            Self::Service(error) => Display::fmt(error, formatter),
            Self::Control(error) => write!(formatter, "control policy rejected: {error}"),
            Self::Io(error) => write!(formatter, "output error: {error}"),
        }
    }
}

impl From<ServiceError> for CliError {
    fn from(error: ServiceError) -> Self {
        Self::Service(error)
    }
}

impl From<wobbegong_contributor_control::ControlError> for CliError {
    fn from(error: wobbegong_contributor_control::ControlError) -> Self {
        Self::Control(error)
    }
}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Invocation {
    Help,
    Command {
        state_directory: PathBuf,
        command: Command,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Command {
    Init,
    Status,
    Activate(Activation),
    Pause { expected_generation: u64 },
    Resume { expected_generation: u64 },
    Drain { expected_generation: u64 },
    CompleteDrain { expected_generation: u64 },
    Stop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Activation {
    expected_generation: u64,
    policy_generation: u64,
    consent_sequence: u64,
    capacity: LimitValues,
    foreground: LimitValues,
    cap: LimitValues,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LimitValues {
    cpu_millicores: u64,
    memory_bytes: u64,
    disk_bytes: u64,
    egress_bytes_per_second: u64,
}

impl LimitValues {
    const fn into_limits(self) -> ResourceLimits {
        ResourceLimits::new(
            self.cpu_millicores,
            self.memory_bytes,
            self.disk_bytes,
            self.egress_bytes_per_second,
        )
    }
}

fn parse_arguments(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, CliError> {
    let mut arguments = arguments.into_iter().peekable();
    if arguments
        .peek()
        .is_some_and(|value| value == OsStr::new("--help") || value == OsStr::new("help"))
    {
        let _ = arguments.next();
        ensure_no_arguments(arguments)?;
        return Ok(Invocation::Help);
    }

    let explicit_directory = if arguments
        .peek()
        .is_some_and(|value| value == OsStr::new("--state-dir"))
    {
        let _ = arguments.next();
        let path = arguments
            .next()
            .ok_or_else(|| usage("--state-dir requires a path"))?;
        if path.is_empty() {
            return Err(usage("--state-dir cannot be empty"));
        }
        Some(PathBuf::from(path))
    } else {
        None
    };

    let command = arguments
        .next()
        .ok_or_else(|| usage("a command is required"))?;
    let command = command
        .to_str()
        .ok_or_else(|| usage("command names must be UTF-8"))?;
    let command = match command {
        "init" => {
            ensure_no_arguments(arguments)?;
            Command::Init
        }
        "status" => {
            ensure_no_arguments(arguments)?;
            Command::Status
        }
        "activate" => Command::Activate(parse_activation(arguments)?),
        "pause" => Command::Pause {
            expected_generation: parse_expected_generation(arguments)?,
        },
        "resume" => Command::Resume {
            expected_generation: parse_expected_generation(arguments)?,
        },
        "drain" => Command::Drain {
            expected_generation: parse_expected_generation(arguments)?,
        },
        "complete-drain" => Command::CompleteDrain {
            expected_generation: parse_expected_generation(arguments)?,
        },
        "stop" => {
            ensure_no_arguments(arguments)?;
            Command::Stop
        }
        unknown => return Err(usage(format!("unknown command {unknown:?}"))),
    };
    let state_directory = match explicit_directory {
        Some(path) => path,
        None => default_state_directory()?,
    };
    Ok(Invocation::Command {
        state_directory,
        command,
    })
}

fn parse_expected_generation(
    mut arguments: impl Iterator<Item = OsString>,
) -> Result<u64, CliError> {
    let flag = arguments
        .next()
        .ok_or_else(|| usage("--expected-generation is required"))?;
    if flag != OsStr::new("--expected-generation") {
        return Err(usage(format!(
            "unexpected option {:?}; --expected-generation is required",
            flag.to_string_lossy()
        )));
    }
    let value = arguments
        .next()
        .ok_or_else(|| usage("--expected-generation requires a value"))?;
    let value = parse_u64("--expected-generation", &value)?;
    ensure_no_arguments(arguments)?;
    Ok(value)
}

#[derive(Default)]
struct ActivationBuilder {
    expected_generation: Option<u64>,
    policy_generation: Option<u64>,
    consent_sequence: Option<u64>,
    capacity: LimitBuilder,
    foreground: LimitBuilder,
    cap: LimitBuilder,
    acknowledgements: u8,
}

#[derive(Default)]
struct LimitBuilder {
    cpu_millicores: Option<u64>,
    memory_bytes: Option<u64>,
    disk_bytes: Option<u64>,
    egress_bytes_per_second: Option<u64>,
}

fn parse_activation(mut arguments: impl Iterator<Item = OsString>) -> Result<Activation, CliError> {
    let mut builder = ActivationBuilder::default();
    while let Some(flag) = arguments.next() {
        let flag = flag
            .to_str()
            .ok_or_else(|| usage("activation option names must be UTF-8"))?;
        match flag {
            "--acknowledge-resource-limits" => {
                set_acknowledgement(&mut builder.acknowledgements, 1 << 0, flag)?;
            }
            "--acknowledge-control-plane-only" => {
                set_acknowledgement(&mut builder.acknowledgements, 1 << 1, flag)?;
            }
            "--acknowledge-no-jobs-or-network" => {
                set_acknowledgement(&mut builder.acknowledgements, 1 << 2, flag)?;
            }
            "--acknowledge-no-rewards-or-value" => {
                set_acknowledgement(&mut builder.acknowledgements, 1 << 3, flag)?;
            }
            "--expected-generation" => {
                parse_option_value(&mut builder.expected_generation, flag, arguments.next())?;
            }
            "--policy-generation" => {
                parse_option_value(&mut builder.policy_generation, flag, arguments.next())?;
            }
            "--consent-sequence" => {
                parse_option_value(&mut builder.consent_sequence, flag, arguments.next())?;
            }
            "--capacity-cpu-millicores" => {
                parse_option_value(&mut builder.capacity.cpu_millicores, flag, arguments.next())?;
            }
            "--capacity-memory-bytes" => {
                parse_option_value(&mut builder.capacity.memory_bytes, flag, arguments.next())?;
            }
            "--capacity-disk-bytes" => {
                parse_option_value(&mut builder.capacity.disk_bytes, flag, arguments.next())?;
            }
            "--capacity-egress-bytes-per-second" => parse_option_value(
                &mut builder.capacity.egress_bytes_per_second,
                flag,
                arguments.next(),
            )?,
            "--foreground-cpu-millicores" => parse_option_value(
                &mut builder.foreground.cpu_millicores,
                flag,
                arguments.next(),
            )?,
            "--foreground-memory-bytes" => {
                parse_option_value(&mut builder.foreground.memory_bytes, flag, arguments.next())?;
            }
            "--foreground-disk-bytes" => {
                parse_option_value(&mut builder.foreground.disk_bytes, flag, arguments.next())?;
            }
            "--foreground-egress-bytes-per-second" => parse_option_value(
                &mut builder.foreground.egress_bytes_per_second,
                flag,
                arguments.next(),
            )?,
            "--cap-cpu-millicores" => {
                parse_option_value(&mut builder.cap.cpu_millicores, flag, arguments.next())?;
            }
            "--cap-memory-bytes" => {
                parse_option_value(&mut builder.cap.memory_bytes, flag, arguments.next())?;
            }
            "--cap-disk-bytes" => {
                parse_option_value(&mut builder.cap.disk_bytes, flag, arguments.next())?;
            }
            "--cap-egress-bytes-per-second" => parse_option_value(
                &mut builder.cap.egress_bytes_per_second,
                flag,
                arguments.next(),
            )?,
            unknown => return Err(usage(format!("unknown activation option {unknown:?}"))),
        }
    }
    builder.finish()
}

impl ActivationBuilder {
    fn finish(self) -> Result<Activation, CliError> {
        for (bit, name) in [
            (1 << 0, "--acknowledge-resource-limits"),
            (1 << 1, "--acknowledge-control-plane-only"),
            (1 << 2, "--acknowledge-no-jobs-or-network"),
            (1 << 3, "--acknowledge-no-rewards-or-value"),
        ] {
            if self.acknowledgements & bit == 0 {
                return Err(usage(format!("required acknowledgement {name} is missing")));
            }
        }
        Ok(Activation {
            expected_generation: required(self.expected_generation, "--expected-generation")?,
            policy_generation: required(self.policy_generation, "--policy-generation")?,
            consent_sequence: required(self.consent_sequence, "--consent-sequence")?,
            capacity: self.capacity.finish("capacity")?,
            foreground: self.foreground.finish("foreground")?,
            cap: self.cap.finish("cap")?,
        })
    }
}

impl LimitBuilder {
    fn finish(self, prefix: &str) -> Result<LimitValues, CliError> {
        Ok(LimitValues {
            cpu_millicores: required(self.cpu_millicores, &format!("--{prefix}-cpu-millicores"))?,
            memory_bytes: required(self.memory_bytes, &format!("--{prefix}-memory-bytes"))?,
            disk_bytes: required(self.disk_bytes, &format!("--{prefix}-disk-bytes"))?,
            egress_bytes_per_second: required(
                self.egress_bytes_per_second,
                &format!("--{prefix}-egress-bytes-per-second"),
            )?,
        })
    }
}

fn parse_option_value(
    destination: &mut Option<u64>,
    flag: &str,
    value: Option<OsString>,
) -> Result<(), CliError> {
    if destination.is_some() {
        return Err(usage(format!("duplicate option {flag}")));
    }
    let value = value.ok_or_else(|| usage(format!("{flag} requires a value")))?;
    *destination = Some(parse_u64(flag, &value)?);
    Ok(())
}

fn set_acknowledgement(destination: &mut u8, bit: u8, flag: &str) -> Result<(), CliError> {
    if *destination & bit != 0 {
        return Err(usage(format!("duplicate acknowledgement {flag}")));
    }
    *destination |= bit;
    Ok(())
}

fn required<T>(value: Option<T>, name: &str) -> Result<T, CliError> {
    value.ok_or_else(|| usage(format!("required option {name} is missing")))
}

fn parse_u64(name: &str, value: &OsStr) -> Result<u64, CliError> {
    let value = value
        .to_str()
        .ok_or_else(|| usage(format!("{name} must be ASCII decimal")))?;
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return Err(usage(format!(
            "{name} must be canonical unsigned ASCII decimal"
        )));
    }
    value
        .parse()
        .map_err(|_| usage(format!("{name} is outside the u64 range")))
}

fn ensure_no_arguments(mut arguments: impl Iterator<Item = OsString>) -> Result<(), CliError> {
    if let Some(argument) = arguments.next() {
        Err(usage(format!(
            "unexpected argument {:?}",
            argument.to_string_lossy()
        )))
    } else {
        Ok(())
    }
}

fn usage(message: impl Into<String>) -> CliError {
    CliError::Usage(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn activation_arguments() -> Vec<OsString> {
        [
            "activate",
            "--expected-generation",
            "0",
            "--policy-generation",
            "1",
            "--consent-sequence",
            "1",
            "--capacity-cpu-millicores",
            "8000",
            "--capacity-memory-bytes",
            "34359738368",
            "--capacity-disk-bytes",
            "1073741824000",
            "--capacity-egress-bytes-per-second",
            "100000000",
            "--foreground-cpu-millicores",
            "2000",
            "--foreground-memory-bytes",
            "8589934592",
            "--foreground-disk-bytes",
            "107374182400",
            "--foreground-egress-bytes-per-second",
            "20000000",
            "--cap-cpu-millicores",
            "4000",
            "--cap-memory-bytes",
            "17179869184",
            "--cap-disk-bytes",
            "429496729600",
            "--cap-egress-bytes-per-second",
            "40000000",
            "--acknowledge-resource-limits",
            "--acknowledge-control-plane-only",
            "--acknowledge-no-jobs-or-network",
            "--acknowledge-no-rewards-or-value",
        ]
        .into_iter()
        .map(OsString::from)
        .collect()
    }

    #[test]
    fn help_needs_no_environment_or_state() {
        assert_eq!(
            parse_arguments([OsString::from("--help")]).unwrap(),
            Invocation::Help
        );
    }

    #[test]
    fn complete_activation_requires_every_explicit_field() {
        let mut arguments = vec![OsString::from("--state-dir"), OsString::from("state")];
        arguments.extend(activation_arguments());
        let invocation = parse_arguments(arguments).unwrap();
        let Invocation::Command { command, .. } = invocation else {
            panic!("expected command")
        };
        let Command::Activate(activation) = command else {
            panic!("expected activation")
        };
        assert_eq!(activation.expected_generation, 0);
        assert_eq!(activation.policy_generation, 1);
        assert_eq!(activation.capacity.cpu_millicores, 8_000);
        assert_eq!(activation.foreground.memory_bytes, 8_589_934_592);
        assert_eq!(activation.cap.egress_bytes_per_second, 40_000_000);
    }

    #[test]
    fn missing_or_duplicate_acknowledgements_fail() {
        let mut missing = activation_arguments();
        missing.pop();
        assert!(matches!(
            parse_activation(missing.into_iter().skip(1)),
            Err(CliError::Usage(_))
        ));

        let mut duplicate = activation_arguments();
        duplicate.push(OsString::from("--acknowledge-resource-limits"));
        assert!(matches!(
            parse_activation(duplicate.into_iter().skip(1)),
            Err(CliError::Usage(_))
        ));
    }

    #[test]
    fn malformed_and_noncanonical_numbers_fail() {
        for value in ["+1", "-1", "01", " 1", "1 ", "", "18446744073709551616"] {
            assert!(
                parse_u64("--value", OsStr::new(value)).is_err(),
                "{value:?}"
            );
        }
        assert_eq!(parse_u64("--value", OsStr::new("0")).unwrap(), 0);
        assert_eq!(
            parse_u64("--value", OsStr::new("18446744073709551615")).unwrap(),
            u64::MAX
        );
    }

    #[test]
    fn capability_expanding_commands_are_absent() {
        for command in [
            "run", "submit", "listen", "serve", "daemon", "wallet", "reward", "job", "execute",
        ] {
            let result = parse_arguments([
                OsString::from("--state-dir"),
                OsString::from("state"),
                OsString::from(command),
            ]);
            assert!(matches!(result, Err(CliError::Usage(_))), "{command}");
        }
    }

    #[test]
    fn status_output_contains_all_hard_gates() {
        let base = env::temp_dir().join(format!(
            "wobbegong-contributor-cli-status-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        let service = ContributorService::create(&base).unwrap();
        let status = service.status().unwrap();
        drop(service);
        let mut output = Vec::new();
        write_status(&mut output, status).unwrap();
        let output = String::from_utf8(output).unwrap();
        for line in [
            "mode=off",
            "workload_safety_moratorium_active=true",
            "crypto_economic_moratorium_active=true",
            "workload_execution_available=false",
            "external_job_intake_available=false",
            "network_io_available=false",
            "economic_value_available=false",
            "rollback_protected=false",
        ] {
            assert!(output.lines().any(|actual| actual == line), "{line}");
        }
        std::fs::remove_dir_all(&base).unwrap();
    }
}
