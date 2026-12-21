//! Explicit existing-profile launcher composition, never policy installation.
use super::config;
use rustix::fs::{self, FileType, Mode, OFlags};
use std::{ffi::OsString, fs::File, path::PathBuf};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, TrustedDesktopWaylandV1};
use wobbegong_secure_endpoint::integration_evidence::{
    NativeAuthenticationAttemptServiceV1, NativeProfileSupervisorV1,
};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

type Result<T> = std::result::Result<T, ()>;
const HEADER: &str = "wobbegong.native-profile-authentication.v1";

enum Source {
    File(PathBuf),
    #[cfg(all(
        feature = "native-linux-profile-creation-ceremony-evidence",
        feature = "native-linux-authentication-attempt-service-evidence",
        feature = "native-device-recovery-desktop"
    ))]
    Installed(PathBuf),
}

pub(super) struct Authorization {
    configuration: Source,
    prompt: [u8; 32],
    worker: [u8; 32],
    exec: [u8; 32],
    policy: ([u8; 32], [u8; 32]),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(super) contact_prompt: Option<super::contact::Authorization>,
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    credential_host: Option<CredentialHostAuthorization>,
}

struct Configuration {
    prompt: PathBuf,
    worker: PathBuf,
    exec: PathBuf,
    counter_directory: PathBuf,
    counter_socket: String,
}

pub(super) const USAGE: &str = "Authenticated evidence mode (existing profiles only): wobbegong-native-profile-launcher --authenticated-config ABSOLUTE_PROFILE_CONFIG --authentication-config ABSOLUTE_AUTH_CONFIG --authorize-client-sha256 REVIEWED_HEX --authorize-prompt-sha256 REVIEWED_HEX --authorize-worker-sha256 REVIEWED_HEX --authorize-exec-sha256 REVIEWED_HEX --authorize-pam-module-sha256 REVIEWED_HEX --authorize-pam-helper-sha256 REVIEWED_HEX --trust-configured-wayland-desktop --trust-configured-authentication-service\nRequires independently admitted programs, PAM policy and counter service. Installs nothing; production sending remains disabled.";

pub(super) fn arguments(values: impl IntoIterator<Item = OsString>) -> Result<config::Arguments> {
    let mut values = values.into_iter();
    let config = config::absolute_path(&field(&mut values, "--authenticated-config")?)?;
    let path = config::absolute_path(&field(&mut values, "--authentication-config")?)?;
    admission(config, Source::File(path), values)
}

fn field(values: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String> {
    if values.next().as_deref() != Some(std::ffi::OsStr::new(flag)) {
        return Err(());
    }
    values.next().ok_or(())?.into_string().map_err(|_| ())
}

#[cfg(all(
    feature = "native-linux-profile-creation-ceremony-evidence",
    feature = "native-linux-authentication-attempt-service-evidence",
    feature = "native-device-recovery-desktop"
))]
pub(super) fn installed(
    config: PathBuf,
    bin: PathBuf,
    [client, prompt, worker, exec, module, helper]: [String; 6],
) -> Result<config::Arguments> {
    // The guided caller already obtained both explicit trust decisions.
    // Keep the same digest admission and never inherit private network flags.
    admission(
        config,
        Source::Installed(bin),
        [
            "--authorize-client-sha256".into(),
            client.into(),
            "--authorize-prompt-sha256".into(),
            prompt.into(),
            "--authorize-worker-sha256".into(),
            worker.into(),
            "--authorize-exec-sha256".into(),
            exec.into(),
            "--authorize-pam-module-sha256".into(),
            module.into(),
            "--authorize-pam-helper-sha256".into(),
            helper.into(),
            "--trust-configured-wayland-desktop".into(),
            "--trust-configured-authentication-service".into(),
        ]
        .into_iter(),
    )
}

fn admission(
    config: PathBuf,
    configuration: Source,
    mut values: impl Iterator<Item = OsString>,
) -> Result<config::Arguments> {
    let mut digest = |flag: &str| -> Result<[u8; 32]> {
        let digest = config::hex32(&field(&mut values, flag)?)?;
        if digest == [0; 32] {
            return Err(());
        }
        Ok(digest)
    };
    let authorized_digest = digest("--authorize-client-sha256")?;
    let prompt = digest("--authorize-prompt-sha256")?;
    let worker = digest("--authorize-worker-sha256")?;
    let exec = digest("--authorize-exec-sha256")?;
    let module = digest("--authorize-pam-module-sha256")?;
    let helper = digest("--authorize-pam-helper-sha256")?;
    for acknowledgement in [
        "--trust-configured-wayland-desktop",
        "--trust-configured-authentication-service",
    ] {
        if values.next().as_deref() != Some(std::ffi::OsStr::new(acknowledgement)) {
            return Err(());
        }
    }
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    let mut next = values.next();
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    let private_revocation = match next.as_deref() {
        Some(flag) if flag == "--private-revocation-slot" => {
            let slot = private_revocation_slot(values.next())?;
            if values.next().as_deref() != Some(std::ffi::OsStr::new("--private-revocation-paths"))
            {
                return Err(());
            }
            let path = values.next().ok_or(())?;
            next = values.next();
            Some((slot, config::absolute_path(path.to_str().ok_or(())?)?))
        }
        _ => None,
    };
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    let private_revocation_reception = match next.as_deref() {
        Some(flag) if flag == "--private-revocation-receiver-slot" => {
            let slot = private_revocation_slot(values.next())?;
            if values.next().as_deref()
                != Some(std::ffi::OsStr::new("--private-revocation-receiver-path"))
            {
                return Err(());
            }
            let path = values.next().ok_or(())?;
            next = values.next();
            Some((slot, config::absolute_path(path.to_str().ok_or(())?)?))
        }
        _ => None,
    };
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    if next.is_some() {
        return Err(());
    }
    #[cfg(not(feature = "native-linux-live-private-revocation-evidence"))]
    if values.next().is_some() {
        return Err(());
    }
    Ok(config::Arguments {
        config,
        authorized_digest,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation_reception,
        authentication: Some(Authorization {
            configuration,
            prompt,
            worker,
            exec,
            policy: (module, helper),
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            contact_prompt: None,
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            credential_host: None,
        }),
    })
}

#[cfg(feature = "native-linux-live-private-revocation-evidence")]
fn private_revocation_slot(
    value: Option<OsString>,
) -> Result<wobbegong_secure_repository_linux::ProfileSlotV1> {
    use wobbegong_secure_repository_linux::ProfileSlotV1;
    match value.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("1") => Ok(ProfileSlotV1::One),
        Some("2") => Ok(ProfileSlotV1::Two),
        Some("3") => Ok(ProfileSlotV1::Three),
        Some("4") => Ok(ProfileSlotV1::Four),
        _ => Err(()),
    }
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
struct CredentialHostAuthorization {
    configuration: PathBuf,
    digest: [u8; 32],
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(super) const HOST_USAGE: &str = "Fresh-operation credential host (separate opt-in): prepend --credential-host-config ABSOLUTE_HOST_CONFIG --authorize-host-sha256 REVIEWED_HEX to the complete authenticated evidence invocation above. Requires an independently admitted host program; configuration supplies no authentication or consent.";

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
pub(super) fn host_arguments(
    values: impl IntoIterator<Item = OsString>,
) -> Result<config::Arguments> {
    let mut values = values.into_iter();
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--credential-host-config")) {
        return Err(());
    }
    let configuration = values.next().ok_or(())?;
    let configuration = config::absolute_path(configuration.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--authorize-host-sha256")) {
        return Err(());
    }
    let digest = values.next().ok_or(())?;
    let digest = config::hex32(digest.to_str().ok_or(())?)?;
    if digest == [0; 32] {
        return Err(());
    }
    // Preserve the complete original authentication admission; the prefix is
    // neither an alternative to it nor permission inferred from file contents.
    let mut arguments = arguments(values)?;
    arguments.authentication.as_mut().ok_or(())?.credential_host =
        Some(CredentialHostAuthorization {
            configuration,
            digest,
        });
    Ok(arguments)
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
fn parse_host(bytes: &[u8]) -> Result<PathBuf> {
    if bytes.is_empty()
        || bytes.len() > config::MAX_CONFIG
        || !bytes.ends_with(b"\n")
        || !bytes
            .iter()
            .all(|byte| *byte == b'\n' || (b' '..=b'~').contains(byte))
    {
        return Err(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some("wobbegong.native-profile-credential-host.v1") {
        return Err(());
    }
    let host = config::absolute_path(
        lines
            .next()
            .and_then(|line| line.strip_prefix("host="))
            .ok_or(())?,
    )?;
    if lines.next().is_some() {
        return Err(());
    }
    Ok(host)
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
fn stage_host(authorization: &CredentialHostAuthorization) -> Result<LinuxClientExecutableV1> {
    let mut file = config::open_regular(&authorization.configuration)?;
    let host = parse_host(&config::read_document(&mut file)?)?;
    stage(&host, authorization.digest)
}

fn parse(bytes: &[u8]) -> Result<Configuration> {
    if bytes.is_empty()
        || bytes.len() > config::MAX_CONFIG
        || !bytes.ends_with(b"\n")
        || !bytes
            .iter()
            .all(|byte| *byte == b'\n' || (b' '..=b'~').contains(byte))
    {
        return Err(());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut lines = text[..text.len() - 1].split('\n');
    if lines.next() != Some(HEADER) {
        return Err(());
    }
    let mut path = |prefix: &str| -> Result<PathBuf> {
        config::absolute_path(
            lines
                .next()
                .and_then(|s| s.strip_prefix(prefix))
                .ok_or(())?,
        )
    };
    let prompt = path("prompt=")?;
    let worker = path("worker=")?;
    let exec = path("exec_helper=")?;
    let counter_directory = path("counter_directory=")?;
    let counter_socket = lines
        .next()
        .and_then(|s| s.strip_prefix("counter_socket="))
        .ok_or(())?;
    if !(1..=48).contains(&counter_socket.len())
        || !counter_socket.as_bytes()[0].is_ascii_alphanumeric()
        || !counter_socket
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || lines.next().is_some()
    {
        return Err(());
    }
    Ok(Configuration {
        prompt,
        worker,
        exec,
        counter_directory,
        counter_socket: counter_socket.to_owned(),
    })
}

pub(super) fn existing_profiles(configuration: &config::Configuration) -> Result<()> {
    if configuration.profiles.iter().all(Option::is_none)
        || configuration
            .profiles
            .iter()
            .flatten()
            .any(|(_, intent)| *intent != ProfileSlotIntentV1::OpenExisting)
    {
        return Err(());
    }
    Ok(())
}

fn trusted_directory(info: &fs::Stat) -> Result<()> {
    if FileType::from_raw_mode(info.st_mode) != FileType::Directory
        || info.st_uid != 0
        || info.st_gid != 0
        || info.st_nlink == 0
        || info.st_mode & 0o6000 != 0
        || (info.st_mode & 0o022 != 0 && info.st_mode & 0o1000 == 0)
    {
        return Err(());
    }
    Ok(())
}

fn counter_directory(path: &std::path::Path) -> Result<File> {
    let path = config::absolute_path(path.to_str().ok_or(())?)?;
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut directory = fs::open(c"/", flags, Mode::empty()).map_err(|_| ())?;
    trusted_directory(&fs::fstat(&directory).map_err(|_| ())?)?;
    for part in path.to_str().ok_or(())?[1..].split('/') {
        let next = fs::openat(&directory, part, flags, Mode::empty()).map_err(|_| ())?;
        trusted_directory(&fs::fstat(&directory).map_err(|_| ())?)?;
        trusted_directory(&fs::fstat(&next).map_err(|_| ())?)?;
        directory = next;
    }
    // The existing service owner additionally pins the exact final protected
    // directory and root socket. Root/same-OS trust is not code provenance.
    Ok(File::from(directory))
}

fn stage(path: &std::path::Path, digest: [u8; 32]) -> Result<LinuxClientExecutableV1> {
    LinuxClientExecutableV1::stage_authorized_local_build(config::open_regular(path)?, digest)
        .map_err(|_| ())
}

pub(super) struct Prepared {
    service: NativeAuthenticationAttemptServiceV1,
    prompt: LinuxClientExecutableV1,
    worker: LinuxClientExecutableV1,
    exec: LinuxClientExecutableV1,
    policy: ([u8; 32], [u8; 32]),
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    contact_prompt: Option<LinuxClientExecutableV1>,
    #[cfg(all(
        feature = "native-linux-authentication-host-evidence",
        feature = "native-linux-contact-ceremony-prompt-evidence"
    ))]
    credential_host: Option<PreparedCredentialHost>,
}

#[cfg(all(
    feature = "native-linux-authentication-host-evidence",
    feature = "native-linux-contact-ceremony-prompt-evidence"
))]
struct PreparedCredentialHost {
    host: LinuxClientExecutableV1,
    prompt: LinuxClientExecutableV1,
    worker: LinuxClientExecutableV1,
    exec: LinuxClientExecutableV1,
    service: NativeAuthenticationAttemptServiceV1,
}

impl Prepared {
    pub(super) fn stage(
        authorization: &Authorization,
        profiles: &config::Configuration,
    ) -> Result<Self> {
        // Refuse unsupported creation/recovery before reading authentication
        // files or touching any service, repository, desktop or bus.
        existing_profiles(profiles)?;
        let configuration = match &authorization.configuration {
            Source::File(path) => {
                let mut file = config::open_regular(path)?;
                parse(&config::read_document(&mut file)?)?
            }
            #[cfg(all(
                feature = "native-linux-profile-creation-ceremony-evidence",
                feature = "native-linux-authentication-attempt-service-evidence",
                feature = "native-device-recovery-desktop"
            ))]
            Source::Installed(bin) => {
                let dir = config::absolute_path(bin.to_str().ok_or(())?)?;
                let dir = dir.to_str().ok_or(())?;
                parse(format!(
                    "{HEADER}\nprompt={dir}/wobbegong-authentication-prompt\nworker={dir}/wobbegong-native-authentication-worker\nexec_helper={dir}/wobbegong-client-exec-evidence\ncounter_directory=/run/wobbegong-attempts-v1\ncounter_socket=attempt.sock\n"
                ).as_bytes())?
            }
        };
        let prompt = stage(&configuration.prompt, authorization.prompt)?;
        let worker = stage(&configuration.worker, authorization.worker)?;
        let exec = stage(&configuration.exec, authorization.exec)?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        let contact_prompt = authorization
            .contact_prompt
            .as_ref()
            .map(super::contact::stage)
            .transpose()?;
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        let host = authorization
            .credential_host
            .as_ref()
            .map(stage_host)
            .transpose()?;
        let service = NativeAuthenticationAttemptServiceV1::from_directory(
            counter_directory(&configuration.counter_directory)?,
            &configuration.counter_socket,
        )
        .map_err(|_| ())?;
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        let credential_host = host
            .map(|host| -> Result<PreparedCredentialHost> {
                // Duplicate held sealed bytes and original endpoint stamps.
                // Never reopen programs or independently repin another counter.
                Ok(PreparedCredentialHost {
                    host,
                    prompt: prompt.try_duplicate().map_err(|_| ())?,
                    worker: worker.try_duplicate().map_err(|_| ())?,
                    exec: exec.try_duplicate().map_err(|_| ())?,
                    service: service.try_duplicate().map_err(|_| ())?,
                })
            })
            .transpose()?;
        Ok(Self {
            service,
            prompt,
            worker,
            exec,
            policy: authorization.policy,
            #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
            contact_prompt,
            #[cfg(all(
                feature = "native-linux-authentication-host-evidence",
                feature = "native-linux-contact-ceremony-prompt-evidence"
            ))]
            credential_host,
        })
    }

    pub(super) fn configure(
        self,
        supervisor: &mut NativeProfileSupervisorV1<'_>,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        supervisor
            .configure_repeatable_unlock_prompt(
                self.service,
                self.prompt,
                self.worker,
                self.exec,
                desktop.clone(),
                self.policy,
            )
            .map_err(|_| ())?;
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        if let Some(prompt) = self.contact_prompt {
            supervisor
                .configure_contact_prompt(prompt, desktop.clone())
                .map_err(|_| ())?;
        }
        #[cfg(all(
            feature = "native-linux-authentication-host-evidence",
            feature = "native-linux-contact-ceremony-prompt-evidence"
        ))]
        if let Some(host) = self.credential_host {
            supervisor
                .configure_credential_host(
                    host.host,
                    host.prompt,
                    host.worker,
                    host.exec,
                    desktop,
                    self.policy,
                )
                .map_err(|_| ())?;
            supervisor
                .configure_fresh_authentication_service(host.service)
                .map_err(|_| ())?;
        }
        supervisor
            .enable_authenticated_unlock_on_trusted_desktop(desktop.clone())
            .map_err(|_| ())
    }
}

#[cfg(test)]
#[path = "authentication_tests.rs"]
mod tests;
