//! Explicit contact-prompt admission on the complete authenticated invocation.
use super::{authentication, config};
use std::{ffi::OsString, path::PathBuf};
use wobbegong_secure_client_session::LinuxClientExecutableV1;

type Result<T> = std::result::Result<T, ()>;
const HEADER: &str = "wobbegong.native-profile-contact-prompt.v1";

pub(super) struct Authorization {
    pub(super) configuration: PathBuf,
    pub(super) digest: [u8; 32],
}

pub(super) const USAGE: &str = "Contact confirmation (separate opt-in): prepend --contact-prompt-config ABSOLUTE_CONTACT_CONFIG --authorize-contact-prompt-sha256 REVIEWED_HEX to the complete authenticated invocation, optionally before its credential-host prefix. Requires an independently admitted dedicated comparison prompt; configuration supplies no comparison receipt or verified contact.";

pub(super) fn arguments(values: impl IntoIterator<Item = OsString>) -> Result<config::Arguments> {
    let mut values = values.into_iter();
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--contact-prompt-config")) {
        return Err(());
    }
    let configuration = values.next().ok_or(())?;
    let configuration = config::absolute_path(configuration.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--authorize-contact-prompt-sha256")) {
        return Err(());
    }
    let digest = values.next().ok_or(())?;
    let digest = config::hex32(digest.to_str().ok_or(())?)?;
    if digest == [0; 32] {
        return Err(());
    }
    // The old admission parsers stay exact. Only this ordered outer prefix can
    // add contact configuration; it cannot replace account/PAM/service authority.
    #[cfg(feature = "native-linux-authentication-host-evidence")]
    let mut arguments = {
        let mut values = values.peekable();
        if values
            .peek()
            .is_some_and(|value| value == "--credential-host-config")
        {
            authentication::host_arguments(values)?
        } else {
            authentication::arguments(values)?
        }
    };
    #[cfg(not(feature = "native-linux-authentication-host-evidence"))]
    let mut arguments = authentication::arguments(values)?;
    arguments.authentication.as_mut().ok_or(())?.contact_prompt = Some(Authorization {
        configuration,
        digest,
    });
    Ok(arguments)
}

pub(super) fn parse(bytes: &[u8]) -> Result<PathBuf> {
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
    let prompt = config::absolute_path(
        lines
            .next()
            .and_then(|line| line.strip_prefix("prompt="))
            .ok_or(())?,
    )?;
    if lines.next().is_some() {
        return Err(());
    }
    Ok(prompt)
}

pub(super) fn stage(authorization: &Authorization) -> Result<LinuxClientExecutableV1> {
    let mut document = config::open_regular(&authorization.configuration)?;
    let prompt = parse(&config::read_document(&mut document)?)?;
    LinuxClientExecutableV1::stage_authorized_local_build(
        config::open_regular(&prompt)?,
        authorization.digest,
    )
    .map_err(|_| ())
}
