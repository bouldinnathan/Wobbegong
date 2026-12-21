//! Exact operator CLI; document syntax is shared with owned provisioning.
use std::{ffi::OsString, path::PathBuf};

#[path = "../../integration_evidence/native_profile_configuration/format.rs"]
pub(super) mod format;
#[cfg(test)]
pub(super) use format::ConfiguredRole;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
pub(super) use format::read_document;
pub(super) use format::{
    Configuration, MAX_CONFIG, absolute_path, hex32, open_regular, parse, read_configuration,
};

type Result<T> = std::result::Result<T, ()>;

pub(super) fn native_roles(
    configuration: &format::Configuration,
) -> [Option<wobbegong_secure_endpoint::integration_evidence::NativeProfileRoleV1>; 4] {
    use wobbegong_secure_endpoint::integration_evidence::NativeProfileRoleV1;
    configuration.roles.map(|role| {
        role.map(|role| match role {
            format::ConfiguredRole::FirstDevice => NativeProfileRoleV1::FirstDevice,
            format::ConfiguredRole::RecoveredDevice => NativeProfileRoleV1::RecoveredDevice,
        })
    })
}

pub(super) struct Arguments {
    pub(super) config: PathBuf,
    pub(super) authorized_digest: [u8; 32],
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) authentication: Option<super::authentication::Authorization>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) private_revocation:
        Option<(wobbegong_secure_repository_linux::ProfileSlotV1, PathBuf)>,
    #[cfg(feature = "native-linux-live-private-revocation-evidence")]
    pub(super) private_revocation_reception:
        Option<(wobbegong_secure_repository_linux::ProfileSlotV1, PathBuf)>,
}

pub(super) fn arguments(values: impl IntoIterator<Item = OsString>) -> Result<Arguments> {
    let mut values = values.into_iter();
    // Deliberately exact ordered flags; no abbreviation, environment/default
    // digest, filename-selected executable or optional trust acknowledgement.
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--config")) {
        return Err(());
    }
    let config = values.next().ok_or(())?;
    let config = absolute_path(config.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--authorize-client-sha256")) {
        return Err(());
    }
    let digest = values.next().ok_or(())?;
    let authorized_digest = hex32(digest.to_str().ok_or(())?)?;
    if values.next().as_deref() != Some(std::ffi::OsStr::new("--trust-configured-wayland-desktop"))
        || values.next().is_some()
    {
        return Err(());
    }
    Ok(Arguments {
        config,
        authorized_digest,
        #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
        authentication: None,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation: None,
        #[cfg(feature = "native-linux-live-private-revocation-evidence")]
        private_revocation_reception: None,
    })
}

#[cfg(test)]
#[path = "config_tests.rs"]
mod tests;
