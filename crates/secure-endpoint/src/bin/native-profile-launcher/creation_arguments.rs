//! Exact creation admission; no defaults or digest derived from a named file.
use super::super::config;
use std::{ffi::OsString, path::PathBuf};
use wobbegong_secure_repository_linux::ProfileSlotV1;

pub(crate) struct Arguments {
    pub configuration: PathBuf,
    pub slot: ProfileSlotV1,
    pub programs: [PathBuf; 4],
    pub digests: [[u8; 32]; 4],
    pub client: [u8; 32],
    pub policy: ([u8; 32], [u8; 32]),
    pub counter_directory: PathBuf,
    pub counter_socket: String,
}

pub(crate) fn parse(values: impl IntoIterator<Item = OsString>) -> Result<Arguments, ()> {
    let mut values = values.into_iter();
    let mut field = |flag: &str| -> Result<String, ()> {
        if values.next().as_deref() != Some(std::ffi::OsStr::new(flag)) {
            return Err(());
        }
        values.next().ok_or(())?.into_string().map_err(|_| ())
    };
    let configuration = config::absolute_path(&field("--create-profile-config")?)?;
    let slot = match field("--slot")?.as_str() {
        "1" => ProfileSlotV1::One,
        "2" => ProfileSlotV1::Two,
        "3" => ProfileSlotV1::Three,
        "4" => ProfileSlotV1::Four,
        _ => return Err(()),
    };
    let programs = [
        config::absolute_path(&field("--host")?)?,
        config::absolute_path(&field("--prompt")?)?,
        config::absolute_path(&field("--worker")?)?,
        config::absolute_path(&field("--exec-helper")?)?,
    ];
    let counter_directory = config::absolute_path(&field("--counter-directory")?)?;
    let counter_socket = field("--counter-socket")?;
    if !(1..=48).contains(&counter_socket.len())
        || !counter_socket.as_bytes()[0].is_ascii_alphanumeric()
        || !counter_socket
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_' | b'.'))
    {
        return Err(());
    }
    let mut digest = |flag: &str| -> Result<[u8; 32], ()> {
        let value = config::hex32(&field(flag)?)?;
        if value == [0; 32] {
            return Err(());
        }
        Ok(value)
    };
    let client = digest("--authorize-client-sha256")?;
    let digests = [
        digest("--authorize-host-sha256")?,
        digest("--authorize-prompt-sha256")?,
        digest("--authorize-worker-sha256")?,
        digest("--authorize-exec-sha256")?,
    ];
    let policy = (
        digest("--authorize-pam-module-sha256")?,
        digest("--authorize-pam-helper-sha256")?,
    );
    for flag in [
        "--trust-configured-wayland-desktop",
        "--trust-configured-authentication-service",
    ] {
        if values.next().as_deref() != Some(std::ffi::OsStr::new(flag)) {
            return Err(());
        }
    }
    if values.next().is_some() {
        return Err(());
    }
    Ok(Arguments {
        configuration,
        slot,
        programs,
        digests,
        client,
        policy,
        counter_directory,
        counter_socket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn invocation() -> Vec<OsString> {
        let mut v: Vec<OsString> = [
            "--create-profile-config",
            "/fixture/config",
            "--slot",
            "1",
            "--host",
            "/fixture/host",
            "--prompt",
            "/fixture/prompt",
            "--worker",
            "/fixture/worker",
            "--exec-helper",
            "/fixture/exec",
            "--counter-directory",
            "/run/fixture",
            "--counter-socket",
            "counter",
        ]
        .into_iter()
        .map(Into::into)
        .collect();
        for flag in [
            "--authorize-client-sha256",
            "--authorize-host-sha256",
            "--authorize-prompt-sha256",
            "--authorize-worker-sha256",
            "--authorize-exec-sha256",
            "--authorize-pam-module-sha256",
            "--authorize-pam-helper-sha256",
        ] {
            v.push(flag.into());
            v.push("01".repeat(32).into());
        }
        v.extend([
            "--trust-configured-wayland-desktop".into(),
            "--trust-configured-authentication-service".into(),
        ]);
        v
    }
    #[test]
    fn exact_creation_requires_every_explicit_admission() {
        let values = invocation();
        assert!(parse(values.clone()).is_ok());
        for len in 0..values.len() {
            assert!(parse(values[..len].iter().cloned()).is_err());
        }
        for index in (16..30).step_by(2) {
            let mut changed = values.clone();
            changed[index + 1] = "00".repeat(32).into();
            assert!(parse(changed).is_err());
        }
        let mut extra = values;
        extra.push("--yes".into());
        assert!(parse(extra).is_err());
    }
    #[test]
    fn creation_refuses_ambiguous_targets_and_socket_paths() {
        for (index, value) in [
            (1, "relative"),
            (3, "0"),
            (3, "5"),
            (3, "01"),
            (5, "relative"),
            (13, "/run/../tmp"),
            (15, "../counter"),
            (15, "/counter"),
            (15, ""),
        ] {
            let mut values = invocation();
            values[index] = value.into();
            assert!(parse(values).is_err());
        }
    }

    #[cfg(all(
        feature = "native-linux-authentication-attempt-service-evidence",
        feature = "native-device-recovery-desktop",
        feature = "native-linux-core-unlock-composition-evidence"
    ))]
    #[test]
    fn guided_first_device_requires_separate_authorizations_and_a_fresh_folder() {
        use crate::first_device::{approvals, create_directory};
        use std::{fs, io, os::unix::fs::DirBuilderExt};

        let reviewed = format!(
            "yes\nyes\n{}create\n",
            format!("{}\n", "ab".repeat(32)).repeat(7)
        );
        let accepts = |text: &str| approvals(text.as_bytes(), io::sink()).is_ok();
        assert!(accepts(&reviewed));
        for line in 0..10 {
            let mut input: Vec<_> = reviewed.lines().collect();
            input[line] = "";
            assert!(!accepts(&(input.join("\n") + "\n")));
        }
        assert!(!accepts(&reviewed.replacen("yes", "y", 1)));
        assert!(!accepts(&reviewed.replacen("ab", "ab0", 1)));
        assert!(!accepts(&reviewed.replace("ab", "00")));
        assert!(!accepts(&reviewed.replace("create", "yes")));

        let home = PathBuf::from(format!("/tmp/wbg-first-device-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        create_directory(&home).unwrap();
        let folder = home.join(".wobbegong-native-profile");
        let path = folder.join("profile.conf");
        fs::write(&path, b"keep").unwrap();
        assert!(create_directory(&home).is_err());
        assert!(fs::read(&path).unwrap() == b"keep");
        fs::remove_file(path).unwrap();
        fs::remove_dir(folder).unwrap();
        fs::remove_dir(home).unwrap();
    }
}
