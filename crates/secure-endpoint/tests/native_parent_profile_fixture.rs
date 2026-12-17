//! Source-only seeding/reopen peer, never an application or authentication path.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
#[allow(dead_code)]
#[path = "../src/integration_evidence/native_profile_configuration/format.rs"]
mod format;

#[cfg(target_os = "linux")]
mod linux {
    use crate::format;
    use std::{
        fs::OpenOptions,
        io::{Read, Write},
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::Path,
        time::{Duration, Instant},
    };
    use wobbegong_secure_endpoint::integration_evidence::{
        NativeFirstDeviceSessionV1, NativeProfileConfigurationOperationV1 as Operation,
        NativeProfileConfigurationV1,
    };
    use wobbegong_secure_repository_linux::{ProfileSlotIntentV1, ProfileSlotV1};

    const CONFIG: &str = "/run/wbg/configuration";
    const RECEIPT: &str = "/run/wbg/fixture-identity";

    fn private_root(uid: u32) -> Result<(), ()> {
        let root = std::fs::symlink_metadata("/").map_err(|_| ())?;
        if uid == 0
            || rustix::process::getuid().as_raw() != uid
            || root.uid() != 0
            || std::env::var("DBUS_SESSION_BUS_ADDRESS").as_deref()
                != Ok("unix:path=/run/wbg/custody/bus")
            || Path::new("/etc/shadow").exists()
        {
            return Err(());
        }
        let mut marker = format::open_regular(Path::new("/native-parent-authentication-fixture"))?;
        let metadata = marker.metadata().map_err(|_| ())?;
        if metadata.uid() != 0
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o444
            || metadata.len() != 29
        {
            return Err(());
        }
        let mut bytes = [0; 29];
        marker.read_exact(&mut bytes).map_err(|_| ())?;
        if &bytes != b"wobbegong-native-ceremony-v1\n" {
            return Err(());
        }
        Ok(())
    }

    pub(super) fn run() -> Result<(), ()> {
        let mut args = std::env::args().skip(1);
        let action = args.next().ok_or(())?;
        if !matches!(action.as_str(), "seed" | "reopen") || args.next().is_some() {
            return Err(());
        }
        let uid = rustix::process::geteuid().as_raw();
        private_root(uid)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| ())?;
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(8), async {
                if action == "seed" {
                    let owner =
                        NativeProfileConfigurationV1::open(Path::new(CONFIG)).map_err(|_| ())?;
                    drop(
                        owner
                            .apply(
                                ProfileSlotV1::One,
                                Operation::CreateNew,
                                Instant::now() + Duration::from_secs(7),
                            )
                            .await
                            .map_err(|_| ())?,
                    );
                }
                let mut configuration = format::read_configuration(Path::new(CONFIG))?;
                if configuration.client != Path::new("/app/wobbegong-encrypted-profile-client")
                    || configuration.desktop != "/run/wbg/wayland-0"
                    || configuration.profiles[1..].iter().any(Option::is_some)
                {
                    return Err(());
                }
                let (repository, intent) = configuration.profiles[0].take().ok_or(())?;
                if intent != ProfileSlotIntentV1::OpenExisting {
                    return Err(());
                }
                let mut session = NativeFirstDeviceSessionV1::locked();
                session.unlock(repository).await.map_err(|_| ())?;
                let manifest = session.manifest().await.map_err(|_| ())?;
                // The immutable genesis signature is a private fixture witness,
                // never a permit, exported identity or runtime override.
                let identity = manifest.genesis_signature();
                if manifest.generation() != 1 || manifest.devices().len() != 1 {
                    return Err(());
                }
                session.lock();
                drop(session);
                if action == "seed" {
                    let mut receipt = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .custom_flags(
                            i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).map_err(|_| ())?,
                        )
                        .open(RECEIPT)
                        .map_err(|_| ())?;
                    receipt.write_all(&identity).map_err(|_| ())?;
                } else {
                    let mut receipt = format::open_regular(Path::new(RECEIPT))?;
                    let info = receipt.metadata().map_err(|_| ())?;
                    if info.uid() != uid
                        || info.mode() & 0o7777 != 0o600
                        || info.nlink() != 1
                        || info.len() != 64
                    {
                        return Err(());
                    }
                    let mut previous = [0; 64];
                    receipt.read_exact(&mut previous).map_err(|_| ())?;
                    if previous != identity {
                        return Err(());
                    }
                }
                Ok(())
            })
            .await
            .map_err(|_| ())?
        })
    }
}

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    if linux::run().is_ok() {
        return std::process::ExitCode::SUCCESS;
    }
    std::process::ExitCode::FAILURE
}
