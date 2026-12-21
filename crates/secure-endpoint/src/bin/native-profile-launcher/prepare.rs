//! First-run and replacement configuration, before custody access or launch.
use super::config;
use std::{
    ffi::{OsStr, OsString},
    path::PathBuf,
};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, TrustedDesktopWaylandV1};
use wobbegong_secure_repository_linux::{NativeProfileRegistryV1, ProfileSlotIntentV1};
use zeroize::Zeroizing;

#[path = "../../integration_evidence/native_profile_configuration/files.rs"]
mod files;
use files::{Directory, credentials, disjoint, empty_profile, hex, publish};

type Result<T> = std::result::Result<T, ()>;

pub(super) struct Arguments {
    slot_kind: SlotKind,
    output: PathBuf,
    client: PathBuf,
    desktop: String,
    database: PathBuf,
    authorized_digest: [u8; 32],
}

enum SlotKind {
    NewAccount,
    Replacement,
}

pub(super) fn arguments(values: impl IntoIterator<Item = OsString>) -> Result<Arguments> {
    let mut values = values.into_iter();
    let slot_kind = match values.next().as_deref().and_then(OsStr::to_str) {
        Some("--prepare-new-profile") => SlotKind::NewAccount,
        Some("--prepare-recovery-profile") => SlotKind::Replacement,
        _ => return Err(()),
    };
    let output = values.next().ok_or(())?.into_string().map_err(|_| ())?;
    let output = config::absolute_path(&output)?;
    let mut field = |flag: &str| -> Result<String> {
        if values.next().as_deref() != Some(OsStr::new(flag)) {
            return Err(());
        }
        values.next().ok_or(())?.into_string().map_err(|_| ())
    };
    let client = config::absolute_path(&field("--client")?)?;
    let desktop = field("--wayland")?;
    TrustedDesktopWaylandV1::new(&desktop).map_err(|_| ())?;
    let database = config::absolute_path(&field("--database")?)?;
    let authorized_digest = config::hex32(&field("--authorize-client-sha256")?)?;
    if values.next().as_deref() != Some(OsStr::new("--trust-configured-wayland-desktop"))
        || values.next().is_some()
    {
        return Err(());
    }
    Ok(Arguments {
        slot_kind,
        output,
        client,
        desktop,
        database,
        authorized_digest,
    })
}

fn document(arguments: &Arguments, handle: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    if *handle == [0; 32] {
        return Err(());
    }
    let handle = hex(handle);
    let slot = match arguments.slot_kind {
        SlotKind::NewAccount => "create-new",
        SlotKind::Replacement => "open-recovered",
    };
    let text = format!(
        "wobbegong.native-profile-launcher.v1\nclient={}\nwayland={}\nidle_seconds=300\nslot1={slot}:1:1:{}:{}\nslot2=unused\nslot3=unused\nslot4=unused\n",
        arguments.client.to_str().ok_or(())?,
        arguments.desktop,
        handle.as_str(),
        arguments.database.to_str().ok_or(())?,
    );
    let bytes = Zeroizing::new(text.into_bytes());
    config::parse(&bytes)?;
    Ok(bytes)
}

pub(super) fn run(arguments: &Arguments) -> Result<config::Configuration> {
    config::parse(&publish_document(arguments, || Ok(()))?)
}

/// A guided setup can create a fresh private directory after authorization
/// and retain the exact published bytes until the creation owner is pinned.
pub(super) fn publish_document(
    arguments: &Arguments,
    initialize: impl FnOnce() -> Result<()>,
) -> Result<Zeroizing<Vec<u8>>> {
    credentials()?;
    // This checks/stages independently authorized bytes; it never executes them.
    let _executable = LinuxClientExecutableV1::stage_authorized_local_build(
        config::open_regular(&arguments.client)?,
        arguments.authorized_digest,
    )
    .map_err(|_| ())?;
    initialize()?;
    let directory = Directory::open(arguments.output.parent().ok_or(())?)?;
    let database = Directory::open(arguments.database.parent().ok_or(())?)?;
    let name = arguments.output.file_name().ok_or(())?;
    let db_name = arguments.database.file_name().ok_or(())?;
    disjoint(&directory, name, &database, db_name)?;
    directory.absent(name)?;
    empty_profile(&database, db_name)?;
    let mut handle = Zeroizing::new([0_u8; 32]);
    getrandom::fill(&mut *handle).map_err(|_| ())?;
    let bytes = document(arguments, &handle)?;
    let mut slots = config::parse(&bytes)?.profiles;
    let (_, intent) = slots[0].as_mut().ok_or(())?;
    // Pin an absent destination until publication. The persisted replacement
    // intent remains open-recovered for use after the recovery CLI creates it.
    *intent = ProfileSlotIntentV1::CreateNew;
    let registry = NativeProfileRegistryV1::new(slots).map_err(|_| ())?;
    let mut stage_random = Zeroizing::new([0_u8; 16]);
    getrandom::fill(&mut *stage_random).map_err(|_| ())?;
    let stage = format!(
        ".wobbegong-profile-preparation-{}",
        hex(&*stage_random).as_str()
    );
    disjoint(&directory, OsStr::new(&stage), &database, db_name)?;
    publish(&directory, name, OsStr::new(&stage), &bytes, || {
        empty_profile(&database, db_name)?;
        if registry.configured_slots().map_err(|_| ())? != [true, false, false, false] {
            return Err(());
        }
        Ok(())
    })?;
    // A caller opening recovery immediately must use the exact document we
    // published. Do not reopen the path and select an unreviewed profile.
    Ok(bytes)
}

#[cfg(test)]
#[path = "prepare_tests.rs"]
mod tests;
