//! First installation and local revocation for private groups on Linux.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use super::{Document, FILE, MAX_BYTES, REQUIRED, Role, key, parse_policy, read};
use crate::config::{
    DaemonConfig, PROFILE_ROLE_FILENAME, lock_initialized_profile, open_private_local_file,
    stage_in_existing_dir,
};
use crate::router_directory::check_private_directory;

const PROFILE: &str = "Start this profile once, then stop it completely before installation.";
const ROLE: &str = "Wrong profile or file. Use client.json with mesh install and router.json with router mesh install.";
const POLICY: &str =
    "Choose a valid group file you own with mode 0600. Check the keys, group name and file size.";
const EXISTING: &str = "This profile already has mesh rules or a required marker. First installation cannot replace either.";
const LOCAL: &str = "This device is missing or blocked. Have the administrator verify the profile’s public key and role.";
const SAVE: &str =
    "Could not save private mesh rules. Check free space and permissions before starting.";
const CHANGED: &str = "Mesh rules changed or are in use. Review the current group and try again.";
const GROUP: &str = "Check the selected profile and its version 2 rules. Start this profile once with its group file before blocking.";

fn private_policy(source: &Path) -> Result<Vec<u8>, &'static str> {
    let mut bytes = Vec::new();
    open_private_local_file(source)
        .map_err(|_| POLICY)?
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| POLICY)?;
    Ok(bytes)
}

fn profile_identity(profile: &Path, router: bool) -> Result<[u8; 32], &'static str> {
    let expected_role = if router { "router\n" } else { "client\n" };
    let role = read(&profile.join(PROFILE_ROLE_FILENAME), 16).map_err(|_| PROFILE)?;
    if role.as_deref() != Some(expected_role.as_bytes()) {
        return Err(ROLE);
    }
    DaemonConfig::new(profile)
        .existing_hop_public_key()
        .map_err(|_| PROFILE)?
        .ok_or(PROFILE)
}

/// Review the exact policy bytes that will be installed. Never write an
/// incoming list over a local revocation, or let a router see a client list.
///
/// # Errors
/// Reject a live or mismatched profile, invalid roster, existing rules,
/// a declined review or a failed save.
pub fn install_managed_mesh(
    profile: &Path,
    source: &Path,
    router: bool,
    approve: impl FnOnce(&str) -> bool,
) -> Result<(), &'static str> {
    check_private_directory(profile)?;
    let _lease = lock_initialized_profile(profile).map_err(|_| PROFILE)?;
    let local = profile_identity(profile, router)?;
    for name in [FILE, REQUIRED] {
        if profile.join(name).try_exists().map_err(|_| EXISTING)? || profile.join(name).is_symlink()
        {
            return Err(EXISTING);
        }
    }
    let bytes = private_policy(source)?;
    let policy = parse_policy(Some(&bytes), local, router).map_err(|_| POLICY)?;
    let roster = policy.members.0.as_deref().ok_or(ROLE)?;
    if !roster.routers.contains(&local) && !roster.devices.contains(&local) {
        return Err(LOCAL);
    }
    if roster.routers.is_empty() || roster.devices.is_empty() {
        return Err("The group needs at least one active router and one active device.");
    }

    // Print only canonical, validated entries. Neither paths nor arbitrary
    // bytes from an incoming file may be interpreted by the terminal.
    let role = if router { "router" } else { "client" };
    let mut review = format!("Private group {} · this {role} is marked *\n", roster.mesh);
    for (key, binding) in &policy.bindings {
        let label = match binding {
            Role::Router => "router",
            Role::Device(_) => "device",
        };
        let blocked = !roster.routers.contains(key) && !roster.devices.contains(key);
        let tag = if key == &local { "*" } else { " " };
        let _ = write!(review, "{tag} {label} {}", URL_SAFE_NO_PAD.encode(key));
        if let Role::Device(Some(id)) = binding {
            let _ = write!(review, "  account {id}");
        }
        if blocked {
            review.push_str("  [blocked]");
        }
        review.push('\n');
    }
    if !approve(&review) {
        return Err("Cancelled. Mesh rules are unchanged.");
    }
    // First installation has no update/rollback semantics. The daemon pins
    // this role and group on first startup, just as for manual installation.
    stage_in_existing_dir(profile, &bytes)
        .map_err(|_| SAVE)?
        .persist_noclobber(profile.join(FILE))
        .map_err(|_| SAVE)?;
    Ok(())
}

/// Add one currently enrolled key to a managed profile's block list.
/// The running daemon picks up the atomic replacement on its next refresh.
///
/// # Errors
/// Refuse an unknown key, self-block, stale review or incompatible rules.
pub fn block_mesh_key(
    profile: &Path,
    router: bool,
    encoded: &str,
    approve: impl FnOnce(&str) -> bool,
) -> Result<(), &'static str> {
    check_private_directory(profile)?;
    let target =
        key(encoded.to_owned()).map_err(|_| "Enter the full public device or router key.")?;
    let local = profile_identity(profile, router)?;
    if local == target {
        return Err("That is this profile’s own key. Block it on the other profiles instead.");
    }
    let path = profile.join(FILE);
    let previous = private_policy(&path)?;
    let policy = parse_policy(Some(&previous), local, router).map_err(|_| GROUP)?;
    let roster = policy.members.0.as_deref().ok_or(GROUP)?;
    let role = if router { "router" } else { "client" };
    let marker = format!("2 {role} {}\n", roster.mesh);
    let matches_group = || {
        read(&profile.join(REQUIRED), 64)
            .is_ok_and(|bytes| bytes.as_deref() == Some(marker.as_bytes()))
    };
    if !matches_group() {
        return Err(GROUP);
    }
    let mut review = format!("Private group {} on this {role}\n", roster.mesh);
    match policy.bindings.get(&target) {
        Some(Role::Router) => {
            let _ = writeln!(review, "Block router {encoded}");
            if roster.routers.len() == 1 && roster.routers.contains(&target) {
                review.push_str("This removes the last available router from these rules. DMs can remain queued.\n");
            }
        }
        Some(Role::Device(account)) => {
            let _ = writeln!(review, "Block device {encoded}");
            if let Some(account) = account {
                let _ = writeln!(review, "Account {account}");
            }
        }
        None => return Err("That key is outside this group. Check the profile and public key."),
    }
    if !roster.routers.contains(&target) && !roster.devices.contains(&target) {
        return Err("This key is already blocked or this profile has no access.");
    }
    let mut next: Document = serde_json::from_slice(&previous).map_err(|_| GROUP)?;
    match &mut next {
        Document::Router { block, .. } | Document::Client { block, .. } => {
            block.push(encoded.into())
        }
        Document::Legacy { .. } => return Err(GROUP),
    }
    let bytes = serde_json::to_vec(&next).map_err(|_| POLICY)?;
    parse_policy(Some(&bytes), local, router).map_err(
        |_| "No room for a block in these rules. Have the administrator revise the roster.",
    )?;
    if !approve(&review) {
        return Err("Cancelled. Mesh rules are unchanged.");
    }
    // Serialize local writers and check the original again after human review.
    // Administrators using external editors must still coordinate their edits.
    let directory = std::fs::File::open(profile).map_err(|_| CHANGED)?;
    directory.try_lock().map_err(|_| CHANGED)?;
    if !matches_group()
        || local != profile_identity(profile, router)?
        || private_policy(&path)? != previous
    {
        return Err(CHANGED);
    }
    stage_in_existing_dir(profile, &bytes)
        .map_err(|_| SAVE)?
        .persist(&path)
        .map_err(|_| SAVE)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{acquire_data_dir_lock, load_or_create_hop_key, write_atomic_0600};
    use crate::mesh_access::{prepare_mesh_files, startup};
    use wbg_crypto::AccountId;

    #[test]
    fn managed_mesh_install_separates_roles_and_requires_review_on_a_stopped_profile() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let live = acquire_data_dir_lock(dir).unwrap();
        let local = load_or_create_hop_key(dir).unwrap().public_key();
        let remote = [3; 32];
        let device = URL_SAFE_NO_PAD.encode(local);
        let router = URL_SAFE_NO_PAD.encode(remote);
        let account = AccountId([6; 32]).to_wbg0_string();
        let members = [(account.clone(), device.clone())];
        let prepare = |k: &str| prepare_mesh_files("office-a", &[k.to_owned()], &members);
        assert!(prepare(&device).is_err());
        assert!(prepare("not a key").is_err());
        let (client, relay) = prepare(&router).unwrap();
        assert!(!std::str::from_utf8(&relay).unwrap().contains(&account));
        let router_policy = parse_policy(Some(&relay), remote, true).unwrap();
        assert!(router_policy.members.allows_device(&local));
        assert!(!router_policy.members.allows_account(&account));
        let src = dir.join("incoming");
        let path = dir.join(FILE);
        write_atomic_0600(&dir.join(PROFILE_ROLE_FILENAME), b"client\n").unwrap();
        write_atomic_0600(&src, &client).unwrap();
        let reject = |_: &str| panic!("unexpected review");
        assert_eq!(install_managed_mesh(dir, &src, false, reject), Err(PROFILE));
        drop(live);
        assert_eq!(install_managed_mesh(dir, &src, true, reject), Err(ROLE));
        write_atomic_0600(&src, &relay).unwrap();
        assert!(install_managed_mesh(dir, &src, false, reject).is_err());
        write_atomic_0600(&src, &client).unwrap();
        assert!(install_managed_mesh(dir, &src, false, |_| false).is_err());
        assert!(!path.exists());
        install_managed_mesh(dir, &src, false, |review| {
            assert!(review.contains(&account) && review.contains(&router));
            // A changed source must not change the reviewed bytes.
            write_atomic_0600(&src, &relay).unwrap();
            true
        })
        .unwrap();
        assert_eq!(std::fs::read(path).unwrap(), client);
        let policy = startup(dir, local, false).unwrap();
        assert!(policy.members.allows_pair(&account, &local));
        assert_eq!(
            install_managed_mesh(dir, &src, false, reject),
            Err(EXISTING)
        );
        assert!(block_mesh_key(dir, false, &device, reject).is_err());
        assert!(block_mesh_key(dir, false, &router, |_| false).is_err());
        let path = dir.join(FILE);
        assert_eq!(
            block_mesh_key(dir, false, &router, |_| {
                let mut changed = client.clone();
                changed.push(b'\n');
                write_atomic_0600(&path, &changed).unwrap();
                true
            }),
            Err(CHANGED)
        );
        block_mesh_key(dir, false, &router, |text| text.contains(&router)).unwrap();
        let blocked = startup(dir, local, false).unwrap();
        assert!(blocked.members.allows_pair(&account, &local));
        assert!(!blocked.members.allows_router(&remote));
        assert!(block_mesh_key(dir, false, &router, reject).is_err());
    }
}
