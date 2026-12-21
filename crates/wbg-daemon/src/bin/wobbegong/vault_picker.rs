//! Select an existing vault before opening the local gateway.

use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};

use wbg_daemon::{DaemonConfig, VaultStatus, config::chat_snapshot_hint};
use wbg_vault::{VaultDb, VaultFiles};

#[cfg_attr(target_os = "linux", path = "vault_picker_linux.rs")]
#[cfg_attr(target_os = "windows", path = "vault_picker_windows.rs")]
mod platform;

enum PickerChoice {
    Selected(PathBuf),
    Browse,
    Cancel,
}

pub(super) fn offer_search(path: &Path) -> bool {
    let prompt = match VaultDb::inspect_files(path) {
        VaultFiles::Found => return false,
        VaultFiles::Missing => "Wobbegong did not find a vault in its usual folders.",
        VaultFiles::Invalid => chat_snapshot_hint(path)
            .unwrap_or("The vault files in the usual folder are incomplete or invalid."),
    };
    platform::offer_search(prompt)
}

pub(super) fn choose(profile: Option<&str>) -> io::Result<Option<PathBuf>> {
    match pick_from_list(DaemonConfig::list_local_vaults(None, profile), true)? {
        PickerChoice::Selected(path) => return Ok(Some(path)),
        PickerChoice::Cancel => return Ok(None),
        PickerChoice::Browse => {}
    }
    while let Some(path) = platform::browse_for_folder()? {
        if !path.is_absolute() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "expected an absolute vault search folder",
            ));
        }
        if VaultDb::inspect_files(&path) == VaultFiles::Found {
            return Ok(Some(path));
        }
        let scan = match DaemonConfig::scan_local_vaults(&path) {
            Ok(scan) => scan,
            Err(_) => {
                platform::report_search_problem(
                    "Folder unavailable",
                    "Check that the folder exists and is readable, or choose another folder.",
                )?;
                continue;
            }
        };
        if scan
            .vaults
            .iter()
            .any(|(_, status)| *status == VaultStatus::Found)
        {
            match pick_from_list(scan.vaults, scan.complete)? {
                PickerChoice::Selected(path) => return Ok(Some(path)),
                PickerChoice::Cancel => return Ok(None),
                PickerChoice::Browse => continue,
            }
        }
        let (invalid, snapshot) = search_warnings(&scan.vaults);
        if scan.complete
            && !invalid
            && let Some(hint) = snapshot
        {
            platform::report_search_problem("Chat snapshot found", hint)?;
            continue;
        }
        let (title, prompt) = match (scan.complete, invalid) {
            (false, false) => (
                "Vault search incomplete",
                "Some folders were skipped. Try a narrower folder or check folder access.",
            ),
            (false, true) => (
                "Vault search incomplete",
                "Some folders were skipped and some vault files were incomplete or invalid. Search a narrower folder or choose the original database and salt folder.",
            ),
            (true, true) => (
                "Invalid vault files",
                "The search found incomplete or invalid vault files. Choose the folder with your original vault.db and its matching vault.salt.",
            ),
            (true, false) => (
                "No vault files found",
                "Choose another folder or the folder containing your original vault.db and vault.salt.",
            ),
        };
        platform::report_search_problem(title, &with_snapshot_hint(prompt, snapshot))?;
    }
    Ok(None)
}

pub(super) enum OpenPreference {
    Once,
    Remember,
}

pub(super) fn ask_to_remember() -> io::Result<Option<OpenPreference>> {
    match platform::ask_to_remember()?.as_deref() {
        Some(b"once") => Ok(Some(OpenPreference::Once)),
        Some(b"remember") => Ok(Some(OpenPreference::Remember)),
        None => Ok(None),
        Some(_) => Err(io::Error::new(
            ErrorKind::InvalidData,
            "invalid vault preference",
        )),
    }
}

pub(super) fn warn_vault_not_remembered() {
    platform::warn_vault_not_remembered();
}

fn search_warnings(vaults: &[(PathBuf, VaultStatus)]) -> (bool, Option<&'static str>) {
    let mut invalid = false;
    let mut snapshot = None;
    for (path, status) in vaults {
        if *status == VaultStatus::Invalid {
            if let Some(hint) = chat_snapshot_hint(path) {
                snapshot = Some(hint);
            } else {
                invalid = true;
            }
        }
    }
    (invalid, snapshot)
}

fn with_snapshot_hint(prompt: &str, snapshot: Option<&str>) -> String {
    match snapshot {
        Some(hint) => format!("{prompt}\n{hint}"),
        None => prompt.to_owned(),
    }
}

fn pick_from_list(
    vaults: Vec<(PathBuf, VaultStatus)>,
    search_complete: bool,
) -> io::Result<PickerChoice> {
    let (invalid, snapshot) = search_warnings(&vaults);
    let vaults: Vec<_> = vaults
        .into_iter()
        .filter_map(|(path, status)| (status == VaultStatus::Found).then_some(path))
        .collect();
    if vaults.is_empty() {
        return Ok(PickerChoice::Browse);
    }
    let prompt = match (search_complete, invalid) {
        (true, false) => "Choose an existing vault or browse for a folder to search.",
        (true, true) => {
            "Some vault files were incomplete or invalid.\nChoose a vault from the results or browse for another folder."
        }
        (false, false) => {
            "Search was incomplete.\nChoose a vault from the results or browse to a narrower folder."
        }
        (false, true) => {
            "Search was incomplete and found some invalid vault files.\nChoose a vault from the results or browse to a narrower folder."
        }
    };
    match platform::pick_from_list(&vaults, &with_snapshot_hint(prompt, snapshot))? {
        None => Ok(PickerChoice::Cancel),
        Some(response) if response == b"browse" => Ok(PickerChoice::Browse),
        Some(response) => str::from_utf8(&response)
            .ok()
            .and_then(|choice| choice.parse::<usize>().ok())
            .and_then(|index| vaults.into_iter().nth(index))
            .map(PickerChoice::Selected)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidData, "invalid vault list selection")),
    }
}
