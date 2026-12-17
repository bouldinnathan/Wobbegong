//! Zenity dialogs for the desktop vault picker.

use std::ffi::OsString;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) fn offer_search(prompt: &str) -> bool {
    let choice = run_dialog(Command::new("zenity").args([
        "--list",
        "--radiolist",
        "--title=Find your Wobbegong vault",
        &format!("--text={prompt}"),
        "--column=Selected",
        "--column=Choice",
        "--column=Startup option",
        "--hide-column=2",
        "--print-column=2",
        "--width=500",
        "--height=250",
        "--ok-label=Continue",
        "--",
        "TRUE",
        "find",
        "Find an existing vault",
        "FALSE",
        "login",
        "Continue to the login screen",
    ]));
    matches!(choice, Ok(Some(answer)) if answer == b"find")
}

pub(super) fn browse_for_folder() -> io::Result<Option<PathBuf>> {
    run_dialog(Command::new("zenity").args([
        "--file-selection",
        "--directory",
        "--title=Choose your vault folder or a folder to search",
    ]))
    .map(|response| response.map(|bytes| PathBuf::from(OsString::from_vec(bytes))))
}

pub(super) fn report_search_problem(title: &str, prompt: &str) -> io::Result<()> {
    run_dialog(Command::new("zenity").args([
        "--error",
        &format!("--title={title}"),
        &format!("--text={prompt}"),
    ]))?;
    Ok(())
}

pub(super) fn ask_to_remember() -> io::Result<Option<Vec<u8>>> {
    run_dialog(Command::new("zenity").args([
        "--list",
        "--radiolist",
        "--title=Open the selected vault",
        "--text=Choose when Wobbegong should use this folder.",
        "--column=Selected",
        "--column=Choice",
        "--column=Open vault",
        "--hide-column=2",
        "--print-column=2",
        "--width=490",
        "--height=250",
        "--ok-label=Open",
        "--",
        "TRUE",
        "once",
        "Open once",
        "FALSE",
        "remember",
        "Remember this vault for future launches",
    ]))
}

pub(super) fn warn_vault_not_remembered() {
    let _ = run_dialog(Command::new("zenity").args([
        "--warning",
        "--title=Could not remember the vault",
        "--text=Wobbegong will open the selected folder for this launch. Check that your configuration folder is writable to save it for future launches.",
    ]));
}

pub(super) fn pick_from_list(vaults: &[PathBuf], prompt: &str) -> io::Result<Option<Vec<u8>>> {
    let mut dialog = Command::new("zenity");
    dialog.args([
        "--list",
        "--title=Choose a Wobbegong vault",
        &format!("--text={prompt}"),
        "--column=Choice",
        "--column=Vault",
        "--column=Location",
        "--hide-column=1",
        "--print-column=1",
        "--width=860",
        "--height=350",
        "--ok-label=Continue",
        "--",
    ]);
    for (index, path) in vaults.iter().enumerate() {
        dialog
            .arg(index.to_string())
            .arg(vault_name(path))
            .arg(path.parent().unwrap_or(path).to_string_lossy().as_ref());
    }
    dialog.args(["browse", "Browse for a folder…", ""]);
    run_dialog(&mut dialog)
}

fn vault_name(path: &Path) -> String {
    let name = path
        .file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy();
    let profile_root = path
        .parent()
        .filter(|parent| parent.ends_with("profiles"))
        .and_then(Path::parent)
        .and_then(Path::file_name);
    match profile_root {
        Some(root) => format!("{name} ({})", root.to_string_lossy()),
        None => name.into_owned(),
    }
}

fn run_dialog(command: &mut Command) -> io::Result<Option<Vec<u8>>> {
    let mut output = command.stdin(Stdio::null()).output()?;
    match output.status.code() {
        Some(0) => {
            if output.stdout.last() == Some(&b'\n') {
                output.stdout.pop();
            }
            Ok(Some(output.stdout))
        }
        Some(1) => Ok(None),
        _ => Err(io::Error::other("could not open the native vault dialog")),
    }
}
