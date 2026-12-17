//! WinForms dialogs hosted by Windows PowerShell.

use std::env;
use std::io::{self, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

pub(super) fn offer_search(prompt: &str) -> bool {
    matches!(run_dialog(json!({ "action": "offer", "prompt": prompt })), Ok(Some(answer)) if answer == b"find")
}

pub(super) fn browse_for_folder() -> io::Result<Option<PathBuf>> {
    run_dialog(json!({ "action": "folder" }))?
        .map(|bytes| {
            String::from_utf8(bytes)
                .map(PathBuf::from)
                .map_err(io::Error::other)
        })
        .transpose()
}

pub(super) fn report_search_problem(title: &str, prompt: &str) -> io::Result<()> {
    run_dialog(json!({ "action": "search-problem", "title": title, "prompt": prompt }))?;
    Ok(())
}

pub(super) fn ask_to_remember() -> io::Result<Option<Vec<u8>>> {
    run_dialog(json!({ "action": "remember" }))
}

pub(super) fn warn_vault_not_remembered() {
    let _ = run_dialog(json!({ "action": "not-remembered" }));
}

pub(super) fn pick_from_list(vaults: &[PathBuf], prompt: &str) -> io::Result<Option<Vec<u8>>> {
    run_dialog(json!({
        "action": "list",
        "prompt": prompt,
        "vaults": vaults.iter().map(|path| path.to_string_lossy()).collect::<Vec<_>>(),
    }))
}

fn run_dialog(request: Value) -> io::Result<Option<Vec<u8>>> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let system_root = env::var_os("SystemRoot")
        .filter(|root| Path::new(root).is_absolute())
        .ok_or_else(|| io::Error::other("Windows system folder is unavailable"))?;
    let powershell =
        PathBuf::from(system_root).join("System32/WindowsPowerShell/v1.0/powershell.exe");

    // Only the bundled script is executed. Vault paths travel as JSON on stdin.
    let script_utf16: Vec<_> = include_str!("vault_picker_windows.ps1")
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let input = serde_json::to_vec(&request).map_err(io::Error::other)?;
    let mut child = Command::new(powershell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-STA",
            "-EncodedCommand",
        ])
        .arg(STANDARD.encode(script_utf16))
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .expect("dialog stdin is piped")
        .write_all(&input);
    let output = child.wait_with_output()?;
    sent?;
    if !output.status.success() {
        return Err(io::Error::other("could not open the Windows vault dialog"));
    }
    Ok((!output.stdout.is_empty()).then_some(output.stdout))
}
