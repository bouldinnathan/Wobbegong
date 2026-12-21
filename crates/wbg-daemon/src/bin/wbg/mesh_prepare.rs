//! Offline drafts for a new managed group. Installation is a separate step.
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::process::ExitCode;

const CANCELLED: &str = "Cancelled. No files were written.";
const MAX_KEYS: usize = 256;

pub(super) fn prepare(output: &Path) -> Result<ExitCode, String> {
    if !cfg!(unix) {
        return Err("Prepare mesh files on Unix with owner-only file permissions.".into());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err(
            "Use a private terminal without redirection to review the group roster.".into(),
        );
    }
    draft(output, &mut io::stdin().lock(), &mut io::stderr().lock())?;
    eprintln!("Saved client.json and router.json. Nothing was installed.");
    eprintln!("Keep both files private. Give router operators only router.json.");
    Ok(ExitCode::SUCCESS)
}

fn ask(
    input: &mut impl BufRead,
    screen: &mut impl Write,
    prompt: &str,
) -> Result<String, &'static str> {
    screen
        .write_all(prompt.as_bytes())
        .and_then(|()| screen.flush())
        .map_err(|_| "Cannot show the complete review. No files were written.")?;
    // A full enrollment line takes 92 ASCII bytes plus the line ending.
    // Do not use a prefix of a paste as a choice or as the next entry.
    let mut line = String::new();
    input
        .take(128)
        .read_line(&mut line)
        .map_err(|_| CANCELLED)?;
    let text = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .ok_or("Missing or overlong line. No files were written.")?;
    if !text.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err("Use only the public enrollment text. No files were written.");
    }
    let text = text.trim();
    if text == "/cancel" {
        return Err(CANCELLED);
    }
    Ok(text.to_owned())
}

fn draft(
    output: &Path,
    input: &mut impl BufRead,
    screen: &mut impl Write,
) -> Result<(), &'static str> {
    let name = ask(
        input,
        screen,
        "\
Prepare a new private mesh (version 2). Type /cancel at any prompt to exit.
Use separate group profiles. Verify each public value independently with its owner.
Never paste passphrases, claim codes or private keys.
Group name (1–32 lowercase letters or digits, hyphens between words, e.g. office-a)  ",
    )?;
    if name.is_empty() {
        return Err(CANCELLED);
    }
    let mut routers = Vec::new();
    loop {
        let prompt = if routers.is_empty() {
            "Paste one router public key per line from wbg router key. Include every router.\nRouter key  "
        } else {
            "Next router key or Enter to finish  "
        };
        let key = ask(input, screen, prompt)?;
        if key.is_empty() {
            break;
        }
        if key.len() != 43 || key.contains(' ') || routers.contains(&key) {
            return Err("Use a different 43-character public key for each router.");
        }
        if routers.len() >= MAX_KEYS - 1 {
            return Err("Leave room for at least one device in the 256-key limit.");
        }
        routers.push(key);
    }
    if routers.is_empty() {
        return Err("At least one verified router key is required.");
    }
    let mut members = Vec::new();
    loop {
        let prompt = if members.is_empty() {
            "Paste one line from wbg mesh enrollment per client, including your own if joining.\nUse one account per device. Each line looks like WBG0:ACCOUNT_ID DEVICE_KEY\nClient  "
        } else {
            "Next client or Enter to review  "
        };
        let line = ask(input, screen, prompt)?;
        if line.is_empty() {
            break;
        }
        if members.len() + routers.len() >= MAX_KEYS {
            return Err("A mesh file can include at most 256 router and device keys combined.");
        }
        let mut parts = line.split_ascii_whitespace();
        let (Some(account), Some(device), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err("Paste the public account ID and device key together on one line.");
        };
        members.push((account.to_owned(), device.to_owned()));
    }
    if members.is_empty() {
        return Err("At least one verified client enrollment is required.");
    }

    // Only print values accepted by the same policy parser as the daemon.
    let (client, router) = wbg_daemon::prepare_mesh_files(&name, &routers, &members)
        .map_err(|_| "Check the group name, unique accounts, distinct router and device keys and the 16 KiB file limit. No files were written.")?;
    let mut review = format!(
        "\nReview group {name}\nApproved router keys ({})\n",
        routers.len()
    );
    for key in &routers {
        review.push_str(&format!("  {key}\n"));
    }
    review.push_str(&format!(
        "Approved account and device pairs ({})\n",
        members.len()
    ));
    for (account, device) in &members {
        review.push_str(&format!("  {account}  {device}\n"));
    }
    review.push_str("Every client receives the full roster. The router file omits account IDs.\nType SAVE to create both private files or press Enter to cancel  ");
    if ask(input, screen, &review)? != "SAVE" {
        return Err(CANCELLED);
    }
    save(output, &client, &router)
}

#[cfg(unix)]
fn save(output: &Path, client: &[u8], router: &[u8]) -> Result<(), &'static str> {
    use rustix::fs::{Mode, OFlags, mkdirat, open, openat};
    use std::fs::File;
    use std::os::unix::fs::MetadataExt;
    use std::path::Component;

    const INVALID: &str =
        "Choose a new directory in an existing writable folder. Avoid symbolic links and '..'.";
    const INCOMPLETE: &str = "Could not finish both private files. Do not use this directory. Retry with a new directory on a filesystem supporting Unix permissions.";
    let safe = OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let directory = safe | OFlags::DIRECTORY | OFlags::RDONLY;
    let root = if output.is_absolute() { "/" } else { "." };
    let mut parent = open(root, directory, Mode::empty()).map_err(|_| INVALID)?;
    // Keep every operation relative to an open directory. Never follow a
    // replacement link or reuse a destination that already exists.
    for part in output.parent().ok_or(INVALID)?.components() {
        match part {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(name) => {
                parent = openat(&parent, name, directory, Mode::empty()).map_err(|_| INVALID)?;
            }
            _ => return Err(INVALID),
        }
    }
    let name = output.file_name().ok_or(INVALID)?;
    mkdirat(&parent, name, Mode::RWXU).map_err(|_| INVALID)?;
    let folder =
        File::from(openat(&parent, name, directory, Mode::empty()).map_err(|_| INCOMPLETE)?);
    let private = |file: &File, mode: u32| {
        file.metadata().is_ok_and(|m| {
            m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o777 == mode
        })
    };
    if !private(&folder, 0o700) {
        return Err(INCOMPLETE);
    }
    for (name, contents) in [("client.json", client), ("router.json", router)] {
        let mut file = File::from(
            openat(
                &folder,
                name,
                safe | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| INCOMPLETE)?,
        );
        if !private(&file, 0o600) {
            return Err(INCOMPLETE);
        }
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .map_err(|_| INCOMPLETE)?;
    }
    folder
        .sync_all()
        .and_then(|()| File::from(parent).sync_all())
        .map_err(|_| INCOMPLETE)
}

#[cfg(not(unix))]
fn save(_: &Path, _: &[u8], _: &[u8]) -> Result<(), &'static str> {
    Err("Owner-only Unix permissions are required.")
}

#[cfg(all(test, unix))]
#[test]
fn mesh_draft_requires_review_and_never_overwrites() {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let output = root.path().canonicalize().unwrap().join("group");
    let account = wbg_crypto::AccountId([3; 32]).to_wbg0_string();
    let router = URL_SAFE_NO_PAD.encode([1; 32]);
    let device = URL_SAFE_NO_PAD.encode([2; 32]);
    let entries = format!("office-a\n{router}\n\n{account} {device}\n\n");
    let run = |answer: &str| {
        let input = format!("{entries}{answer}\n");
        let mut screen = Vec::new();
        let result = draft(&output, &mut input.as_bytes(), &mut screen);
        let review = String::from_utf8(screen).unwrap();
        assert!(review.contains(&router));
        assert!(review.contains(&format!("{account}  {device}")));
        result
    };
    assert_eq!(run(""), Err(CANCELLED));
    assert!(!output.exists());
    run("SAVE").unwrap();
    let client = output.join("client.json");
    let router_file = output.join("router.json");
    for (path, mode) in [(&output, 0o700), (&client, 0o600), (&router_file, 0o600)] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
    assert!(fs::read_to_string(&client).unwrap().contains(&account));
    assert!(!fs::read_to_string(&router_file).unwrap().contains(&account));
    fs::write(&client, "existing").unwrap();
    assert!(run("SAVE").is_err());
    assert_eq!(fs::read_to_string(client).unwrap(), "existing");
}
