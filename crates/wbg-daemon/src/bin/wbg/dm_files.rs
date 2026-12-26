//! Manual handoff of one opaque DM or receipt. Only the daemon authenticates it.
use std::path::Path;
use std::process::ExitCode;

pub(super) const EXPORT: &str = "/api/v1/host/dm-file/export";
pub(super) const IMPORT: &str = "/api/v1/host/dm-file/import";

#[cfg(not(target_os = "linux"))]
pub(super) fn run(_: &Path, _: &str, _: &[String]) -> Result<ExitCode, String> {
    Err("The private DM file and code commands are currently available on Linux.".into())
}

#[cfg(target_os = "linux")]
const PREFIX: &str = "WBG-DM1:";
#[cfg(target_os = "linux")]
const MAX_ENCODED: usize = 180 * 1024;

#[cfg(target_os = "linux")]
fn decode_envelope(encoded: &[u8]) -> Option<wbg_overlay::SealedEnvelope> {
    use base64::Engine as _;
    if encoded.len() > MAX_ENCODED {
        return None;
    }
    let wire = super::STANDARD.decode(encoded).ok()?;
    wbg_overlay::SealedEnvelope::from_wire_bytes(wire).ok()
}

#[cfg(target_os = "linux")]
fn read_code() -> Result<wbg_overlay::SealedEnvelope, &'static str> {
    use std::io::{self, IsTerminal, Read};
    const INVALID: &str = "Use exactly one complete WBG-DM1: line with no extra text or spaces.";
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return Err("Pipe or redirect a DM or receipt code into wbg dm import-code.");
    }
    let mut input = Vec::new();
    // Allow CRLF and read one extra byte so an oversized suffix cannot be ignored.
    stdin
        .take((PREFIX.len() + MAX_ENCODED + 3) as u64)
        .read_to_end(&mut input)
        .map_err(|_| "Could not read the encrypted transfer code.")?;
    let line = input
        .strip_suffix(b"\r\n")
        .or_else(|| input.strip_suffix(b"\n"))
        .unwrap_or(&input);
    let encoded = line.strip_prefix(PREFIX.as_bytes()).ok_or(INVALID)?;
    decode_envelope(encoded).ok_or(INVALID)
}

#[cfg(target_os = "linux")]
fn transfer_args<'a>(
    command: &str,
    args: &'a [String],
) -> Result<(&'a str, Option<&'a Path>), &'static str> {
    let code = command.ends_with("-code");
    let usage = match command {
        "import-file" => {
            "Use wbg dm import-file CONTACT_ID DIRECTORY --consent with a verified contact."
        }
        "export-receipt" => {
            "Use wbg dm export-receipt MESSAGE_ID NEW_DIRECTORY --consent to return a delivery receipt."
        }
        "export-file" => {
            "Use wbg dm export-file MESSAGE_ID NEW_DIRECTORY --consent for a queued text DM."
        }
        "import-code" => {
            "Use wbg dm import-code CONTACT_ID --consent < CODE_FILE with a verified contact."
        }
        "receipt-code" => {
            "Use wbg dm receipt-code MESSAGE_ID --consent > RECEIPT_CODE_FILE for a received text DM."
        }
        "export-code" => {
            "Use wbg dm export-code MESSAGE_ID --consent > DM_CODE_FILE for a queued text DM."
        }
        _ => return Err("Unknown DM transfer command."),
    };
    let (id, directory) = match args {
        [id, consent] if code && consent == "--consent" => (id, None),
        [id, path, consent]
            if !code && consent == "--consent" && !path.is_empty() && !path.starts_with("--") =>
        {
            (id, Some(Path::new(path)))
        }
        _ => return Err(usage),
    };
    if !command.starts_with("import-") && !wbg_daemon::valid_offline_dm_id(id) {
        return Err(usage);
    }
    Ok((id, directory))
}

#[cfg(target_os = "linux")]
pub(super) fn run(dir: &Path, command: &str, args: &[String]) -> Result<ExitCode, String> {
    use super::{STANDARD, ipc_error_code, send_ipc_request};
    use base64::Engine as _;
    use serde_json::json;
    use wbg_crypto::AccountId;
    use wbg_daemon::valid_offline_dm_id as message_id;
    const INVALID: &str = "The daemon did not confirm a valid DM file transfer.";

    let (id, directory) = transfer_args(command, args)?;
    let importing = matches!(command, "import-file" | "import-code");
    let receipt = matches!(command, "export-receipt" | "receipt-code");
    let code = directory.is_none();
    let (path, body) = if importing {
        if id.len() > 64 || AccountId::from_wbg0_string(id).is_err() {
            return Err("Use the verified contact's full WBG0 account ID.".into());
        }
        let envelope = match directory {
            Some(path) => files::read(path)?,
            None => read_code()?,
        };
        (
            IMPORT,
            json!({
                "contact_id": id, "sealed": STANDARD.encode(envelope.as_wire_bytes()), "consent": true
            }),
        )
    } else {
        (
            EXPORT,
            json!({ "message_id": id, "receipt": receipt, "consent": true }),
        )
    };
    let (status, reply) = send_ipc_request(dir, "POST", path, Some(&body))?;
    if status != 200 {
        return Err(match (status, ipc_error_code(&reply)) {
            (_, "vault_locked") => "Unlock the selected vault before transferring a DM.",
            (_, "dm_contact_blocked") => "This contact is blocked. No handoff is allowed.",
            (_, "router_only_hold") => "This queued message uses a router tunnel. Resume router delivery for that message.",
            (403, _) => "Verify the contact first. Outside a restricted mesh, choose Mesh > Offline with strict mode off, restart and unlock. The --offline launch flag alone is insufficient.",
            (409, _) if importing => "This handoff was already processed or conflicts with the saved conversation. Check the DM before retrying.",
            (404, _) => "Check that the running daemon supports DM files and that the message or contact still exists.",
            _ if importing && code => "Could not verify this code. Check the sender, both clocks and the seven-day limit. Copy the entire line.",
            _ if importing => "Could not verify this handoff. Check the sender, both clocks and the seven-day limit. Copy the entire folder.",
            _ if receipt => "Choose a received text DM that supports a delivery receipt.",
            _ => "Choose a pending plain text DM under seven days old and up to 32 KiB. Edits, replies, attachments and embeds are excluded.",
        }.into());
    }

    if importing {
        let id = reply["message_id"]
            .as_str()
            .filter(|id| message_id(id))
            .ok_or(INVALID)?;
        match reply["kind"].as_str() {
            Some("message") if code => println!(
                "Message imported. Using the same vault, return a delivery receipt with wbg dm receipt-code {id} --consent > RECEIPT_CODE_FILE"
            ),
            Some("message") => println!(
                "Message imported. Using the same vault, return a delivery receipt with wbg dm export-receipt {id} NEW_DIRECTORY --consent"
            ),
            Some("receipt") => println!("Delivery receipt verified."),
            _ => return Err(INVALID.into()),
        }
    } else {
        let sealed = reply["sealed"].as_str().ok_or(INVALID)?;
        let envelope = decode_envelope(sealed.as_bytes()).ok_or(INVALID)?;
        let Some(directory) = directory else {
            use std::io::{self, Write};
            let mut output = io::stdout().lock();
            writeln!(output, "{PREFIX}{sealed}")
                .and_then(|()| output.flush())
                .map_err(
                    |_| "Could not write the complete encrypted code. Discard any partial output.",
                )?;
            return Ok(ExitCode::SUCCESS);
        };
        files::write(directory, &envelope)?;
        if receipt {
            println!("Delivery receipt exported. Return the whole directory to the sender.");
        } else {
            println!(
                "Encrypted DM exported. Give the whole directory to the recipient. Delivery remains unconfirmed until a receipt arrives."
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(target_os = "linux")]
pub(super) fn write_envelope(
    path: &Path,
    envelope: &wbg_overlay::SealedEnvelope,
) -> Result<(), &'static str> {
    files::write(path, envelope)
}

#[cfg(target_os = "linux")]
pub(super) fn read_envelope(path: &Path) -> Result<wbg_overlay::SealedEnvelope, &'static str> {
    files::read(path)
}

#[cfg(target_os = "linux")]
mod files {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, mkdirat, open, openat, statat};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Component, Path};
    use wbg_overlay::{SealedEnvelope, is_valid_bucket_len};

    // Version 1: magic and version, index, big-endian envelope length, whole
    // ciphertext digest, then one exact slice. Filenames carry no identities.
    const MAGIC: &[u8; 7] = b"WBGDMF\x01";
    const HEADER: usize = 44;
    const PART: usize = 2048;
    const MAX_PARTS: usize = 64;
    const SAFE: OFlags = OFlags::CLOEXEC
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK);
    const DIRECTORY: OFlags = SAFE.union(OFlags::DIRECTORY).union(OFlags::RDONLY);
    const BAD_DIR: &str = "Use an accessible directory path without symbolic links or '..'.";
    const BAD_PARTS: &str = "Use one complete, unchanged DM directory with no missing, repeated, mixed or extra parts and no links.";
    const INCOMPLETE: &str =
        "Export incomplete. Do not share this directory. Retry with a new private directory.";

    // Pin each component before opening the next, even on removable storage.
    fn directory(path: &Path) -> Result<File, &'static str> {
        let start = if path.is_absolute() { "/" } else { "." };
        let mut fd = open(start, DIRECTORY, Mode::empty()).map_err(|_| BAD_DIR)?;
        for component in path.components() {
            match component {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => {
                    fd = openat(&fd, name, DIRECTORY, Mode::empty()).map_err(|_| BAD_DIR)?;
                }
                _ => return Err(BAD_DIR),
            }
        }
        Ok(File::from(fd))
    }

    fn private(file: &File) -> bool {
        file.metadata()
            .is_ok_and(|m| m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0)
    }

    pub(super) fn write(path: &Path, envelope: &SealedEnvelope) -> Result<(), &'static str> {
        let parent = directory(path.parent().ok_or(BAD_DIR)?)?;
        let name = path.file_name().ok_or(BAD_DIR)?;
        mkdirat(&parent, name, Mode::RWXU).map_err(
            |_| "Use a new directory name in an existing writable folder. Nothing was overwritten.",
        )?;
        let folder =
            File::from(openat(&parent, name, DIRECTORY, Mode::empty()).map_err(|_| INCOMPLETE)?);
        if !private(&folder) {
            return Err("Use a filesystem that supports owner-only directory permissions.");
        }
        let wire = envelope.as_wire_bytes();
        let size = u32::try_from(wire.len())
            .map_err(|_| INCOMPLETE)?
            .to_be_bytes();
        let digest = blake3::hash(wire);
        for (index, chunk) in wire.chunks(PART).enumerate() {
            let name = format!("part-{index:02}.wbg");
            let mut file = File::from(
                openat(
                    &folder,
                    name.as_str(),
                    SAFE | OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY,
                    Mode::RUSR | Mode::WUSR,
                )
                .map_err(|_| INCOMPLETE)?,
            );
            if !private(&file) {
                return Err(INCOMPLETE);
            }
            let index = u8::try_from(index).map_err(|_| INCOMPLETE)?;
            file.write_all(MAGIC)
                .and_then(|()| file.write_all(&[index]))
                .and_then(|()| file.write_all(&size))
                .and_then(|()| file.write_all(digest.as_bytes()))
                .and_then(|()| file.write_all(chunk))
                .and_then(|()| file.sync_all())
                .map_err(|_| INCOMPLETE)?;
        }
        folder
            .sync_all()
            .and_then(|()| parent.sync_all())
            .map_err(|_| INCOMPLETE)
    }

    pub(super) fn read(path: &Path) -> Result<SealedEnvelope, &'static str> {
        let folder = directory(path)?;
        let mut wire = Vec::new();
        let mut seen = [false; MAX_PARTS];
        let mut digest = [0_u8; 32];
        let mut entries = 0;
        for entry in Dir::read_from(&folder).map_err(|_| BAD_DIR)? {
            let entry = entry.map_err(|_| BAD_PARTS)?;
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if matches!(bytes, b"." | b"..") {
                continue;
            }
            entries += 1;
            if entries > MAX_PARTS {
                return Err(BAD_PARTS);
            }
            let number = name
                .to_str()
                .ok()
                .and_then(|s| s.strip_prefix("part-")?.strip_suffix(".wbg"))
                .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(BAD_PARTS)?;
            let stat = statat(&folder, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| BAD_PARTS)?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile || stat.st_nlink != 1
            {
                return Err(BAD_PARTS);
            }
            let file = File::from(
                openat(&folder, name, SAFE | OFlags::RDONLY, Mode::empty())
                    .map_err(|_| BAD_PARTS)?,
            );
            let meta = file.metadata().map_err(|_| BAD_PARTS)?;
            if !meta.is_file()
                || meta.nlink() != 1
                || !(HEADER as u64 + 1..=(HEADER + PART) as u64).contains(&meta.len())
            {
                return Err(BAD_PARTS);
            }
            let mut part = Vec::new();
            file.take((HEADER + PART + 1) as u64)
                .read_to_end(&mut part)
                .map_err(|_| BAD_PARTS)?;
            if part.len() as u64 != meta.len() || !part.starts_with(MAGIC) {
                return Err(BAD_PARTS);
            }
            let index = usize::from(part[7]);
            let size = u32::from_be_bytes(part[8..12].try_into().map_err(|_| BAD_PARTS)?) as usize;
            let count = size.div_ceil(PART);
            if !is_valid_bucket_len(size)
                || count > MAX_PARTS
                || number >= count
                || index >= count
                || seen[index]
            {
                return Err(BAD_PARTS);
            }
            if wire.is_empty() {
                wire.resize(size, 0);
                digest.copy_from_slice(&part[12..HEADER]);
            }
            let start = index * PART;
            let end = (start + PART).min(size);
            if size != wire.len()
                || digest != part[12..HEADER]
                || part.len() != HEADER + end - start
            {
                return Err(BAD_PARTS);
            }
            wire[start..end].copy_from_slice(&part[HEADER..]);
            seen[index] = true;
        }
        // The checksum detects mixing and corruption. It grants no authority.
        if entries != wire.len().div_ceil(PART) || blake3::hash(&wire).as_bytes() != &digest {
            return Err(BAD_PARTS);
        }
        SealedEnvelope::from_wire_bytes(wire).map_err(|_| BAD_PARTS)
    }
}
