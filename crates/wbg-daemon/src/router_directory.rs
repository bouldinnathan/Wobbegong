//! Locally provisioned router recommendations. The operator must supply
//! the `Ed25519` trust anchor independently of the replaceable directory.
//! Sign `DOMAIN` followed by compact JSON for the inner `DirectoryBody` in
//! declaration order. Accepted string fields use only literal ASCII.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::net::SocketAddrV4;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use wbg_overlay::RouteHop;

use crate::config::open_local_setting_for_read;

pub(crate) const KEY_FILE: &str = "router-directory.pub";
pub(crate) const LIST_FILE: &str = "router-directory.json";
pub(crate) const ISSUE_FILE: &str = "router-directory.accepted";
pub(crate) const ISSUE_LIMIT: u64 = 512;
const INVALID_RECORD: &str = "Cannot read the last accepted router issue. Check the private record and restore it from a trusted current backup.";
const WRONG_ISSUE: &str = "The signed files do not match the last accepted router issue. Check the publisher and reinstall the current issue or a newer one.";
const OLDER: &str = "The incoming list is older than an accepted issue. Request a newer list.";
const CONFLICT: &str =
    "Different lists have the same issue time. Ask the publisher to sign a newer issue.";
const DOMAIN: &[u8] = b"wbg.v1.router-directory\0";
const MAX_LIFETIME_SECS: u64 = 24 * 60 * 60;
const MAX_ROUTERS: usize = 8;
const NOT_YET_VALID: &str = "The list is not valid yet. Check both clocks and the issue time.";
const EXPIRED: &str = "The list expired. Check the clock and request a current signed list.";

pub(crate) struct Directory {
    pub(crate) status: &'static str,
    pub(crate) pins: Vec<String>,
    pub(crate) remaining_seconds: Option<u64>,
    // One-based positions in the signed list, before local policy applies.
    pub(crate) excluded_positions: Vec<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDirectory {
    directory: DirectoryBody,
    signature: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct DirectoryBody {
    issued_at: u64,
    expires_at: u64,
    routers: Vec<Router>,
    // Existing signed lists keep their original encoding. An empty list
    // is valid only as an intentional withdrawal.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    withdraw_all: bool,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Router {
    operator: String,
    pin: String,
}

fn bounded_read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_local_setting_for_read(path, limit)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

struct VerifiedDirectory {
    pins: Vec<String>,
    remaining_seconds: u64,
    accepted: Option<AcceptedIssue>,
}

// This is a local rollback check, never a source of trust. Verify the
// signature first. Hash the canonical body, so harmless JSON reformatting
// does not change identity or retain a second copy of private addresses.
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcceptedIssue {
    publisher: [u8; 32],
    issued_at: u64,
    digest: [u8; 32],
}

impl AcceptedIssue {
    fn from_verified(key: &[u8], body: &DirectoryBody) -> Result<Self, &'static str> {
        Ok(Self {
            publisher: publisher_key(key)?.to_bytes(),
            issued_at: body.issued_at,
            digest: *blake3::hash(&signed_bytes(body).ok_or(INVALID_RECORD)?).as_bytes(),
        })
    }

    fn read(dir: &Path) -> Result<Option<Self>, &'static str> {
        let file = match crate::config::open_private_local_file(&dir.join(ISSUE_FILE)) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(INVALID_RECORD),
        };
        let mut contents = Vec::new();
        file.take(ISSUE_LIMIT + 1)
            .read_to_end(&mut contents)
            .map_err(|_| INVALID_RECORD)?;
        if contents.len() as u64 > ISSUE_LIMIT {
            return Err(INVALID_RECORD);
        }
        serde_json::from_slice(&contents)
            .map(Some)
            .map_err(|_| INVALID_RECORD)
    }
}

fn read_verified(dir: &Path) -> Result<Option<VerifiedDirectory>, &'static str> {
    let key = bounded_read(&dir.join(KEY_FILE), 128);
    let list = bounded_read(&dir.join(LIST_FILE), 4096);
    let missing = |err: &io::Error| err.kind() == io::ErrorKind::NotFound;
    if key.as_ref().is_err_and(missing) && list.as_ref().is_err_and(missing) {
        if AcceptedIssue::read(dir)?.is_some() {
            return Err(WRONG_ISSUE);
        }
        return Ok(None);
    }
    let key = key.map_err(|err| if missing(&err) {
        "Missing router-directory.pub. Obtain the trusted publisher key independently."
    } else {
        "Cannot read router-directory.pub. Check ownership, permissions, file type and the 128-byte limit."
    })?;
    let list = list.map_err(|err| if missing(&err) {
        "Missing router-directory.json. Ask the operator for a current signed list."
    } else {
        "Cannot read router-directory.json. Check ownership, permissions, file type and the 4096-byte limit."
    })?;
    let body = authenticate(&key, &list)?;
    let accepted = AcceptedIssue::read(dir)?;
    if let Some(issue) = &accepted
        && *issue != AcceptedIssue::from_verified(&key, &body)?
    {
        return Err(WRONG_ISSUE);
    }
    let mut verified = validate(body, current_time()?)?;
    verified.accepted = accepted;
    Ok(Some(verified))
}

// Active checks require an installed, rollback-checked primary issue. A
// manually copied pair remains eligible for the existing offline check.
pub(crate) fn recorded_list(dir: &Path) -> Option<(AcceptedIssue, Vec<String>)> {
    let list = read_verified(dir).ok()??;
    Some((list.accepted?, list.pins))
}

fn current_time() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| "Check the system clock.")
}

pub(crate) fn load(dir: &Path) -> Directory {
    let status = match read_verified(dir) {
        Ok(Some(list)) => {
            return Directory {
                status: if list.pins.is_empty() {
                    "withdrawn"
                } else {
                    "ready"
                },
                pins: list.pins,
                remaining_seconds: Some(list.remaining_seconds),
                excluded_positions: Vec::new(),
            };
        }
        Ok(None) => "absent",
        Err(EXPIRED) => "expired",
        Err(NOT_YET_VALID) => "not_yet_valid",
        Err(_) => "invalid",
    };
    Directory {
        status,
        pins: Vec::new(),
        remaining_seconds: None,
        excluded_positions: Vec::new(),
    }
}

/// Validate a private list against the key in this folder without contacting routers.
/// Returns the number of entries and seconds until expiry. Verifying who controls the
/// publisher key and whether distinct operators are independent is an external step.
///
/// # Errors
/// Returns a fixed diagnostic when either file is missing, unsafe or invalid.
pub fn check_router_directory(dir: &Path) -> Result<(usize, u64), &'static str> {
    let list = read_verified(dir)?
        .ok_or("No private router list or publisher key found in this folder.")?;
    Ok((list.pins.len(), list.remaining_seconds))
}

fn signed_bytes(body: &DirectoryBody) -> Option<Vec<u8>> {
    let mut bytes = DOMAIN.to_vec();
    serde_json::to_writer(&mut bytes, body).ok()?;
    Some(bytes)
}

fn publisher_key(key: &[u8]) -> Result<VerifyingKey, &'static str> {
    const BAD_KEY: &str =
        "Invalid directory publisher key. Recheck the independently verified key.";
    let key = key.strip_suffix(b"\n").unwrap_or(key);
    let key = key.strip_suffix(b"\r").unwrap_or(key);
    let key = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| BAD_KEY)?
        .try_into()
        .map_err(|_| BAD_KEY)?;
    VerifyingKey::from_bytes(&key).map_err(|_| BAD_KEY)
}

// Verify the previous issue even when it has expired. Otherwise expiry
// would let an older but longer-lived recommendation replace a withdrawal.
fn authenticate(key: &[u8], list: &[u8]) -> Result<DirectoryBody, &'static str> {
    const BAD_SIGNATURE: &str = "The directory signature does not match the publisher key. Keep the trusted key and ask for a newly signed list.";
    let verifier = publisher_key(key)?;
    let SignedDirectory {
        directory,
        signature,
    } = serde_json::from_slice(list)
        .map_err(|_| "Malformed signed router list. Check the JSON fields.")?;
    let signature = Signature::from_slice(
        &URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| BAD_SIGNATURE)?,
    )
    .map_err(|_| BAD_SIGNATURE)?;
    verifier
        .verify_strict(&signed_bytes(&directory).ok_or(BAD_SIGNATURE)?, &signature)
        .map_err(|_| BAD_SIGNATURE)?;
    Ok(directory)
}

#[cfg(test)]
fn verify(key: &[u8], list: &[u8], now: u64) -> Result<VerifiedDirectory, &'static str> {
    validate(authenticate(key, list)?, now)
}

fn validate(directory: DirectoryBody, now: u64) -> Result<VerifiedDirectory, &'static str> {
    const BAD_PIN: &str = "Invalid router entry. Use a private IPv4 address, a nonzero port and the full router public key.";
    if directory.issued_at >= directory.expires_at
        || directory.expires_at - directory.issued_at > MAX_LIFETIME_SECS
    {
        return Err("The signed time window must be positive and at most 24 hours.");
    }
    if now < directory.issued_at {
        return Err(NOT_YET_VALID);
    }
    if now >= directory.expires_at {
        return Err(EXPIRED);
    }
    if directory.withdraw_all {
        if !directory.routers.is_empty() {
            return Err("A withdrawal cannot include router recommendations.");
        }
    } else if !(1..=MAX_ROUTERS).contains(&directory.routers.len()) {
        return Err("The list must contain one to eight routers.");
    }
    let mut operators = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut pins = Vec::new();
    for Router { operator, pin } in directory.routers {
        if !(1..=32).contains(&operator.len())
            || !operator
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(
                "Invalid operator ID. Use 1–32 lowercase ASCII letters, digits or hyphens.",
            );
        }
        // 15 IPv4 characters, a colon, 5 port digits, '#' and a 43-byte key.
        if pin.len() > 65 {
            return Err(BAD_PIN);
        }
        let hop = RouteHop::from_peer_spec(&pin).map_err(|_| BAD_PIN)?;
        let endpoint = hop.addr.parse::<SocketAddrV4>().map_err(|_| BAD_PIN)?;
        if !(endpoint.ip().is_private() || cfg!(test) && endpoint.ip().is_loopback())
            || endpoint.port() == 0
            || endpoint.to_string() != hop.addr
            || hop.to_peer_spec() != pin
            || hop.hop_pk == [0; 32]
            || hop.hop_pk[31] & 0x80 != 0
        {
            return Err(BAD_PIN);
        }
        if !operators.insert(operator) || !addresses.insert(endpoint) || !keys.insert(hop.hop_pk) {
            return Err("Duplicate operator, address or router key. Use each only once.");
        }
        pins.push(pin);
    }
    Ok(VerifiedDirectory {
        pins,
        remaining_seconds: directory.expires_at - now,
        accepted: None,
    })
}

/// Install a private list against the profile's independently provisioned publisher.
/// Returns false if the same signed issue is already installed. Cooperating
/// installers serialize on the directory. Other local writers remain trusted.
///
/// # Errors
/// Rejects unsafe profiles, unverified or expired input, older or conflicting
/// issues, and an installed list that cannot be authenticated.
#[cfg(target_os = "linux")]
pub fn install_router_directory(profile: &Path, issue: &Path) -> Result<bool, &'static str> {
    update_directory(profile, issue, None)
}

/// Change a stopped profile's list publisher after independent verification
/// of both public keys. The incoming folder supplies only the signed list.
///
/// # Errors
/// Rejects a running or uninitialized profile, incorrect keys, an invalid
/// installed pair and any replacement that is invalid or not strictly newer.
/// Interrupted writes can leave a mismatched pair, disabling recommendations.
#[cfg(target_os = "linux")]
pub fn rotate_router_directory(
    profile: &Path,
    issue: &Path,
    transit: bool,
    old_key: &str,
    new_key: &str,
) -> Result<(), &'static str> {
    check_private_directory(profile)?;
    let _lease = crate::config::lock_initialized_profile(profile)
        .map_err(|_| "Stop Wobbegong and choose its initialized profile directory before rotating the publisher.")?;
    let target = if transit {
        profile.join("transit")
    } else {
        profile.to_owned()
    };
    if old_key == new_key || old_key.len() != 43 || new_key.len() != 43 {
        return Err("Enter two different full publisher public keys.");
    }
    update_directory(&target, issue, Some((old_key, new_key)))?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn check_private_directory(profile: &Path) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt as _;

    const PROFILE: &str = "Choose your existing private profile directory with mode 0700.";
    let metadata = profile.symlink_metadata().map_err(|_| PROFILE)?;
    if !metadata.is_dir()
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(PROFILE);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn update_directory(
    profile: &Path,
    issue: &Path,
    rotation: Option<(&str, &str)>,
) -> Result<bool, &'static str> {
    use std::io::Write as _;

    const KEY: &str = "Install the independently verified publisher key in the profile first.";
    const PREVIOUS: &str = "Cannot verify the installed list with the pinned key. Review the existing files before replacing them.";
    const WRITE: &str = "Could not save the signed list. Check free space and profile permissions.";
    const INTERRUPTED: &str = "The router list may have changed. Keep the profile stopped and verify the publisher key and list before restarting.";
    check_private_directory(profile)?;
    // The public-key inode changes during rotation. Lock the directory
    // across both renames and keep the key lock for older installers.
    let folder = std::fs::File::open(profile).map_err(|_| WRITE)?;
    folder
        .try_lock()
        .map_err(|_| "Another installation may be in progress. Retry later.")?;
    let publisher = open_local_setting_for_read(&profile.join(KEY_FILE), 128).map_err(|_| KEY)?;
    publisher
        .try_lock()
        .map_err(|_| "Another installation may be in progress. Retry later.")?;
    let mut key = Vec::new();
    (&publisher)
        .take(129)
        .read_to_end(&mut key)
        .map_err(|_| KEY)?;
    let incoming = bounded_read(&issue.join(LIST_FILE), 4096)
        .map_err(|_| "Cannot read the incoming router-directory.json. Check the folder and file permissions.")?;
    let next_key = if let Some((expected, replacement)) = rotation {
        let pinned = key.strip_suffix(b"\n").unwrap_or(&key);
        if pinned.strip_suffix(b"\r").unwrap_or(pinned) != expected.as_bytes() {
            return Err("The current publisher key does not match the selected profile.");
        }
        replacement.as_bytes()
    } else {
        key.as_slice()
    };
    let next = authenticate(next_key, &incoming)?;
    let candidate = AcceptedIssue::from_verified(next_key, &next)?;
    let accepted = AcceptedIssue::read(profile)?;
    if let Some(last) = &accepted {
        // During a stopped rotation a retry may already have recorded the
        // new signer. A restored old pair alone cannot authorize new issues.
        if last.publisher != publisher_key(&key)?.to_bytes()
            && !(rotation.is_some() && last.publisher == candidate.publisher)
        {
            return Err(WRONG_ISSUE);
        }
        if candidate.issued_at < last.issued_at {
            return Err(OLDER);
        }
        if candidate.issued_at == last.issued_at && candidate != *last {
            return Err(CONFLICT);
        }
    }
    let target = profile.join(LIST_FILE);
    let previous = match bounded_read(&target, 4096) {
        Ok(bytes) => Some(authenticate(&key, &bytes).map_err(|_| PREVIOUS)?),
        Err(e) if e.kind() == io::ErrorKind::NotFound && rotation.is_none() => None,
        Err(_) => return Err(PREVIOUS),
    };
    if let Some(old) = &previous {
        if rotation.is_some() && next.issued_at <= old.issued_at {
            return Err("The replacement publisher must sign a strictly newer issue.");
        }
        if next.issued_at < old.issued_at {
            return Err(OLDER);
        }
        if next.issued_at == old.issued_at && next != *old {
            return Err(CONFLICT);
        }
    }
    let unchanged = previous.as_ref() == Some(&next);
    validate(next, current_time()?)?;
    let recorded = accepted.as_ref() == Some(&candidate);
    if unchanged && recorded {
        return Ok(false);
    }
    let stage = |bytes: &[u8]| {
        let mut file = tempfile::NamedTempFile::new_in(profile).map_err(|_| WRITE)?;
        file.write_all(bytes).map_err(|_| WRITE)?;
        file.as_file().sync_all().map_err(|_| WRITE)?;
        Ok::<_, &'static str>(file)
    };
    let staged = (!unchanged).then(|| stage(&incoming)).transpose()?;
    let staged_key = rotation.map(|_| stage(next_key)).transpose()?;
    // Persist the decision first. A crash can suspend recommendations,
    // but cannot re-enable a withdrawn list while the record is intact.
    if !recorded {
        let bytes = serde_json::to_vec(&candidate).map_err(|_| WRITE)?;
        stage(&bytes)?
            .persist(profile.join(ISSUE_FILE))
            .map_err(|_| WRITE)?;
        folder.sync_all().map_err(|_| INTERRUPTED)?;
    }
    let Some(staged) = staged else {
        return Ok(false);
    };
    if previous.is_none() {
        staged.persist_noclobber(&target).map_err(|_| INTERRUPTED)?;
    } else {
        staged.persist(&target).map_err(|_| INTERRUPTED)?;
    }
    folder.sync_all().map_err(|_| INTERRUPTED)?;
    if let Some(replacement) = staged_key {
        // A crash before the second rename leaves a mismatched pair.
        // Both normal loading and ordinary renewal reject that pair.
        replacement
            .persist(profile.join(KEY_FILE))
            .map_err(|_| INTERRUPTED)?;
        folder.sync_all().map_err(|_| INTERRUPTED)?;
    }
    Ok(true)
}

#[cfg(test)]
pub(crate) use tests::{install_test_directory, install_withdrawable_test_directory};

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use ed25519_dalek::{Signer, SigningKey};

    use super::*;

    fn body(specs: &[String]) -> DirectoryBody {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        DirectoryBody {
            issued_at: now,
            expires_at: now + 3600,
            withdraw_all: false,
            routers: specs
                .iter()
                .enumerate()
                .map(|(i, pin)| Router {
                    operator: format!("site-{i}"),
                    pin: pin.clone(),
                })
                .collect(),
        }
    }

    fn sign(body: &DirectoryBody) -> (String, Vec<u8>) {
        let signer = SigningKey::generate(&mut rand_core::OsRng);
        sign_with(&signer, body)
    }

    fn sign_with(signer: &SigningKey, body: &DirectoryBody) -> (String, Vec<u8>) {
        let key = URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes());
        let signature = signer.sign(&signed_bytes(body).unwrap());
        let list = serde_json::json!({
            "directory": body,
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        });
        (key, serde_json::to_vec(&list).unwrap())
    }

    pub(crate) fn install_test_directory(dir: &Path, specs: &[String]) {
        write_test_pair(dir, sign(&body(specs)));
    }

    pub(crate) fn install_withdrawable_test_directory(dir: &Path, specs: &[String]) -> Vec<u8> {
        let signer = SigningKey::generate(&mut rand_core::OsRng);
        let mut list = body(specs);
        list.issued_at -= 10;
        write_test_pair(dir, sign_with(&signer, &list));
        list.issued_at += 1;
        list.routers.clear();
        list.withdraw_all = true;
        sign_with(&signer, &list).1
    }

    fn write_test_pair(dir: &Path, (key, list): (String, Vec<u8>)) {
        std::fs::create_dir_all(dir).unwrap();
        for (name, data) in [(KEY_FILE, key.as_bytes()), (LIST_FILE, list.as_slice())] {
            let mut file = tempfile::NamedTempFile::new_in(dir).unwrap();
            file.write_all(data).unwrap();
            file.persist(dir.join(name)).unwrap();
        }
    }

    #[test]
    fn only_the_trusted_signer_can_authorize_current_recommendations() {
        let dir = tempfile::tempdir().unwrap();
        let inactive = |expected| {
            let list = load(dir.path());
            assert_eq!(list.status, expected);
            assert!(list.pins.is_empty());
            assert_eq!(list.remaining_seconds, None);
            assert!(list.excluded_positions.is_empty());
        };
        inactive("absent");
        let specs = [RouteHop::new("192.168.1.7:19410", [7; 32]).to_peer_spec()];
        super::install_test_directory(dir.path(), &specs);
        let ready = load(dir.path());
        assert_eq!(ready.status, "ready");
        assert_eq!(ready.pins, specs);
        assert!(ready.excluded_positions.is_empty());
        assert!(matches!(ready.remaining_seconds, Some(1..=3600)));
        let (count, remaining) = check_router_directory(dir.path()).unwrap();
        assert_eq!(count, 1);
        assert!((1..=3600).contains(&remaining));
        let mut body = body(&specs);
        let (key, list) = sign(&body);
        assert!(
            verify(key.as_bytes(), &list, body.issued_at - 1)
                .is_err_and(|reason| reason.contains("not valid yet"))
        );
        assert!(
            verify(key.as_bytes(), &list, body.expires_at)
                .is_err_and(|reason| reason.contains("expired"))
        );
        assert!(
            verify(sign(&body).0.as_bytes(), &list, body.issued_at)
                .is_err_and(|reason| reason.contains("signature"))
        );
        let modified = String::from_utf8(list).unwrap().replace("site-0", "site-1");
        assert!(verify(key.as_bytes(), modified.as_bytes(), body.issued_at).is_err());
        let now = body.issued_at;
        body.issued_at = now + 600;
        write_test_pair(dir.path(), sign(&body));
        inactive("not_yet_valid");
        body.issued_at = now - 600;
        body.expires_at = now;
        let (trusted, expired) = sign(&body);
        write_test_pair(dir.path(), (trusted, expired.clone()));
        inactive("expired");
        write_test_pair(dir.path(), (sign(&body).0, expired));
        inactive("invalid");
        body.expires_at = body.issued_at + MAX_LIFETIME_SECS + 1;
        let (key, list) = sign(&body);
        assert!(verify(key.as_bytes(), &list, body.issued_at).is_err());
        std::fs::write(dir.path().join(LIST_FILE), [0; 4097]).unwrap();
        inactive("invalid");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn renewals_keep_the_pinned_key_and_reject_rollback_after_expiry() {
        let profile = tempfile::tempdir().unwrap();
        let issue = tempfile::tempdir().unwrap();
        let profile = profile.path();
        let issue = issue.path();
        let signer = SigningKey::generate(&mut rand_core::OsRng);
        let mut next = body(&[RouteHop::new("10.0.0.1:19410", [7; 32]).to_peer_spec()]);
        next.issued_at -= 30;
        let (key, first) = sign_with(&signer, &next);
        let stage =
            |bytes: &[u8]| crate::config::write_atomic_0600(&issue.join(LIST_FILE), bytes).unwrap();
        stage(&first);
        crate::config::write_atomic_0600(&issue.join(KEY_FILE), key.as_bytes()).unwrap();
        assert!(install_router_directory(profile, issue).is_err());
        crate::config::write_atomic_0600(&profile.join(KEY_FILE), key.as_bytes()).unwrap();
        assert_eq!(install_router_directory(profile, issue), Ok(true));
        assert_eq!(install_router_directory(profile, issue), Ok(false));
        let target = profile.join(LIST_FILE);
        next.routers[0].operator = "replacement".into();
        stage(&sign_with(&signer, &next).1);
        assert!(
            install_router_directory(profile, issue).is_err_and(|e| e.contains("same issue time"))
        );
        super::install_test_directory(issue, &[next.routers[0].pin.clone()]);
        assert!(install_router_directory(profile, issue).is_err_and(|e| e.contains("signature")));
        assert_eq!(std::fs::read(&target).unwrap(), first);
        next.issued_at += 1;
        next.expires_at = next.issued_at + 1;
        let expired = sign_with(&signer, &next).1;
        crate::config::write_atomic_0600(&target, &expired).unwrap();
        stage(&first);
        assert!(install_router_directory(profile, issue).is_err_and(|e| e.contains("older")));
        assert_eq!(std::fs::read(&target).unwrap(), expired);
        next.issued_at += 1;
        next.expires_at = next.issued_at + 3600;
        let current = sign_with(&signer, &next).1;
        stage(&current);
        assert_eq!(install_router_directory(profile, issue), Ok(true));
        assert_eq!(std::fs::read(target).unwrap(), current);
        assert_eq!(
            std::fs::read(profile.join(KEY_FILE)).unwrap(),
            key.as_bytes()
        );
        let mut withdrawal = body(&[]);
        withdrawal.issued_at = next.issued_at + 1;
        withdrawal.withdraw_all = true;
        let notice = sign_with(&signer, &withdrawal).1;
        stage(&notice);
        assert_eq!(install_router_directory(profile, issue), Ok(true));
        assert_eq!(check_router_directory(profile).unwrap().0, 0);
        stage(&current);
        assert!(install_router_directory(profile, issue).is_err_and(|e| e.contains("older")));
        let withdrawn = load(profile);
        assert_eq!(withdrawn.status, "withdrawn");
        assert!(withdrawn.pins.is_empty());
        assert!(matches!(withdrawn.remaining_seconds, Some(1..=3600)));
        // A partial restore must not reactivate the older recommendations,
        // even after restarting the client or losing the JSON altogether.
        let target = profile.join(LIST_FILE);
        crate::config::write_atomic_0600(&target, &current).unwrap();
        assert_eq!(load(profile).status, "invalid");
        assert_eq!(check_router_directory(profile), Err(WRONG_ISSUE));
        assert_eq!(install_router_directory(profile, issue), Err(OLDER));
        std::fs::remove_file(&target).unwrap();
        assert_eq!(install_router_directory(profile, issue), Err(OLDER));
        next.issued_at = withdrawal.issued_at;
        stage(&sign_with(&signer, &next).1);
        assert_eq!(install_router_directory(profile, issue), Err(CONFLICT));
        stage(&notice);
        assert_eq!(install_router_directory(profile, issue), Ok(true));
        assert_eq!(load(profile).status, "withdrawn");
        let record = profile.join(ISSUE_FILE);
        let saved = std::fs::read(&record).unwrap();
        crate::config::write_atomic_0600(&record, b"partial").unwrap();
        assert_eq!(load(profile).status, "invalid");
        assert_eq!(
            install_router_directory(profile, issue),
            Err(INVALID_RECORD)
        );
        crate::config::write_atomic_0600(&record, &saved).unwrap();
        next.issued_at = withdrawal.issued_at + 1;
        stage(&sign_with(&signer, &next).1);
        assert_eq!(install_router_directory(profile, issue), Ok(true));
        assert_eq!(load(profile).status, "ready");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rotation_requires_independent_keys_and_a_stopped_profile() {
        use crate::config::{acquire_data_dir_lock, write_atomic_0600};

        let profile = tempfile::tempdir().unwrap();
        let issue = tempfile::tempdir().unwrap();
        let profile = profile.path();
        let issue = issue.path();
        let transit = profile.join("transit");
        crate::config::ensure_private_dir(&transit).unwrap();
        let old = SigningKey::generate(&mut rand_core::OsRng);
        let new = SigningKey::generate(&mut rand_core::OsRng);
        let mut details = body(&[RouteHop::new("10.1.0.1:19410", [1; 32]).to_peer_spec()]);
        details.issued_at -= 60;
        details.expires_at = details.issued_at + 30;
        let (old_key, expired) = sign_with(&old, &details);
        for folder in [profile, transit.as_path()] {
            write_atomic_0600(&folder.join(KEY_FILE), format!("{old_key}\n").as_bytes()).unwrap();
            write_atomic_0600(&folder.join(LIST_FILE), &expired).unwrap();
        }
        details.expires_at += 3600;
        let (new_key, same_time) = sign_with(&new, &details);
        let unrelated = sign(&details).0;
        // An adjacent key, even one matching the new signature, grants no authority.
        write_atomic_0600(&issue.join(KEY_FILE), new_key.as_bytes()).unwrap();
        write_atomic_0600(&issue.join(LIST_FILE), &same_time).unwrap();
        let rotate = |from: &str, to: &str| rotate_router_directory(profile, issue, true, from, to);
        let lease = acquire_data_dir_lock(profile).unwrap();
        assert!(rotate(&old_key, &new_key).is_err_and(|e| e.contains("Stop")));
        drop(lease);
        assert!(rotate(&old_key, &new_key).is_err_and(|e| e.contains("strictly newer")));
        details.issued_at += 1;
        let current = sign_with(&new, &details).1;
        write_atomic_0600(&issue.join(LIST_FILE), &current).unwrap();
        assert!(rotate(&unrelated, &new_key).is_err());
        assert!(rotate(&old_key, &unrelated).is_err());
        assert!(rotate(&old_key, &old_key).is_err());
        assert!(install_router_directory(&transit, issue).is_err());
        assert_eq!(std::fs::read(transit.join(LIST_FILE)).unwrap(), expired);
        let other_writer = std::fs::File::open(&transit).unwrap();
        other_writer.try_lock().unwrap();
        assert!(rotate(&old_key, &new_key).is_err_and(|e| e.contains("progress")));
        drop(other_writer);
        // Simulate a stop between committing the list and committing its key.
        write_atomic_0600(&transit.join(LIST_FILE), &current).unwrap();
        assert_eq!(load(&transit).status, "invalid");
        assert!(rotate(&old_key, &new_key).is_err());
        write_atomic_0600(&transit.join(LIST_FILE), &expired).unwrap();
        write_atomic_0600(&issue.join(KEY_FILE), unrelated.as_bytes()).unwrap();
        rotate(&old_key, &new_key).unwrap();
        assert_eq!(load(&transit).status, "ready");
        assert_eq!(install_router_directory(&transit, issue), Ok(false));
        assert_eq!(std::fs::read(profile.join(LIST_FILE)).unwrap(), expired);
        rotate_router_directory(profile, issue, false, &old_key, &new_key).unwrap();
        assert_eq!(load(profile).status, "ready");
        details.issued_at += 1;
        write_atomic_0600(&issue.join(LIST_FILE), &sign_with(&old, &details).1).unwrap();
        assert!(install_router_directory(profile, issue).is_err());
        assert_eq!(std::fs::read(profile.join(LIST_FILE)).unwrap(), current);
        // Restoring the old key with its original list still cannot
        // authorize a fresh, later issue from the retired signer.
        write_atomic_0600(&transit.join(KEY_FILE), old_key.as_bytes()).unwrap();
        write_atomic_0600(&transit.join(LIST_FILE), &expired).unwrap();
        assert_eq!(load(&transit).status, "invalid");
        assert_eq!(install_router_directory(&transit, issue), Err(WRONG_ISSUE));
        assert_eq!(load(profile).status, "ready");
        write_atomic_0600(&issue.join(LIST_FILE), &current).unwrap();
        rotate(&old_key, &new_key).unwrap();
        assert_eq!(load(&transit).status, "ready");
    }

    #[test]
    fn invalid_or_duplicate_routers_reject_the_entire_signed_list() {
        let first = RouteHop::new("10.1.0.1:19410", [1; 32]).to_peer_spec();
        let second = RouteHop::new("10.1.0.2:19410", [2; 32]).to_peer_spec();
        let rejected = |body: &DirectoryBody| {
            let (key, list) = sign(body);
            assert!(verify(key.as_bytes(), &list, body.issued_at).is_err());
        };
        rejected(&body(&[]));
        let mut contradictory = body(std::slice::from_ref(&first));
        contradictory.withdraw_all = true;
        rejected(&contradictory);
        let too_many: Vec<_> = (1..=9)
            .map(|n| RouteHop::new(format!("10.1.0.{n}:19410"), [n; 32]).to_peer_spec())
            .collect();
        rejected(&body(&too_many));
        for bad in [
            RouteHop::new("10.1.0.1:19410", [2; 32]).to_peer_spec(),
            RouteHop::new("10.1.0.2:19410", [1; 32]).to_peer_spec(),
            RouteHop::new("10.1.0.2:0", [2; 32]).to_peer_spec(),
            RouteHop::new("203.0.113.1:19410", [2; 32]).to_peer_spec(),
            RouteHop::new("router.local:19410", [2; 32]).to_peer_spec(),
            RouteHop::new("10.1.0.2:19410", [0; 32]).to_peer_spec(),
            format!(" {second}"),
            "10.1.0.2:19410".to_owned(),
        ] {
            rejected(&body(&[first.clone(), bad]));
        }
        let mut duplicate = body(&[first, second]);
        duplicate.routers[1].operator = duplicate.routers[0].operator.clone();
        rejected(&duplicate);
    }
}
