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

const KEY_FILE: &str = "router-directory.pub";
const LIST_FILE: &str = "router-directory.json";
const DOMAIN: &[u8] = b"wbg.v1.router-directory\0";
const MAX_LIFETIME_SECS: u64 = 24 * 60 * 60;
const MAX_ROUTERS: usize = 8;

pub(crate) struct Directory {
    pub(crate) status: &'static str,
    pub(crate) pins: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDirectory {
    directory: DirectoryBody,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectoryBody {
    issued_at: u64,
    expires_at: u64,
    routers: Vec<Router>,
}

#[derive(Deserialize, Serialize)]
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
}

fn read_verified(dir: &Path) -> Result<Option<VerifiedDirectory>, &'static str> {
    let key = bounded_read(&dir.join(KEY_FILE), 128);
    let list = bounded_read(&dir.join(LIST_FILE), 4096);
    let missing = |err: &io::Error| err.kind() == io::ErrorKind::NotFound;
    if key.as_ref().is_err_and(missing) && list.as_ref().is_err_and(missing) {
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
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "Check the system clock.")?
        .as_secs();
    verify(&key, &list, now).map(Some)
}

pub(crate) fn load(dir: &Path) -> Directory {
    match read_verified(dir) {
        Ok(Some(list)) => Directory {
            status: "ready",
            pins: list.pins,
        },
        Ok(None) => Directory {
            status: "absent",
            pins: Vec::new(),
        },
        Err(_) => Directory {
            status: "invalid",
            pins: Vec::new(),
        },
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

fn verify(key: &[u8], list: &[u8], now: u64) -> Result<VerifiedDirectory, &'static str> {
    const BAD_KEY: &str =
        "Invalid directory publisher key. Recheck the independently verified key.";
    const BAD_SIGNATURE: &str = "The directory signature does not match the publisher key. Keep the trusted key and ask for a newly signed list.";
    const BAD_PIN: &str = "Invalid router entry. Use a private IPv4 address, a nonzero port and the full router public key.";
    let key = key.strip_suffix(b"\n").unwrap_or(key);
    let key = key.strip_suffix(b"\r").unwrap_or(key);
    let key = URL_SAFE_NO_PAD
        .decode(key)
        .map_err(|_| BAD_KEY)?
        .try_into()
        .map_err(|_| BAD_KEY)?;
    let verifier = VerifyingKey::from_bytes(&key).map_err(|_| BAD_KEY)?;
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
    if directory.issued_at >= directory.expires_at
        || directory.expires_at - directory.issued_at > MAX_LIFETIME_SECS
    {
        return Err("The signed time window must be positive and at most 24 hours.");
    }
    if now < directory.issued_at {
        return Err("The list is not valid yet. Check both clocks and the issue time.");
    }
    if now >= directory.expires_at {
        return Err("The list expired. Check the clock and request a current signed list.");
    }
    if !(1..=MAX_ROUTERS).contains(&directory.routers.len()) {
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
    })
}

#[cfg(test)]
pub(crate) use tests::install_test_directory;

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
        let key = URL_SAFE_NO_PAD.encode(signer.verifying_key().as_bytes());
        let signature = signer.sign(&signed_bytes(body).unwrap());
        let list = serde_json::json!({
            "directory": body,
            "signature": URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        });
        (key, serde_json::to_vec(&list).unwrap())
    }

    pub(crate) fn install_test_directory(dir: &Path, specs: &[String]) {
        std::fs::create_dir_all(dir).unwrap();
        let (key, list) = sign(&body(specs));
        for (name, data) in [(KEY_FILE, key.as_bytes()), (LIST_FILE, list.as_slice())] {
            let mut file = tempfile::NamedTempFile::new_in(dir).unwrap();
            file.write_all(data).unwrap();
            file.persist(dir.join(name)).unwrap();
        }
    }

    #[test]
    fn only_the_trusted_signer_can_authorize_current_recommendations() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load(dir.path()).status, "absent");
        let specs = [RouteHop::new("192.168.1.7:19410", [7; 32]).to_peer_spec()];
        super::install_test_directory(dir.path(), &specs);
        assert_eq!(load(dir.path()).pins, specs);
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
        body.expires_at = body.issued_at + MAX_LIFETIME_SECS + 1;
        let (key, list) = sign(&body);
        assert!(verify(key.as_bytes(), &list, body.issued_at).is_err());
        std::fs::write(dir.path().join(LIST_FILE), [0; 4097]).unwrap();
        assert_eq!(load(dir.path()).status, "invalid");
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
