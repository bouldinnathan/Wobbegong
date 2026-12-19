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

pub(crate) fn load(dir: &Path) -> Directory {
    let key = bounded_read(&dir.join(KEY_FILE), 128);
    let list = bounded_read(&dir.join(LIST_FILE), 4096);
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    match (key, list, now) {
        (Err(a), Err(b), _)
            if a.kind() == io::ErrorKind::NotFound && b.kind() == io::ErrorKind::NotFound =>
        {
            return Directory {
                status: "absent",
                pins: Vec::new(),
            };
        }
        (Ok(key), Ok(list), Ok(now)) => {
            if let Some(pins) = verify(&key, &list, now.as_secs()) {
                return Directory {
                    status: "ready",
                    pins,
                };
            }
        }
        _ => {}
    }
    Directory {
        status: "invalid",
        pins: Vec::new(),
    }
}

fn signed_bytes(body: &DirectoryBody) -> Option<Vec<u8>> {
    let mut bytes = DOMAIN.to_vec();
    serde_json::to_writer(&mut bytes, body).ok()?;
    Some(bytes)
}

fn verify(key: &[u8], list: &[u8], now: u64) -> Option<Vec<String>> {
    let key = key.strip_suffix(b"\n").unwrap_or(key);
    let key = key.strip_suffix(b"\r").unwrap_or(key);
    let key = URL_SAFE_NO_PAD.decode(key).ok()?.try_into().ok()?;
    let verifier = VerifyingKey::from_bytes(&key).ok()?;
    let SignedDirectory {
        directory,
        signature,
    } = serde_json::from_slice(list).ok()?;
    if !(directory.issued_at..directory.expires_at).contains(&now)
        || directory.expires_at - directory.issued_at > MAX_LIFETIME_SECS
        || !(1..=MAX_ROUTERS).contains(&directory.routers.len())
    {
        return None;
    }
    let signature = Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
    verifier
        .verify_strict(&signed_bytes(&directory)?, &signature)
        .ok()?;

    let mut operators = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut keys = BTreeSet::new();
    let mut pins = Vec::new();
    for Router { operator, pin } in directory.routers {
        // 15 IPv4 characters, a colon, 5 port digits, '#' and a 43-byte key.
        if pin.len() > 65
            || !(1..=32).contains(&operator.len())
            || !operator
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || !operators.insert(operator)
        {
            return None;
        }
        let hop = RouteHop::from_peer_spec(&pin).ok()?;
        let endpoint = hop.addr.parse::<SocketAddrV4>().ok()?;
        if !(endpoint.ip().is_private() || cfg!(test) && endpoint.ip().is_loopback())
            || endpoint.port() == 0
            || endpoint.to_string() != hop.addr
            || hop.to_peer_spec() != pin
            || hop.hop_pk == [0; 32]
            || hop.hop_pk[31] & 0x80 != 0
            || !addresses.insert(endpoint)
            || !keys.insert(hop.hop_pk)
        {
            return None;
        }
        pins.push(pin);
    }
    Some(pins)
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
        let mut body = body(&specs);
        let (key, list) = sign(&body);
        assert!(verify(key.as_bytes(), &list, body.issued_at - 1).is_none());
        assert!(verify(key.as_bytes(), &list, body.expires_at).is_none());
        assert!(verify(sign(&body).0.as_bytes(), &list, body.issued_at).is_none());
        let modified = String::from_utf8(list).unwrap().replace("site-0", "site-1");
        assert!(verify(key.as_bytes(), modified.as_bytes(), body.issued_at).is_none());
        body.expires_at = body.issued_at + MAX_LIFETIME_SECS + 1;
        let (key, list) = sign(&body);
        assert!(verify(key.as_bytes(), &list, body.issued_at).is_none());
        std::fs::write(dir.path().join(LIST_FILE), [0; 4097]).unwrap();
        assert_eq!(load(dir.path()).status, "invalid");
    }

    #[test]
    fn invalid_or_duplicate_routers_reject_the_entire_signed_list() {
        let first = RouteHop::new("10.1.0.1:19410", [1; 32]).to_peer_spec();
        let second = RouteHop::new("10.1.0.2:19410", [2; 32]).to_peer_spec();
        let rejected = |body: &DirectoryBody| {
            let (key, list) = sign(body);
            assert!(verify(key.as_bytes(), &list, body.issued_at).is_none());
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
