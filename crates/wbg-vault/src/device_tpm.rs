//! Linux TPM 2.0 permission generations. Never define, clear or delete an
//! index. Only extend a dedicated, administrator-provisioned SHA-256 index.
//! No vault data, key or secret is sent to the TPM.
use super::{MarkerAction, Result, unavailable};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileTypeExt, OpenOptionsExt},
};

const PUBLIC: u32 = 0x169;
const READ: u32 = 0x14e;
const EXTEND: u32 = 0x136;
// AUTHWRITE | NT_EXTEND | AUTHREAD | NO_DA. Reject ORDERLY, STCLEAR,
// any other type, and any additional access or locking attributes.
const ATTRIBUTES: u32 = 0x0204_0044;
const WRITTEN: u32 = 0x2000_0000;
const SHA256: [u8; 2] = [0, 11];
const LINK: &[u8; 12] = b"WBG0-link-v1";
const PEER: &[u8; 12] = b"WBG0-peer-v1";

// File slots were uniform random bytes. Reserve a domain for TPM slots
// so both old and new vaults keep the same SQL schema.
const SLOT: &[u8; 8] = b"WBG0-TPM";

pub(super) fn is_slot(id: &[u8; 32]) -> bool {
    id.starts_with(SLOT)
}

pub(super) fn indices(value: &str) -> Option<[u32; 2]> {
    fn parse(raw: &str) -> Option<u32> {
        let hex = raw.strip_prefix("0x")?;
        if hex.len() != 8 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let id = u32::from_str_radix(hex, 16).ok()?;
        (0x0180_0000..=0x01bf_ffff).contains(&id).then_some(id)
    }
    let (a, b) = value.split_once(',')?;
    let pair = [parse(a)?, parse(b)?];
    (pair[0] != pair[1]).then_some(pair)
}

// The kernel resource manager takes one whole command per write and
// returns one whole reply per read. A short transfer or TPM error is a
// failure. Never retry an extend whose outcome is unknown.
fn command(dev: &mut File, index: u32, code: u32, data: &[u8]) -> Result<Vec<u8>> {
    let session = code != PUBLIC;
    let tag = if session { 0x8002_u16 } else { 0x8001_u16 };
    let mut request = Vec::with_capacity(65);
    request.extend(tag.to_be_bytes());
    request.extend([0; 4]);
    request.extend(code.to_be_bytes());
    request.extend(index.to_be_bytes());
    if session {
        // Index authorization, TPM_RS_PW, empty nonce and empty password.
        request.extend(index.to_be_bytes());
        request.extend([0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 0, 0, 0]);
    }
    request.extend(data);
    let size = u32::try_from(request.len()).map_err(|_| unavailable())?;
    request[2..6].copy_from_slice(&size.to_be_bytes());
    if dev.write(&request)? != request.len() {
        return Err(unavailable());
    }
    let mut reply = [0; 4096];
    let n = dev.read(&mut reply)?;
    let len = u32::try_from(n).map_err(|_| unavailable())?;
    if n < 10
        || reply[..2] != tag.to_be_bytes()
        || reply[2..6] != len.to_be_bytes()
        || reply[6..10] != [0; 4]
    {
        return Err(unavailable());
    }
    if !session {
        return Ok(reply[10..n].to_vec());
    }
    if n < 19 || reply[10..14] != (len - 19).to_be_bytes() || reply[n - 5..n] != [0, 0, 1, 0, 0] {
        return Err(unavailable());
    }
    Ok(reply[14..n - 5].to_vec())
}

fn read(dev: &mut File, index: u32) -> Result<[u8; 32]> {
    let reply = command(dev, index, READ, &[0, 32, 0, 0])?;
    if !reply.starts_with(&[0, 32]) {
        return Err(unavailable());
    }
    reply[2..].try_into().map_err(|_| unavailable())
}

fn validate_public(reply: &[u8], index: u32, links: bool, written: bool) -> Result<[u8; 32]> {
    // TPM2B_NV_PUBLIC followed by TPM2B_NAME. The random, role-specific
    // policy field identifies this allocation across reboots. No policy
    // authorization bits are enabled. The name changes on the first write.
    let attributes = ATTRIBUTES | if written { WRITTEN } else { 0 };
    let role = if links { LINK } else { PEER };
    if reply.len() != 84
        || reply[..2] != [0, 46]
        || reply[2..6] != index.to_be_bytes()
        || reply[6..8] != SHA256
        || reply[8..12] != attributes.to_be_bytes()
        || reply[12..14] != [0, 32]
        || &reply[14..26] != role
        || reply[46..50] != [0, 32, 0, 34]
        || reply[50..52] != SHA256
        || reply[52..] != Sha256::digest(&reply[2..48])[..]
    {
        return Err(unavailable());
    }
    let mut id = [0; 32];
    id[..8].copy_from_slice(SLOT);
    id[8..12].copy_from_slice(&index.to_be_bytes());
    id[12..].copy_from_slice(&reply[26..46]);
    Ok(id)
}

pub(super) fn access(
    pair: [u32; 2],
    links: bool,
    saved: Option<[u8; 32]>,
    action: MarkerAction,
) -> Result<([u8; 32], [u8; 32])> {
    if saved.as_ref().is_some_and(|id| !is_slot(id)) {
        return Err(unavailable());
    }
    let index = pair[usize::from(!links)];
    let mut dev = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open("/dev/tpmrm0")?;
    if !dev.metadata()?.file_type().is_char_device() {
        return Err(unavailable());
    }
    let enrolled = matches!(action, MarkerAction::Read | MarkerAction::Rotate);
    let public = command(&mut dev, index, PUBLIC, &[])?;
    let id = validate_public(&public, index, links, enrolled)?;
    let previous = if enrolled {
        if saved != Some(id) {
            return Err(unavailable());
        }
        read(&mut dev, index)?
    } else {
        [0; 32]
    };
    if action == MarkerAction::Read {
        return Ok((id, previous));
    }
    let mut input = [0; 34];
    input[1] = 32;
    getrandom::getrandom(&mut input[2..]).map_err(|_| unavailable())?;
    let expected: [u8; 32] = Sha256::new()
        .chain_update(previous)
        .chain_update(&input[2..])
        .finalize()
        .into();
    if !command(&mut dev, index, EXTEND, &input)?.is_empty() || read(&mut dev, index)? != expected {
        return Err(unavailable());
    }
    Ok((id, expected))
}

#[test]
fn device_link_tpm_rejects_wrong_or_reusable_allocations() {
    let pair = indices("0x01810001,0x01810002").unwrap();
    for value in [
        "0x01810001",
        "0x01810001,0x01810001",
        "0x01810001,0x01c00000",
        "0x017fffff,0x01810001",
        "0x01810001,0x+1810002",
        "0x01810001,0x01810002,0x01810003",
    ] {
        assert!(indices(value).is_none());
    }
    let public = |attributes: u32| {
        let mut data = vec![0, 46];
        data.extend(pair[0].to_be_bytes());
        data.extend(SHA256);
        data.extend(attributes.to_be_bytes());
        data.extend([0, 32]);
        data.extend(LINK);
        data.extend([37; 20]);
        data.extend([0, 32]);
        let digest = Sha256::digest(&data[2..]);
        data.extend([0, 34]);
        data.extend(SHA256);
        data.extend(digest);
        data
    };
    let mut fresh = public(ATTRIBUTES);
    let id = validate_public(&fresh, pair[0], true, false).unwrap();
    assert!(is_slot(&id));
    let used = public(ATTRIBUTES | WRITTEN);
    assert_eq!(validate_public(&used, pair[0], true, true).unwrap(), id);
    assert!(validate_public(&used, pair[0], true, false).is_err());
    assert!(validate_public(&fresh, pair[0], true, true).is_err());
    assert!(validate_public(&fresh, pair[1], true, false).is_err());
    assert!(validate_public(&fresh, pair[0], false, false).is_err());
    assert!(validate_public(&fresh[..83], pair[0], true, false).is_err());
    fresh[83] ^= 1;
    assert!(validate_public(&fresh, pair[0], true, false).is_err());
    // Ordinary writable storage or an orderly index can lose the fence.
    for attrs in [ATTRIBUTES & !0x40, ATTRIBUTES | 0x0400_0000] {
        assert!(validate_public(&public(attrs), pair[0], true, false).is_err());
    }
}
