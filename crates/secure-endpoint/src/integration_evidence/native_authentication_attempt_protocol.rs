//! Shared versioned bootstrap/ciphertext codecs; no authority in parsed bytes.
use super::native_authentication_attempt_common::{REFUSED, Result, checked};
use sha2::{Digest, Sha256};
use wobbegong_secure_client_channel::{TlsLaneV1 as Lane, TlsPublicIdentityV1};
use zeroize::Zeroizing;
// Distinct protocol domains inside the existing fixed authentication TLS profile.
// No credential-worker message, native context or private key is public bootstrap.
pub(super) const DOMAIN: &[u8] = b"org.wobbegong.authentication.attempt-channel.v1\0";
pub(super) const APPLICATION: &[u8] = b"org.wobbegong.authentication.attempt-request.v1\0";
pub(super) const PUBLIC_MAX: usize = DOMAIN.len() + 1 + 32 + 4 + 8192;
pub(super) const CHUNK: usize = 4096;
pub(super) const WIRE_MAX: usize = DOMAIN.len() + 1 + CHUNK;
pub(super) const TRANSCRIPT_MAX: usize = 128 * 1024;
pub(super) const PACKETS_MAX: usize = 128;
pub(super) const LANES: [Lane; 2] = [Lane::Control, Lane::Data];

pub(super) fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    if bytes.len() < n {
        return Err(REFUSED);
    }
    let (value, rest) = bytes.split_at(n);
    *bytes = rest;
    Ok(value)
}
pub(super) fn public_packet(
    role: u8,
    nonce: &[u8; 32],
    public: &TlsPublicIdentityV1,
) -> Result<Vec<u8>> {
    if !matches!(role, 1 | 2) || *nonce == [0; 32] {
        return Err(REFUSED);
    }
    let mut bytes = Vec::with_capacity(PUBLIC_MAX);
    bytes.extend_from_slice(DOMAIN);
    bytes.push(role);
    bytes.extend_from_slice(nonce);
    for cert in [public.root_der(), public.leaf_der()] {
        if !(1..=4096).contains(&cert.len()) {
            return Err(REFUSED);
        }
        bytes.extend_from_slice(&checked(u16::try_from(cert.len()))?.to_be_bytes());
        bytes.extend_from_slice(cert);
    }
    Ok(bytes)
}
pub(super) fn parse_public(
    bytes: &[u8],
    role: u8,
    nonce: &[u8; 32],
) -> Result<TlsPublicIdentityV1> {
    if bytes.len() > PUBLIC_MAX || !matches!(role, 1 | 2) || *nonce == [0; 32] {
        return Err(REFUSED);
    }
    let mut rest = bytes.strip_prefix(DOMAIN).ok_or(REFUSED)?;
    if take(&mut rest, 1)? != [role] || take(&mut rest, 32)? != nonce {
        return Err(REFUSED);
    }
    let mut cert = || {
        let n = usize::from(u16::from_be_bytes(checked(take(&mut rest, 2)?.try_into())?));
        if !(1..=4096).contains(&n) {
            return Err(REFUSED);
        }
        take(&mut rest, n)
    };
    let public = checked(TlsPublicIdentityV1::new(cert()?, cert()?))?;
    if !rest.is_empty() {
        return Err(REFUSED);
    }
    Ok(public)
}
pub(super) fn transcript(offer: &[u8], reply: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    // Canonical length-prefixed certificate packets, always server then client.
    hash.update(offer);
    hash.update(reply);
    hash.finalize().into()
}
pub(super) fn tls_packet(lane: Lane, bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > CHUNK {
        return Err(REFUSED);
    }
    let mut out = Vec::with_capacity(DOMAIN.len() + 1 + bytes.len());
    out.extend_from_slice(DOMAIN);
    out.push(match lane {
        Lane::Control => 3,
        Lane::Data => 4,
    });
    out.extend_from_slice(bytes);
    Ok(out)
}
pub(super) fn parse_tls(bytes: &[u8]) -> Result<(Lane, &[u8])> {
    if bytes.len() > WIRE_MAX {
        return Err(REFUSED);
    }
    let mut rest = bytes.strip_prefix(DOMAIN).ok_or(REFUSED)?;
    let lane = match take(&mut rest, 1)? {
        [3] => Lane::Control,
        [4] => Lane::Data,
        _ => return Err(REFUSED),
    };
    if rest.is_empty() {
        return Err(REFUSED);
    }
    Ok((lane, rest))
}
pub(super) fn application(
    role: u8,
    scope: &[u8; 32],
    confirmation: Option<&[u8; 32]>,
) -> Result<Zeroizing<Vec<u8>>> {
    if *scope == [0; 32]
        || !matches!((role, confirmation), (1, None) | (2 | 3, Some(_)))
        || confirmation.is_some_and(|n| *n == [0; 32])
    {
        return Err(REFUSED);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(APPLICATION.len() + 65));
    out.extend_from_slice(APPLICATION);
    out.push(role);
    out.extend_from_slice(scope);
    if let Some(nonce) = confirmation {
        out.extend_from_slice(nonce);
    }
    Ok(out)
}

#[cfg(feature = "native-linux-authentication-attempt-channel-evidence")]
pub(super) fn request_scope(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut rest = bytes.strip_prefix(APPLICATION).ok_or(REFUSED)?;
    if take(&mut rest, 1)? != [1] || rest.len() != 32 {
        return Err(REFUSED);
    }
    let scope = Zeroizing::new(checked(rest.try_into())?);
    if *scope == [0; 32] {
        return Err(REFUSED);
    }
    Ok(scope)
}

#[cfg(feature = "native-linux-authentication-attempt-client-evidence")]
pub(super) fn reply_nonce(bytes: &[u8], scope: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut rest = bytes.strip_prefix(APPLICATION).ok_or(REFUSED)?;
    if take(&mut rest, 1)? != [2] || take(&mut rest, 32)? != scope || rest.len() != 32 {
        return Err(REFUSED);
    }
    let nonce = Zeroizing::new(checked(rest.try_into())?);
    if *nonce == [0; 32] {
        return Err(REFUSED);
    }
    Ok(nonce)
}

#[derive(Default)]
pub(super) struct Budget {
    pub(super) packets: usize,
    pub(super) bytes: usize,
}
impl Budget {
    pub(super) fn charge(&mut self, n: usize) -> Result<()> {
        self.packets = self.packets.checked_add(1).ok_or(REFUSED)?;
        self.bytes = self.bytes.checked_add(n).ok_or(REFUSED)?;
        if n == 0 || self.packets > PACKETS_MAX || self.bytes > TRANSCRIPT_MAX {
            return Err(REFUSED);
        }
        Ok(())
    }
}

pub(super) struct Input {
    pub(super) lane: Lane,
    pub(super) bytes: Vec<u8>,
    pub(super) used: usize,
}
