//! Supervised password/account observation, never fresh-human or unlock authority.
use sha2::{Digest, Sha256};
use std::fmt;
use wobbegong_secure_client_channel as channel;
use zeroize::Zeroizing;

#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) mod abandonment;
mod bootstrap;
mod broker;
#[cfg(feature = "native-linux-authentication-host-evidence")]
pub(super) mod ceremony_host;
mod clock;
use super::native_prompt_process as process;
#[cfg(feature = "native-linux-authentication-prompt-evidence")]
pub(super) mod prompt;
mod worker;
pub use broker::{
    NativeAuthenticationBrokerV1, NativeAuthenticationProgressV1, NativePasswordAccountCheckV1,
};
pub use worker::run_native_authentication_worker_v1;

/// Content-free refusal. Cleanup must still be observed through the broker owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeAuthenticationErrorV1;
impl fmt::Display for NativeAuthenticationErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("supervised authentication unavailable")
    }
}
impl std::error::Error for NativeAuthenticationErrorV1 {}
impl From<process::ProcessError> for NativeAuthenticationErrorV1 {
    fn from(_: process::ProcessError) -> Self {
        Self
    }
}
type Result<T> = std::result::Result<T, NativeAuthenticationErrorV1>;
const REFUSED: NativeAuthenticationErrorV1 = NativeAuthenticationErrorV1;
fn checked<T, E>(result: std::result::Result<T, E>) -> Result<T> {
    result.map_err(|_| REFUSED)
}

const REQUEST: &[u8] = b"org.wobbegong.authentication.request.v1";
const READY: &[u8] = b"org.wobbegong.authentication.ready.v1";
const CHECKED: &[u8] = b"org.wobbegong.authentication.checked.v1";
const ACK: &[u8] = b"org.wobbegong.authentication.retire.v1";
const MAX_REQUEST: usize = REQUEST.len() + 32 * 3 + 1 + 64 + 2 + 511;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Binding {
    attempt: [u8; 16],
    challenge: [u8; 32],
    digest: [u8; 32],
    start: u64,
    deadline: u64,
    time_namespace: (u64, u64),
}
impl Binding {
    fn valid(&self) -> bool {
        self.attempt != [0; 16]
            && self.challenge != [0; 32]
            && self.digest != [0; 32]
            && self.deadline > self.start
            && self.deadline - self.start <= clock::CEREMONY
            && self.time_namespace.1 != 0
    }
}

struct Request {
    scope: [u8; 32],
    module: [u8; 32],
    helper: [u8; 32],
    username: String,
}
impl Request {
    fn valid(&self) -> bool {
        let name = self.username.as_bytes();
        self.scope != [0; 32]
            && self.module != [0; 32]
            && self.helper != [0; 32]
            && !name.is_empty()
            && name.len() <= 64
            && (name[0].is_ascii_alphabetic() || name[0] == b'_')
            && name
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    }
    fn digest(&self, binding: &Binding) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(REQUEST);
        h.update(binding.attempt);
        h.update(binding.challenge);
        for number in [
            binding.start,
            binding.deadline,
            binding.time_namespace.0,
            binding.time_namespace.1,
        ] {
            h.update(number.to_be_bytes());
        }
        h.update(self.scope);
        h.update(self.module);
        h.update(self.helper);
        h.update((self.username.len() as u64).to_be_bytes());
        h.update(self.username.as_bytes());
        h.finalize().into()
    }
    fn encode(&self, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if !self.valid() || !valid_password(password) {
            return Err(REFUSED);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_REQUEST));
        bytes.extend_from_slice(REQUEST);
        for part in [&self.scope, &self.module, &self.helper] {
            bytes.extend_from_slice(part);
        }
        bytes.push(checked(u8::try_from(self.username.len()))?);
        bytes.extend_from_slice(self.username.as_bytes());
        bytes.extend_from_slice(&checked(u16::try_from(password.len()))?.to_be_bytes());
        bytes.extend_from_slice(password);
        Ok(bytes)
    }
}
fn valid_password(password: &[u8]) -> bool {
    !password.is_empty() && password.len() <= 511 && !password.contains(&0)
}
fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let part = bytes.get(..n).ok_or(REFUSED)?;
    *bytes = &bytes[n..];
    Ok(part)
}
fn array<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
    checked(take(bytes, N)?.try_into())
}
fn parse_request(bytes: &[u8], binding: &Binding) -> Result<(Request, Zeroizing<Vec<u8>>)> {
    if bytes.len() > MAX_REQUEST {
        return Err(REFUSED);
    }
    let mut rest = bytes.strip_prefix(REQUEST).ok_or(REFUSED)?;
    let scope = array(&mut rest)?;
    let module = array(&mut rest)?;
    let helper = array(&mut rest)?;
    let n = usize::from(take(&mut rest, 1)?[0]);
    if n > 64 {
        return Err(REFUSED);
    }
    let username = checked(std::str::from_utf8(take(&mut rest, n)?))?.to_owned();
    let n = usize::from(u16::from_be_bytes(array(&mut rest)?));
    let password = take(&mut rest, n)?;
    let request = Request {
        scope,
        module,
        helper,
        username,
    };
    if !rest.is_empty()
        || !request.valid()
        || !valid_password(password)
        || request.digest(binding) != binding.digest
    {
        return Err(REFUSED);
    }
    Ok((request, Zeroizing::new(password.to_vec())))
}

#[cfg(test)]
mod tests;
