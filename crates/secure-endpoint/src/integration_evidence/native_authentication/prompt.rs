//! Admitted parent/prompt process protocol, separate from the prompt/PAM protocol.
use super::abandonment::{BYTES as DESCRIPTION_BYTES, NativeAbandonmentConsentViewV1};
use super::{
    Binding, REFUSED, Request, Result, array, bootstrap,
    channel::{LinuxAuthenticationPipeOwnerV1 as Transport, TlsLaneV1, TlsPublicIdentityV1},
    checked, take,
};
use rustix::{
    fd::{AsFd, BorrowedFd, OwnedFd},
    fs::{OFlags, SealFlags, fcntl_get_seals, fcntl_getfl},
    io::fcntl_dupfd_cloexec,
};
use sha2::{Digest, Sha256};
use std::{fs::File, os::unix::fs::FileExt};
use wobbegong_secure_client_session::{LinuxClientExecutableV1, MAX_CLIENT_EXECUTABLE_BYTES_V1};
use zeroize::Zeroizing;

mod entry;
mod parent;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
use crate::integration_evidence::NativeProfileCreationConsentViewV1;
pub use entry::NativeAuthenticationPromptEntryV1;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub use parent::NativePromptCreationConsentV1;
pub use parent::{
    NativeAuthenticationPromptProcessV1, NativePromptAbandonmentConsentV1,
    NativePromptAccountCheckV1,
};
#[cfg(feature = "native-linux-authentication-host-tests")]
mod host_peer_fixture;
#[cfg(feature = "native-linux-authentication-host-tests")]
pub use host_peer_fixture::run_host_peer_fixture;
#[cfg(feature = "native-linux-authentication-host-tests")]
mod abandonment_peer_fixture;
#[cfg(feature = "native-linux-authentication-host-tests")]
pub use abandonment_peer_fixture::run_abandonment_peer_fixture;

const BOOTSTRAP: &[u8] = b"org.wobbegong.authentication.prompt-bootstrap.v1";
const CONFIGURE: &[u8] = b"org.wobbegong.authentication.prompt-configure.v1";
const ABANDON_CONFIGURE: &[u8] = b"org.wobbegong.authentication.prompt-abandonment-configure.v1";
const READY: &[u8] = b"org.wobbegong.authentication.prompt-ready.v1";
const CHECKED: &[u8] = b"org.wobbegong.authentication.prompt-checked.v1";
const CONSENTED: &[u8] = b"org.wobbegong.authentication.prompt-abandonment-consented.v1";
const ACK: &[u8] = b"org.wobbegong.authentication.prompt-retire.v1";
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
const CREATE_CONFIGURE: &[u8] = b"org.wobbegong.authentication.prompt-creation-configure.v1";
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
const CREATED_CONSENT: &[u8] = b"org.wobbegong.authentication.prompt-creation-consented.v1";
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
const MAX_CONFIGURATION: usize =
    CREATE_CONFIGURE.len() + 225 + NativeProfileCreationConsentViewV1::WIRE_BYTES;
#[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
const MAX_CONFIGURATION: usize = ABANDON_CONFIGURE.len() + 225 + DESCRIPTION_BYTES;

struct Configuration {
    request: Request,
    worker: [u8; 32],
    exec: [u8; 32],
    abandonment: Option<NativeAbandonmentConsentViewV1>,
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    creation: Option<NativeProfileCreationConsentViewV1>,
}
impl Configuration {
    fn valid(&self) -> bool {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() && self.abandonment.is_some() {
            return false;
        }
        self.request.valid()
            && self.worker != [0; 32]
            && self.exec != [0; 32]
            && self.worker != self.exec
            && self
                .abandonment
                .as_ref()
                .is_none_or(|view| view.check().is_ok())
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.valid() {
            return Err(REFUSED);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(
            ABANDON_CONFIGURE.len() + 225 + DESCRIPTION_BYTES,
        ));
        out.extend_from_slice(self.domain());
        for value in [
            &self.request.scope,
            &self.request.module,
            &self.request.helper,
            &self.worker,
            &self.exec,
        ] {
            out.extend_from_slice(value);
        }
        out.push(checked(u8::try_from(self.request.username.len()))?);
        out.extend_from_slice(self.request.username.as_bytes());
        if let Some(description) = &self.abandonment {
            description.encode_into(&mut out)?;
        }
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if let Some(description) = &self.creation {
            out.extend_from_slice(&description.to_wire());
        }
        if out.len() > MAX_CONFIGURATION {
            return Err(REFUSED);
        }
        Ok(out)
    }
    fn domain(&self) -> &'static [u8] {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() {
            return CREATE_CONFIGURE;
        }
        if self.abandonment.is_some() {
            ABANDON_CONFIGURE
        } else {
            CONFIGURE
        }
    }
    fn completion(&self) -> &'static [u8] {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() {
            return CREATED_CONSENT;
        }
        if self.abandonment.is_some() {
            CONSENTED
        } else {
            CHECKED
        }
    }
    fn digest(&self, binding: &Binding) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(self.domain());
        h.update(self.request.digest(binding));
        h.update(self.worker);
        h.update(self.exec);
        if let Some(description) = &self.abandonment {
            h.update(description.digest());
        }
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if let Some(description) = &self.creation {
            h.update(&*description.to_wire());
        }
        h.finalize().into()
    }
    fn parse(bytes: &[u8], binding: &Binding) -> Result<Self> {
        if bytes.len() > MAX_CONFIGURATION {
            return Err(REFUSED);
        }
        let (rest, abandonment) = if let Some(rest) = bytes.strip_prefix(ABANDON_CONFIGURE) {
            (rest, true)
        } else {
            (bytes, false)
        };
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        let creation = !abandonment && rest.starts_with(CREATE_CONFIGURE);
        let mut rest = if abandonment {
            rest
        } else {
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if creation {
                rest.strip_prefix(CREATE_CONFIGURE).ok_or(REFUSED)?
            } else {
                rest.strip_prefix(CONFIGURE).ok_or(REFUSED)?
            }
            #[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
            {
                rest.strip_prefix(CONFIGURE).ok_or(REFUSED)?
            }
        };
        let scope = array(&mut rest)?;
        let module = array(&mut rest)?;
        let helper = array(&mut rest)?;
        let worker = array(&mut rest)?;
        let exec = array(&mut rest)?;
        let n = usize::from(take(&mut rest, 1)?[0]);
        if n > 64 {
            return Err(REFUSED);
        }
        let username = checked(std::str::from_utf8(take(&mut rest, n)?))?.to_owned();
        let out = Self {
            request: Request {
                scope,
                module,
                helper,
                username,
            },
            worker,
            exec,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            creation: if creation {
                let description = checked(NativeProfileCreationConsentViewV1::from_wire(rest))?;
                rest = &[];
                Some(description)
            } else {
                None
            },
            abandonment: if abandonment {
                Some(NativeAbandonmentConsentViewV1::parse(take(
                    &mut rest,
                    DESCRIPTION_BYTES,
                )?)?)
            } else {
                None
            },
        };
        if !rest.is_empty()
            || !binding.valid()
            || !out.valid()
            || out.digest(binding) != binding.digest
        {
            return Err(REFUSED);
        }
        Ok(out)
    }
}

// Same reviewed TLS engine, but fresh per-hop keys/nonces/context and disjoint
// bootstrap AND encrypted application domains. There is no protocol fallback;
// an ordinary GUI or the direct PAM worker cannot consume this conversation.
fn packet(role: u8, binding: &Binding, public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    let mut out = BOOTSTRAP.to_vec();
    out.extend_from_slice(&bootstrap::packet(role, binding, public)?);
    Ok(out)
}
fn parse_packet(bytes: &[u8], role: u8) -> Result<(Binding, TlsPublicIdentityV1)> {
    bootstrap::parse(bytes.strip_prefix(BOOTSTRAP).ok_or(REFUSED)?, role)
}

fn sealed_file(fd: BorrowedFd<'_>) -> Result<File> {
    let required = SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL;
    if checked(fcntl_getfl(fd))? & OFlags::ACCMODE != OFlags::RDONLY
        || !checked(fcntl_get_seals(fd))?.contains(required)
    {
        return Err(REFUSED);
    }
    let file = File::from(checked(fcntl_dupfd_cloexec(fd, 3))?);
    let info = checked(file.metadata())?;
    if !info.is_file() || !(64..=MAX_CLIENT_EXECUTABLE_BYTES_V1).contains(&info.len()) {
        return Err(REFUSED);
    }
    Ok(file)
}
pub(super) fn artifact_digest(artifact: &LinuxClientExecutableV1) -> Result<[u8; 32]> {
    // Hash only an already independently authorized sealed owner. This conveys
    // its exact bytes to the child; it does not confer release authorization.
    let file = sealed_file(artifact.executable_fd())?;
    let length = checked(file.metadata())?.len();
    let mut at = 0;
    let mut buffer = [0; 16384];
    let mut digest = Sha256::new();
    while at < length {
        let n = usize::try_from((length - at).min(buffer.len() as u64)).map_err(|_| REFUSED)?;
        checked(file.read_exact_at(&mut buffer[..n], at))?;
        digest.update(&buffer[..n]);
        at += n as u64;
    }
    Ok(digest.finalize().into())
}
pub(super) fn receive_artifact(fd: OwnedFd, digest: [u8; 32]) -> Result<LinuxClientExecutableV1> {
    let file = sealed_file(fd.as_fd())?;
    drop(fd);
    checked(LinuxClientExecutableV1::stage_authorized_local_build(
        file, digest,
    ))
}
fn reject_lane(transport: &mut Transport, lane: TlsLaneV1) -> Result<()> {
    checked(transport.with_application::<()>(lane, |_, _| Err(super::channel::TlsChannelErrorV1)))?;
    Ok(())
}

#[cfg(test)]
mod tests;
