//! Exact, disjoint encrypted host messages. None is native or account authority.
use super::super::abandonment::{BYTES as DESCRIPTION_BYTES, NativeAbandonmentConsentViewV1};
use super::{Binding, REFUSED, Result, array, bootstrap, checked, take};
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
use crate::integration_evidence::NativeProfileCreationConsentViewV1;
use crate::integration_evidence::native_authentication::{Request, channel::TlsPublicIdentityV1};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const BOOTSTRAP: &[u8] = b"org.wobbegong.authentication.host-bootstrap.v1";
const CONFIGURE: &[u8] = b"org.wobbegong.authentication.host-configure.v1";
const REQUEST: &[u8] = b"org.wobbegong.authentication.host-request.v1";
const ABANDONMENT_REQUEST: &[u8] = b"org.wobbegong.authentication.host-abandonment-request.v1";
const CONTROL: &[u8] = b"org.wobbegong.authentication.host-control.v1";
const REPLY: &[u8] = b"org.wobbegong.authentication.host-reply.v1";
const ABANDONMENT_REPLY: &[u8] = b"org.wobbegong.authentication.host-abandonment-reply.v1";
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
const CREATION_REQUEST: &[u8] = b"org.wobbegong.authentication.host-creation-request.v1";
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
const CREATION_REPLY: &[u8] = b"org.wobbegong.authentication.host-creation-reply.v1";
pub(super) const MAX_PACKET: usize = 9 * 1024;
pub(super) const MAX_APPLICATION: usize = 512;

pub(super) fn encode_binding(out: &mut Vec<u8>, b: &Binding) {
    out.extend_from_slice(&b.attempt);
    out.extend_from_slice(&b.challenge);
    out.extend_from_slice(&b.digest);
    for n in [b.start, b.deadline, b.time_namespace.0, b.time_namespace.1] {
        out.extend_from_slice(&n.to_be_bytes());
    }
}
fn parse_binding(rest: &mut &[u8]) -> Result<Binding> {
    let b = Binding {
        attempt: array(rest)?,
        challenge: array(rest)?,
        digest: array(rest)?,
        start: u64::from_be_bytes(array(rest)?),
        deadline: u64::from_be_bytes(array(rest)?),
        time_namespace: (
            u64::from_be_bytes(array(rest)?),
            u64::from_be_bytes(array(rest)?),
        ),
    };
    if !b.valid() {
        return Err(REFUSED);
    }
    Ok(b)
}
fn hash_binding(h: &mut Sha256, b: &Binding, with_digest: bool) {
    h.update(b.attempt);
    h.update(b.challenge);
    if with_digest {
        h.update(b.digest);
    }
    for n in [b.start, b.deadline, b.time_namespace.0, b.time_namespace.1] {
        h.update(n.to_be_bytes());
    }
}

#[derive(Clone, Copy)]
pub(super) struct Configuration {
    pub(super) artifacts: [[u8; 32]; 3],
    pub(super) policy: ([u8; 32], [u8; 32]),
}
impl Configuration {
    pub(super) fn valid(&self) -> bool {
        self.artifacts.iter().all(|h| *h != [0; 32])
            && self.artifacts[0] != self.artifacts[1]
            && self.artifacts[0] != self.artifacts[2]
            && self.artifacts[1] != self.artifacts[2]
            && self.policy.0 != [0; 32]
            && self.policy.1 != [0; 32]
    }
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.valid() {
            return Err(REFUSED);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(CONFIGURE.len() + 160));
        out.extend_from_slice(CONFIGURE);
        for h in self
            .artifacts
            .iter()
            .chain([&self.policy.0, &self.policy.1])
        {
            out.extend_from_slice(h);
        }
        Ok(out)
    }
    pub(super) fn digest(&self, b: &Binding) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(self.encode()?.as_slice());
        hash_binding(&mut h, b, false);
        Ok(h.finalize().into())
    }
    pub(super) fn parse(bytes: &[u8], b: &Binding) -> Result<Self> {
        let mut rest = bytes.strip_prefix(CONFIGURE).ok_or(REFUSED)?;
        let value = Self {
            artifacts: [array(&mut rest)?, array(&mut rest)?, array(&mut rest)?],
            policy: (array(&mut rest)?, array(&mut rest)?),
        };
        if !rest.is_empty() || !b.valid() || value.digest(b)? != b.digest {
            return Err(REFUSED);
        }
        Ok(value)
    }
}

pub(super) fn packet(role: u8, b: &Binding, public: &TlsPublicIdentityV1) -> Result<Vec<u8>> {
    let mut bytes = BOOTSTRAP.to_vec();
    bytes.extend_from_slice(&bootstrap::packet(role, b, public)?);
    if bytes.len() > MAX_PACKET {
        return Err(REFUSED);
    }
    Ok(bytes)
}
pub(super) fn parse_packet(bytes: &[u8], role: u8) -> Result<(Binding, TlsPublicIdentityV1)> {
    if bytes.len() > MAX_PACKET {
        return Err(REFUSED);
    }
    bootstrap::parse(bytes.strip_prefix(BOOTSTRAP).ok_or(REFUSED)?, role)
}

pub(super) struct Operation {
    pub(super) sequence: u64,
    pub(super) binding: Binding,
    pub(super) scope: Zeroizing<[u8; 32]>,
    pub(super) account: Zeroizing<String>,
    pub(super) abandonment: Option<NativeAbandonmentConsentViewV1>,
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    pub(super) creation: Option<NativeProfileCreationConsentViewV1>,
}
impl Operation {
    fn kind(&self) -> ReplyKind {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() {
            return ReplyKind::Creation;
        }
        if self.abandonment.is_some() {
            ReplyKind::Abandonment
        } else {
            ReplyKind::Account
        }
    }
    fn request_domain(&self) -> &'static [u8] {
        match self.kind() {
            ReplyKind::Account => REQUEST,
            ReplyKind::Abandonment => ABANDONMENT_REQUEST,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            ReplyKind::Creation => CREATION_REQUEST,
        }
    }
    fn digest(&self, host: &Binding, configuration: &Configuration) -> Result<[u8; 32]> {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() && self.abandonment.is_some() {
            return Err(REFUSED);
        }
        let request = Request {
            scope: *self.scope,
            module: configuration.policy.0,
            helper: configuration.policy.1,
            username: self.account.to_string(),
        };
        if self.sequence == 0
            || !host.valid()
            || !request.valid()
            || !configuration.valid()
            || configuration.digest(host)? != host.digest
        {
            return Err(REFUSED);
        }
        let mut h = Sha256::new();
        h.update(self.request_domain());
        hash_binding(&mut h, host, true);
        h.update(self.sequence.to_be_bytes());
        h.update(request.digest(&self.binding));
        if let Some(description) = &self.abandonment {
            h.update(description.digest());
        }
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if let Some(description) = &self.creation {
            h.update(&*description.to_wire());
        }
        Ok(h.finalize().into())
    }
    pub(super) fn new(
        sequence: u64,
        binding: Binding,
        scope: [u8; 32],
        account: &str,
        host: &Binding,
        configuration: &Configuration,
    ) -> Result<Self> {
        Self::with_description(
            sequence,
            binding,
            scope,
            account,
            host,
            configuration,
            None,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            None,
        )
    }
    pub(super) fn new_abandonment(
        sequence: u64,
        binding: Binding,
        scope: [u8; 32],
        account: &str,
        host: &Binding,
        configuration: &Configuration,
        description: NativeAbandonmentConsentViewV1,
    ) -> Result<Self> {
        description.check()?;
        Self::with_description(
            sequence,
            binding,
            scope,
            account,
            host,
            configuration,
            Some(description),
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            None,
        )
    }
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    pub(super) fn new_creation(
        sequence: u64,
        binding: Binding,
        scope: [u8; 32],
        account: &str,
        host: &Binding,
        configuration: &Configuration,
        description: NativeProfileCreationConsentViewV1,
    ) -> Result<Self> {
        Self::with_description(
            sequence,
            binding,
            scope,
            account,
            host,
            configuration,
            None,
            Some(description),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn with_description(
        sequence: u64,
        mut binding: Binding,
        scope: [u8; 32],
        account: &str,
        host: &Binding,
        configuration: &Configuration,
        abandonment: Option<NativeAbandonmentConsentViewV1>,
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")] creation: Option<
            NativeProfileCreationConsentViewV1,
        >,
    ) -> Result<Self> {
        if account.len() > 64 {
            return Err(REFUSED);
        }
        checked(getrandom::fill(&mut binding.attempt))?;
        checked(getrandom::fill(&mut binding.challenge))?;
        let mut value = Self {
            sequence,
            binding,
            scope: Zeroizing::new(scope),
            account: Zeroizing::new(account.to_owned()),
            abandonment,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            creation,
        };
        value.binding.digest = value.digest(host, configuration)?;
        if !value.binding.valid() {
            return Err(REFUSED);
        }
        Ok(value)
    }
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if self.creation.is_some() && self.abandonment.is_some() {
            return Err(REFUSED);
        }
        if !self.binding.valid() || self.sequence == 0 || self.account.len() > 64 {
            return Err(REFUSED);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_APPLICATION));
        bytes.extend_from_slice(self.request_domain());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        encode_binding(&mut bytes, &self.binding);
        bytes.extend_from_slice(self.scope.as_ref());
        bytes.push(checked(u8::try_from(self.account.len()))?);
        bytes.extend_from_slice(self.account.as_bytes());
        if let Some(description) = &self.abandonment {
            description.encode_into(&mut bytes)?;
        }
        #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
        if let Some(description) = &self.creation {
            bytes.extend_from_slice(&description.to_wire());
        }
        if bytes.len() > MAX_APPLICATION {
            return Err(REFUSED);
        }
        Ok(bytes)
    }
    pub(super) fn parse(
        bytes: &[u8],
        next: u64,
        host: &Binding,
        configuration: &Configuration,
    ) -> Result<Self> {
        if bytes.len() > MAX_APPLICATION {
            return Err(REFUSED);
        }
        let (mut rest, kind) = if let Some(rest) = bytes.strip_prefix(ABANDONMENT_REQUEST) {
            (rest, ReplyKind::Abandonment)
        } else {
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            if let Some(rest) = bytes.strip_prefix(CREATION_REQUEST) {
                (rest, ReplyKind::Creation)
            } else {
                (
                    bytes.strip_prefix(REQUEST).ok_or(REFUSED)?,
                    ReplyKind::Account,
                )
            }
            #[cfg(not(feature = "native-linux-profile-creation-ceremony-evidence"))]
            {
                (
                    bytes.strip_prefix(REQUEST).ok_or(REFUSED)?,
                    ReplyKind::Account,
                )
            }
        };
        let sequence = u64::from_be_bytes(array(&mut rest)?);
        let binding = parse_binding(&mut rest)?;
        let scope = array(&mut rest)?;
        let length = usize::from(take(&mut rest, 1)?[0]);
        if length > 64 {
            return Err(REFUSED);
        }
        let account = checked(std::str::from_utf8(take(&mut rest, length)?))?.to_owned();
        let abandonment = if kind == ReplyKind::Abandonment {
            Some(NativeAbandonmentConsentViewV1::parse(take(
                &mut rest,
                DESCRIPTION_BYTES,
            )?)?)
        } else {
            None
        };
        let value = Self {
            sequence,
            binding,
            scope: Zeroizing::new(scope),
            account: Zeroizing::new(account),
            abandonment,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            creation: if kind == ReplyKind::Creation {
                Some(checked(NativeProfileCreationConsentViewV1::from_wire(
                    take(&mut rest, NativeProfileCreationConsentViewV1::WIRE_BYTES)?,
                ))?)
            } else {
                None
            },
        };
        if !rest.is_empty()
            || sequence != next
            || value.digest(host, configuration)? != binding.digest
        {
            return Err(REFUSED);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Control {
    Configure,
    Ready(u64),
    Cancel(u64, [u8; 32]),
    Acknowledge(u64, [u8; 32]),
    Stop,
}
impl Control {
    pub(super) fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(CONTROL.len() + 41);
        out.extend_from_slice(CONTROL);
        match self {
            Self::Configure => out.push(1),
            Self::Ready(n) => {
                out.push(2);
                out.extend_from_slice(&n.to_be_bytes());
            }
            Self::Cancel(n, digest) | Self::Acknowledge(n, digest) => {
                out.push(if matches!(self, Self::Cancel(..)) {
                    3
                } else {
                    4
                });
                out.extend_from_slice(&n.to_be_bytes());
                out.extend_from_slice(&digest);
            }
            Self::Stop => out.push(5),
        }
        out
    }
    pub(super) fn parse(bytes: &[u8]) -> Result<Self> {
        let mut rest = bytes.strip_prefix(CONTROL).ok_or(REFUSED)?;
        let value = match take(&mut rest, 1)?[0] {
            1 => Self::Configure,
            2 => Self::Ready(u64::from_be_bytes(array(&mut rest)?)),
            kind @ (3 | 4) => {
                let n = u64::from_be_bytes(array(&mut rest)?);
                let digest = array(&mut rest)?;
                if n == 0 || digest == [0; 32] {
                    return Err(REFUSED);
                }
                if kind == 3 {
                    Self::Cancel(n, digest)
                } else {
                    Self::Acknowledge(n, digest)
                }
            }
            5 => Self::Stop,
            _ => return Err(REFUSED),
        };
        if !rest.is_empty() {
            return Err(REFUSED);
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ReplyKind {
    Account,
    Abandonment,
    #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
    Creation,
}

#[derive(Clone, Copy)]
pub(super) struct Reply {
    pub(super) kind: ReplyKind,
    pub(super) sequence: u64,
    pub(super) digest: [u8; 32],
    // Zero is refusal. A nonzero end is extracted from the actual prompt check.
    pub(super) end: u64,
}
impl Reply {
    pub(super) fn for_operation(operation: &Operation, end: u64) -> Self {
        Self {
            kind: operation.kind(),
            sequence: operation.sequence,
            digest: operation.binding.digest,
            end,
        }
    }
    pub(super) fn encode(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REPLY.len() + 48);
        out.extend_from_slice(match self.kind {
            ReplyKind::Account => REPLY,
            ReplyKind::Abandonment => ABANDONMENT_REPLY,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            ReplyKind::Creation => CREATION_REPLY,
        });
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.end.to_be_bytes());
        out
    }
    pub(super) fn parse(bytes: &[u8], operation: &Operation) -> Result<Self> {
        let kind = operation.kind();
        let prefix = match kind {
            ReplyKind::Account => REPLY,
            ReplyKind::Abandonment => ABANDONMENT_REPLY,
            #[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
            ReplyKind::Creation => CREATION_REPLY,
        };
        let mut rest = bytes.strip_prefix(prefix).ok_or(REFUSED)?;
        let value = Self {
            kind,
            sequence: u64::from_be_bytes(array(&mut rest)?),
            digest: array(&mut rest)?,
            end: u64::from_be_bytes(array(&mut rest)?),
        };
        if !rest.is_empty()
            || value.sequence != operation.sequence
            || value.digest != operation.binding.digest
            || value.end > operation.binding.deadline
            || (value.end != 0 && value.end <= operation.binding.start)
        {
            return Err(REFUSED);
        }
        Ok(value)
    }
}
