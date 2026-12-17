//! Fixed canonical records, no negotiation, user-supplied labels or confirmation grant.
use super::{REFUSED, Result, checked};
use crate::integration_evidence::{
    ClientContactComparisonV1, MAX_CONTACT_INVITE_BYTES_V1, cbor::Decoder,
    decode_canonical_contact_invite_v1, encode_bytes, encode_head, encode_unsigned,
};
use sha2::{Digest, Sha256};
use std::fmt;
use wobbegong_secure_identity::{IdentityRoot, InviteDirectionV1};
use zeroize::Zeroizing;

const CONFIGURE: &[u8] = b"org.wobbegong.contact-prompt.configure.v1";
const CONTEXT: &[u8] = b"org.wobbegong.contact-prompt.context.v1";
const CONTROL: &[u8] = b"org.wobbegong.contact-prompt.control.v1";
pub(super) const BOOTSTRAP: &[u8] = b"org.wobbegong.contact-prompt.bootstrap.v1";
pub(super) const CONFIGURE_LIMIT: usize = 384;
pub(super) const READY: u64 = 1;
pub(super) const MATCHED: u64 = 2;
pub(super) const RETIRE: u64 = 3;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Binding {
    pub(super) attempt: [u8; 16],
    pub(super) challenge: [u8; 32],
    pub(super) digest: [u8; 32],
    pub(super) start: u64,
    pub(super) deadline: u64,
    pub(super) time_namespace: (u64, u64),
}
impl Binding {
    pub(super) fn valid(&self) -> bool {
        self.attempt != [0; 16]
            && self.challenge != [0; 32]
            && self.digest != [0; 32]
            && self.deadline > self.start
            && self.deadline - self.start <= super::clock::CEREMONY
            && self.time_namespace.1 != 0
    }
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        encode_head(4, 7, out);
        for bytes in [&self.attempt[..], &self.challenge, &self.digest] {
            encode_bytes(bytes, out);
        }
        for n in [
            self.start,
            self.deadline,
            self.time_namespace.0,
            self.time_namespace.1,
        ] {
            encode_unsigned(n, out);
        }
    }
    pub(super) fn parse(d: &mut Decoder<'_>) -> Result<Self> {
        if checked(d.head(4))? != 7 {
            return Err(REFUSED);
        }
        let value = Self {
            attempt: checked(d.fixed_bytes())?,
            challenge: checked(d.fixed_bytes())?,
            digest: checked(d.fixed_bytes())?,
            start: checked(d.head(0))?,
            deadline: checked(d.head(0))?,
            time_namespace: (checked(d.head(0))?, checked(d.head(0))?),
        };
        value.valid().then_some(value).ok_or(REFUSED)
    }
}

#[derive(Eq, PartialEq)]
pub(super) struct Configuration {
    scope: [u8; 32],
    local: [u8; 32],
    root: [u8; 32],
    code: [u8; 32],
    invite: [u8; 32],
    history: [u8; 32],
    previous: Option<[u8; 32]>,
    direction: u8,
}
impl Configuration {
    pub(super) fn from_comparison(
        comparison: &ClientContactComparisonV1,
        scope: [u8; 32],
        direction: InviteDirectionV1,
    ) -> Result<Self> {
        let candidate = comparison.candidate();
        let invite = checked(decode_canonical_contact_invite_v1(
            candidate.invite_bytes(),
            MAX_CONTACT_INVITE_BYTES_V1,
        ))?
        .to_invite();
        if invite.direction() != direction {
            return Err(REFUSED);
        }
        let value = Self {
            scope,
            local: comparison.local_identity().to_bytes(),
            root: candidate.identity_root().to_bytes(),
            code: candidate.safety_code().to_bytes(),
            invite: Sha256::digest(candidate.invite_bytes()).into(),
            history: Sha256::digest(candidate.history().as_bytes()).into(),
            previous: comparison
                .previous_history()
                .map(|h| Sha256::digest(h.as_bytes()).into()),
            direction: direction.wire_value(),
        };
        value.valid()?.then_some(value).ok_or(REFUSED)
    }
    fn valid(&self) -> Result<bool> {
        let root = checked(IdentityRoot::from_bytes(self.root))?;
        let local = checked(IdentityRoot::from_bytes(self.local))?;
        Ok(root != local
            && root.safety_code().to_bytes() == self.code
            && self.scope != [0; 32]
            && self.invite != [0; 32]
            && self.history != [0; 32]
            && self.previous != Some([0; 32])
            && InviteDirectionV1::from_wire(self.direction).is_ok())
    }
    pub(super) fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        if !self.valid()? {
            return Err(REFUSED);
        }
        let mut out = Zeroizing::new(Vec::with_capacity(CONFIGURE_LIMIT));
        encode_head(4, 9, &mut out);
        for bytes in [
            CONFIGURE,
            &self.scope,
            &self.local,
            &self.root,
            &self.code,
            &self.invite,
            &self.history,
        ] {
            encode_bytes(bytes, &mut out);
        }
        encode_bytes(self.previous.as_ref().map_or(&[][..], |v| &v[..]), &mut out);
        encode_unsigned(u64::from(self.direction), &mut out);
        if out.len() > CONFIGURE_LIMIT {
            return Err(REFUSED);
        }
        Ok(out)
    }
    pub(super) fn digest(&self, binding: &Binding) -> Result<[u8; 32]> {
        let mut h = Sha256::new();
        h.update(CONTEXT);
        h.update(binding.attempt);
        h.update(binding.challenge);
        for n in [
            binding.start,
            binding.deadline,
            binding.time_namespace.0,
            binding.time_namespace.1,
        ] {
            h.update(n.to_be_bytes());
        }
        h.update(&*self.encode()?);
        Ok(h.finalize().into())
    }
    pub(super) fn parse(bytes: &[u8], binding: &Binding) -> Result<Self> {
        if bytes.len() > CONFIGURE_LIMIT || !binding.valid() {
            return Err(REFUSED);
        }
        let mut d = Decoder::new(bytes);
        if checked(d.head(4))? != 9 || checked(d.bounded_bytes(CONFIGURE.len()))? != CONFIGURE {
            return Err(REFUSED);
        }
        let mut value = Self {
            scope: checked(d.fixed_bytes())?,
            local: checked(d.fixed_bytes())?,
            root: checked(d.fixed_bytes())?,
            code: checked(d.fixed_bytes())?,
            invite: checked(d.fixed_bytes())?,
            history: checked(d.fixed_bytes())?,
            previous: None,
            direction: 0,
        };
        let previous = checked(d.bounded_bytes(32))?;
        if !previous.is_empty() {
            value.previous = Some(checked(previous.try_into())?);
        }
        value.direction = checked(u8::try_from(checked(d.head(0))?))?;
        checked(d.finish())?;
        if !value.valid()? || value.digest(binding)? != binding.digest {
            return Err(REFUSED);
        }
        Ok(value)
    }
    pub(super) fn view(&self) -> NativeContactPromptViewV1 {
        NativeContactPromptViewV1 {
            code: self.code,
            updating: self.previous.is_some(),
        }
    }
}

/// Literal full safety code from this prompt's bound encrypted configuration.
/// This display value does not verify a contact or authorize a native operation.
pub struct NativeContactPromptViewV1 {
    code: [u8; 32],
    updating: bool,
}
impl NativeContactPromptViewV1 {
    /// All 256 bits must be displayed and compared through a separately trusted channel.
    #[must_use]
    pub const fn safety_code(&self) -> &[u8; 32] {
        &self.code
    }
    /// Whether the immutable comparison included a prior pinned history.
    #[must_use]
    pub const fn is_history_update(&self) -> bool {
        self.updating
    }
}
impl fmt::Debug for NativeContactPromptViewV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeContactPromptViewV1([redacted])")
    }
}

pub(super) fn control(kind: u64, binding: &Binding) -> Result<Zeroizing<Vec<u8>>> {
    if !matches!(kind, READY | MATCHED | RETIRE) || !binding.valid() {
        return Err(REFUSED);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(160));
    encode_head(4, 5, &mut out);
    encode_bytes(CONTROL, &mut out);
    encode_unsigned(kind, &mut out);
    encode_bytes(&binding.attempt, &mut out);
    encode_bytes(&binding.challenge, &mut out);
    encode_bytes(&binding.digest, &mut out);
    Ok(out)
}
pub(super) fn check_control(bytes: &[u8], kind: u64, binding: &Binding) -> Result<()> {
    // Equality against a freshly encoded, fixed canonical form excludes alternate
    // encodings, extensions, reflection and every different original context.
    (bytes == control(kind, binding)?.as_slice())
        .then_some(())
        .ok_or(REFUSED)
}

#[cfg(test)]
#[path = "protocol_tests.rs"]
mod tests;
