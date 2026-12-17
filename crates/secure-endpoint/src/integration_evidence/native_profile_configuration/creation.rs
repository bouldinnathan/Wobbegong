//! Pending creation correlation; never a consent receipt or mutation permit.
use super::{
    Instant, LIMIT, LOST, NativeProfileConfigurationV1, ProfileSlotIntentV1, ProfileSlotV1, Result,
    timely,
};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
#[path = "creation_dispatch.rs"]
mod dispatch;
#[cfg(feature = "native-linux-profile-creation-ceremony-evidence")]
pub use dispatch::NativeProfileCreationAdmissionV1;

const DESCRIPTION: &[u8] = b"org.wobbegong.profile-create-consent-description.v1\0";

/// Fixed creation display data: a slot and an opaque original-request reference.
/// Parsing or matching this description never proves consent, account checking
/// or native authority. Consume it only inside an independently admitted,
/// purpose-bound encrypted ceremony with its original live owner checks.
/// No caller-supplied label, path or configuration bytes enter the display data.
#[derive(Clone, Eq, PartialEq)]
pub struct NativeProfileCreationConsentViewV1 {
    slot: ProfileSlotV1,
    context: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for NativeProfileCreationConsentViewV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileCreationConsentViewV1([REDACTED])")
    }
}

impl NativeProfileCreationConsentViewV1 {
    pub(crate) const WIRE_BYTES: usize = DESCRIPTION.len() + 33;
    /// The exact profile slot requested for creation, not an existing identity.
    #[must_use]
    pub const fn slot(&self) -> ProfileSlotV1 {
        self.slot
    }

    /// Opaque request correlation data. Do not log or advertise it.
    #[must_use]
    pub fn operation_reference(&self) -> &[u8; 32] {
        &self.context
    }

    /// Canonical, fixed-size creation-purpose data for the encrypted ceremony.
    #[must_use]
    pub fn to_wire(&self) -> Zeroizing<Vec<u8>> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(Self::WIRE_BYTES));
        bytes.extend_from_slice(DESCRIPTION);
        bytes.push(self.slot.ordinal());
        bytes.extend_from_slice(&*self.context);
        bytes
    }

    /// Decode untrusted display data, never a receipt or an authorization.
    /// # Errors
    /// Wrong purpose, noncanonical length, invalid slot or empty context refuses.
    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != Self::WIRE_BYTES {
            return Err(LOST);
        }
        let bytes = bytes.strip_prefix(DESCRIPTION).ok_or(LOST)?;
        let slot = match bytes[0] {
            1 => ProfileSlotV1::One,
            2 => ProfileSlotV1::Two,
            3 => ProfileSlotV1::Three,
            4 => ProfileSlotV1::Four,
            _ => return Err(LOST),
        };
        let context: [u8; 32] = bytes[1..].try_into().map_err(|_| LOST)?;
        if context == [0; 32] {
            return Err(LOST);
        }
        Ok(Self {
            slot,
            context: Zeroizing::new(context),
        })
    }
}

fn commitment(document: &[u8], slot: ProfileSlotV1, nonce: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"org.wobbegong.profile-create-intent.v1\0");
    hash.update(nonce);
    hash.update([slot.ordinal()]);
    hash.update((document.len() as u64).to_be_bytes());
    hash.update(document);
    hash.finalize().into()
}

/// Non-cloneable owner of one explicit new-profile request, before any custody
/// access. Retains the exact configuration lock and registry; cancellation or
/// failed revalidation permanently releases this intent's owner.
///
/// Its commitment is correlation data, not human consent or execution authority.
/// It must not be logged, advertised or substituted for a creation ceremony.
/// There is deliberately no commit operation or way to recover the configuration
/// owner through this API. Ordinary creation still requires a purpose-bound
/// trusted ceremony and fixed receipt-consuming dispatch.
pub struct NativeProfileCreationIntentV1 {
    owner: Option<NativeProfileConfigurationV1>,
    slot: ProfileSlotV1,
    deadline: Instant,
    context: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for NativeProfileCreationIntentV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileCreationIntentV1([REDACTED])")
    }
}

impl NativeProfileConfigurationV1 {
    /// Pin one explicit `CreateNew` request without changing its configuration,
    /// creating a database, accessing custody or selecting/unlocking a profile.
    /// The original supplied deadline is capped at thirty seconds from this call.
    /// # Errors
    /// Expired deadline, wrong intent, selection, changed configuration/registry
    /// or unavailable OS entropy refuses. No fallback or authorization is minted.
    pub fn prepare_creation(
        mut self,
        slot: ProfileSlotV1,
        deadline: Instant,
    ) -> Result<NativeProfileCreationIntentV1> {
        let deadline = deadline.min(Instant::now() + LIMIT);
        timely(deadline)?;
        self.snapshot.check()?;
        self.check_attachment()?;
        if self.intents[usize::from(slot.ordinal()) - 1] != Some(ProfileSlotIntentV1::CreateNew) {
            return Err(LOST);
        }
        let mut nonce = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *nonce).map_err(|_| LOST)?;
        let context = Zeroizing::new(commitment(&self.snapshot.bytes, slot, &nonce));
        let mut pending = NativeProfileCreationIntentV1 {
            owner: Some(self),
            slot,
            deadline,
            context,
        };
        pending.check_current()?;
        Ok(pending)
    }
}

impl NativeProfileCreationIntentV1 {
    /// Revalidate the original owner and deadline; failure irreversibly cancels.
    /// # Errors
    /// Cancellation, expiry, changed configuration, selection or registry loss.
    pub fn check_current(&mut self) -> Result<()> {
        let result = (|| {
            timely(self.deadline)?;
            let owner = self.owner.as_mut().ok_or(LOST)?;
            owner.snapshot.check()?;
            owner.check_attachment()?;
            if owner.intents[usize::from(self.slot.ordinal()) - 1]
                != Some(ProfileSlotIntentV1::CreateNew)
            {
                return Err(LOST);
            }
            timely(self.deadline)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }

    /// Correlate a later purpose-bound ceremony with this exact pending request.
    /// This value confers no authority and must not be logged or advertised.
    /// # Errors
    /// Any failed original-owner or deadline check permanently cancels the intent.
    pub fn context_commitment(&mut self) -> Result<[u8; 32]> {
        self.check_current()?;
        Ok(*self.context)
    }

    /// Obtain fixed display data from this live request, without granting consent.
    /// # Errors
    /// Failed original-owner/deadline checks or empty correlation data refuse.
    pub fn consent_description(&mut self) -> Result<NativeProfileCreationConsentViewV1> {
        self.check_current()?;
        if *self.context == [0; 32] {
            self.cancel();
            return Err(LOST);
        }
        Ok(NativeProfileCreationConsentViewV1 {
            slot: self.slot,
            context: self.context.clone(),
        })
    }

    /// Irreversibly retire this pending request without creating or deleting data.
    pub fn cancel(&mut self) {
        self.owner.take();
        self.context.fill(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_description_roundtrips_without_exposing_configuration() {
        for slot in [
            ProfileSlotV1::One,
            ProfileSlotV1::Two,
            ProfileSlotV1::Three,
            ProfileSlotV1::Four,
        ] {
            let view = NativeProfileCreationConsentViewV1 {
                slot,
                context: Zeroizing::new([7; 32]),
            };
            let wire = view.to_wire();
            assert_eq!(wire.len(), DESCRIPTION.len() + 33);
            let decoded = NativeProfileCreationConsentViewV1::from_wire(&wire).unwrap();
            assert_eq!(decoded, view);
            assert_eq!(decoded.slot(), slot);
            assert_eq!(decoded.operation_reference(), &[7; 32]);
            assert_eq!(
                format!("{decoded:?}"),
                "NativeProfileCreationConsentViewV1([REDACTED])"
            );
        }
    }

    #[test]
    fn creation_description_refuses_noncanonical_and_wrong_purpose_data() {
        let view = NativeProfileCreationConsentViewV1 {
            slot: ProfileSlotV1::One,
            context: Zeroizing::new([7; 32]),
        };
        let wire = view.to_wire();
        for end in 0..wire.len() {
            assert!(NativeProfileCreationConsentViewV1::from_wire(&wire[..end]).is_err());
        }
        let mut extended = wire.clone();
        extended.push(0);
        assert!(NativeProfileCreationConsentViewV1::from_wire(&extended).is_err());
        for index in 0..DESCRIPTION.len() {
            let mut changed = wire.clone();
            changed[index] ^= 1;
            assert!(NativeProfileCreationConsentViewV1::from_wire(&changed).is_err());
        }
        for slot in [0, 5, 255] {
            let mut changed = wire.clone();
            changed[DESCRIPTION.len()] = slot;
            assert!(NativeProfileCreationConsentViewV1::from_wire(&changed).is_err());
        }
        let mut empty = wire.clone();
        empty[DESCRIPTION.len() + 1..].fill(0);
        assert!(NativeProfileCreationConsentViewV1::from_wire(&empty).is_err());
        assert!(NativeProfileCreationConsentViewV1::from_wire(&[7; 64]).is_err());
    }

    #[test]
    fn commitment_separates_configuration_slot_and_request_nonce() {
        let original = commitment(b"configuration-a", ProfileSlotV1::One, &[1; 32]);
        for changed in [
            commitment(b"configuration-b", ProfileSlotV1::One, &[1; 32]),
            commitment(b"configuration-a", ProfileSlotV1::Two, &[1; 32]),
            commitment(b"configuration-a", ProfileSlotV1::One, &[2; 32]),
        ] {
            assert_ne!(original, changed);
        }
    }
}
