//! Immutable comparison inputs, never a verified contact or confirmation permit.
use super::{EndpointError, MAX_CONTACT_INVITE_BYTES_V1, decode_canonical_contact_invite_v1};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
use super::{EvidenceStorageKeys, device_bound_history::read_candidate_contact_history_v2};
use std::fmt;
#[cfg(feature = "native-linux-core-unlock-composition-evidence")]
#[path = "client_contact_backing.rs"]
pub(super) mod backing;
use wobbegong_secure_identity::{
    ExpiringContactInviteV1, IdentityRoot, InviteDirectionV1, SafetyCode,
};
use wobbegong_secure_identity_wire::device_bound::{
    CanonicalIdentityHistoryV2, DeviceBoundDecodeLimits, MAX_IDENTITY_HISTORY_BYTES_V2,
    decode_canonical_identity_history_v2,
};
#[cfg(any(test, feature = "native-linux-integration-evidence"))]
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};

/// Bounded canonical invite and complete checked history awaiting human comparison.
///
/// Signature validity is not out-of-band trust. No `VerifiedContact`, request
/// reference, profile binding, ingress permission or pin/send operation is issued.
/// These are public identity data; diagnostics remain redacted and discovery/log
/// publication is forbidden. A client must use separately admitted bounded ingress
/// and a charged, exact-owner intent before any GUI comparison/confirmation.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientContactCandidateV1;
/// fn duplicate(value: &ClientContactCandidateV1) -> ClientContactCandidateV1 { value.clone() }
/// ```
pub struct ClientContactCandidateV1 {
    invite: ExpiringContactInviteV1,
    invite_bytes: Vec<u8>,
    history: CanonicalIdentityHistoryV2,
    // Last: actual candidate allocations must die before their memory charge.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    data_charge: Option<wobbegong_secure_client_session::CoreContactComparisonDataChargeV1>,
}

impl ClientContactCandidateV1 {
    // The concrete retained prompt owner supplies the actual comparison and
    // clock checks. This private data conversion is not a human-observation API.
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    pub(crate) fn verify_at(
        &self,
        direction: InviteDirectionV1,
        bucket: u64,
    ) -> Result<wobbegong_secure_identity::VerifiedContact, EndpointError> {
        wobbegong_secure_identity::verify_expiring_contact_v1(
            self.identity_root(),
            self.safety_code(),
            &self.invite,
            direction,
            bucket,
        )
        .map_err(|_| EndpointError::AuthorizationRejected)
    }

    /// Validate exact canonical bytes and all signatures without comparing trust.
    ///
    /// Both complete input lengths are checked before either parser runs. The
    /// history retains its exact genesis and complete transition chain. There is
    /// no legacy history conversion, truncation, suffix-only acceptance or write.
    /// Direction and freshness are checked separately against core-selected values.
    /// # Errors
    /// Invalid/oversized/noncanonical frames, invalid signatures or different roots.
    pub fn from_canonical(invite: &[u8], history: &[u8]) -> Result<Self, EndpointError> {
        if invite.is_empty()
            || invite.len() > MAX_CONTACT_INVITE_BYTES_V1
            || history.is_empty()
            || history.len() > MAX_IDENTITY_HISTORY_BYTES_V2
        {
            return Err(EndpointError::EnvelopeBounds);
        }
        let parsed = decode_canonical_contact_invite_v1(invite, MAX_CONTACT_INVITE_BYTES_V1)
            .map_err(|_| EndpointError::AuthorizationRejected)?
            .to_invite();
        parsed
            .check_signature()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let history =
            decode_canonical_identity_history_v2(history, DeviceBoundDecodeLimits::default())
                .map_err(|_| EndpointError::AuthorizationRejected)?;
        if parsed.identity_root() != history.current_manifest().manifest().identity_root() {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            invite: parsed,
            invite_bytes: invite.to_vec(),
            history,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            data_charge: None,
        })
    }

    /// The candidate's signed root, still not an out-of-band verified contact.
    #[must_use]
    pub const fn identity_root(&self) -> IdentityRoot {
        self.invite.identity_root()
    }

    /// Full comparison value for display only; deriving it does not compare it.
    #[must_use]
    pub fn safety_code(&self) -> SafetyCode {
        self.identity_root().safety_code()
    }

    /// Exact original canonical invite bytes; no normalization or new signature.
    #[must_use]
    pub fn invite_bytes(&self) -> &[u8] {
        &self.invite_bytes
    }

    /// Complete checked public history, not freshness or local pin authority.
    #[must_use]
    pub const fn history(&self) -> &CanonicalIdentityHistoryV2 {
        &self.history
    }

    /// Check the intended direction and a caller's core-selected current bucket.
    ///
    /// This is a data check, not a trusted clock, lifetime renewal or comparison
    /// receipt. The confirmation owner must obtain fresh time and recheck the
    /// exact candidate under its original operation/intent deadlines.
    /// # Errors
    /// Wrong direction, zero current bucket, or expiry at/before the current bucket.
    pub fn check_context(
        &self,
        direction: InviteDirectionV1,
        current_bucket: u64,
    ) -> Result<(), EndpointError> {
        if self.invite.direction() != direction
            || current_bucket == 0
            || self.invite.expiry_bucket() <= current_bucket
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(())
    }
}

/// Native-custodied read of the candidate and exact current predecessor.
///
/// This immutable snapshot is not a retained native lease, a human comparison,
/// a `VerifiedContact` or an intent/commit permit. It may become stale after return.
/// Its future client owner must bind the same profile/attachment, original clocks,
/// complete candidate and exact predecessor to the actual comparison ceremony,
/// then recheck native custody and history/store CAS before any mutation.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientContactComparisonV1;
/// fn duplicate(value: &ClientContactComparisonV1) -> ClientContactComparisonV1 { value.clone() }
/// ```
pub struct ClientContactComparisonV1 {
    // The prior history must die before the charge retained by the candidate.
    current: CurrentContact,
    candidate: ClientContactCandidateV1,
}

impl ClientContactComparisonV1 {
    /// Local identity authenticated by the native read; not caller input.
    #[must_use]
    pub const fn local_identity(&self) -> IdentityRoot {
        self.current.local
    }

    /// Borrow the same immutable candidate that the native read checked.
    #[must_use]
    pub const fn candidate(&self) -> &ClientContactCandidateV1 {
        &self.candidate
    }

    /// Exact authenticated prior history, or genuine absence; never legacy fallback.
    #[must_use]
    pub const fn previous_history(&self) -> Option<&CanonicalIdentityHistoryV2> {
        self.current.previous.as_ref()
    }

    #[cfg(any(test, feature = "native-linux-integration-evidence"))]
    pub(super) fn from_current(
        candidate: ClientContactCandidateV1,
        current: CurrentContact,
    ) -> Self {
        Self { current, candidate }
    }
}

pub(super) struct CurrentContact {
    local: IdentityRoot,
    previous: Option<CanonicalIdentityHistoryV2>,
}

#[cfg(any(test, feature = "native-linux-integration-evidence"))]
pub(super) fn inspect(
    repository: &RepositoryContractModel,
    anchor: StoreAnchor,
    candidate: &ClientContactCandidateV1,
    direction: InviteDirectionV1,
    current_bucket: u64,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<CurrentContact, EndpointError> {
    candidate.check_context(direction, current_bucket)?;
    let (local, previous) =
        read_candidate_contact_history_v2(repository, anchor, candidate.identity_root(), keys)?;
    if previous.as_ref().is_some_and(|prior| {
        prior.genesis_manifest() != candidate.history.genesis_manifest()
            || candidate
                .history
                .transitions()
                .get(..prior.transitions().len())
                != Some(prior.transitions())
    }) {
        return Err(EndpointError::AuthorizationRollback);
    }
    Ok(CurrentContact { local, previous })
}

impl fmt::Debug for ClientContactCandidateV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientContactCandidateV1([redacted])")
    }
}
impl fmt::Debug for ClientContactComparisonV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientContactComparisonV1([redacted])")
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl CurrentContact {
    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let history = self
            .previous
            .as_ref()
            .map_or(0, |_| super::restored_roles::contact_history_bound());
        std::mem::size_of::<Self>()
            .checked_add(history)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
