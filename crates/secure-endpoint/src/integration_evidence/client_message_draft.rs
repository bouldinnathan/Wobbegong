//! Immutable compose data from authenticated native conversation state, not sending.
use super::{
    ClientConversationV1, EvidenceStorageKeys, client_conversation::Binding,
    recovery_delete::identity_commitment,
};
use crate::{EndpointError, MAX_TEXT_BODY_BYTES};
use std::fmt;
use wobbegong_secure_identity::{DeviceId, ManifestHash};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{RepositoryContractModel, StoreAnchor};
use zeroize::Zeroizing;

/// Bounded literal text for one previously resolved conversation. This request
/// owns one zeroizing copy; it cannot choose an author, route, clock or event ID.
/// Construction does not authenticate the descriptor or grant output rights.
/// A core adapter must charge this allocation before construction.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientMessageDraftRequestV1;
/// fn copy(r: &ClientMessageDraftRequestV1) -> ClientMessageDraftRequestV1 { r.clone() }
/// ```
pub struct ClientMessageDraftRequestV1 {
    binding: Binding,
    body: Zeroizing<String>,
}

impl ClientMessageDraftRequestV1 {
    /// Copy nonempty UTF-8 within the existing 8192-byte DM limit. No markup
    /// interpretation, normalization or truncation occurs, including for NUL.
    /// # Errors
    /// Empty/oversized text or bounded allocation failure; no copy on refusal.
    pub fn new(context: &ClientConversationV1, body: &str) -> Result<Self, EndpointError> {
        if body.is_empty() || body.len() > MAX_TEXT_BODY_BYTES {
            return Err(EndpointError::TextBounds);
        }
        let mut retained = Zeroizing::new(String::new());
        retained
            .try_reserve_exact(body.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?;
        retained.push_str(body);
        Ok(Self {
            binding: context.binding,
            body: retained,
        })
    }
}

/// Authenticated immutable compose snapshot, never a send/output permit.
/// The original text allocation moves into this result without another copy.
/// Manifest commitments freeze the compose context, not network freshness.
/// Sending still needs fresh custody, history/recipient/route validation, core
/// admission and explicit intent. No persistent event or ratchet is created.
/// Dropping clears this text owner; caller, GUI and OS copies have other lifetimes.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientMessageDraftV1;
/// fn copy(d: &ClientMessageDraftV1) -> ClientMessageDraftV1 { d.clone() }
/// ```
pub struct ClientMessageDraftV1 {
    conversation: ClientConversationV1,
    body: Zeroizing<String>,
    author_generation: u64,
    author_manifest: ManifestHash,
    peer_manifest: ManifestHash,
}

impl ClientMessageDraftV1 {
    /// Literal immutable UTF-8, without permission to display it.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Exact authenticated local device/account/peer binding used to compose.
    #[must_use]
    pub const fn conversation(&self) -> &ClientConversationV1 {
        &self.conversation
    }

    /// Current author generation at preparation; not permission to send later.
    #[must_use]
    pub const fn author_manifest_generation(&self) -> u64 {
        self.author_generation
    }

    /// Exact authenticated author manifest at preparation.
    #[must_use]
    pub const fn author_manifest_hash(&self) -> ManifestHash {
        self.author_manifest
    }

    /// Exact authenticated persisted peer manifest at preparation.
    #[must_use]
    pub const fn peer_manifest_hash(&self) -> ManifestHash {
        self.peer_manifest
    }

    /// Borrow existing preview syntax without copying the body. Names remain
    /// untrusted: core must bind them to this exact draft/conversation and fence
    /// publication separately. No live custody check or reference issuance.
    /// Callback copies cannot be retracted. A draft cannot be serialized as an
    /// authority-bearing object through this data-only projection.
    /// # Errors
    /// Wrong reference kinds or aliasing names; callback is not invoked.
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    pub fn with_view<R>(
        &self,
        draft: wobbegong_secure_client_contract::command::UntrustedReferenceV1<'_>,
        conversation: wobbegong_secure_client_contract::command::UntrustedReferenceV1<'_>,
        use_view: impl for<'a> FnOnce(
            wobbegong_secure_client_contract::response::UntrustedViewV1<'a>,
        ) -> R,
    ) -> Result<R, EndpointError> {
        use wobbegong_secure_client_contract::{
            command::ReferenceKindV1, response::UntrustedViewV1,
        };
        if draft.kind() != ReferenceKindV1::Draft
            || conversation.kind() != ReferenceKindV1::Conversation
            || draft.opaque() == conversation.opaque()
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(use_view(UntrustedViewV1::DraftPreview {
            draft,
            conversation,
            body: &self.body,
        }))
    }
}

pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: ClientMessageDraftRequestV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ClientMessageDraftV1, EndpointError> {
    request.binding.check(model, expected, own, device, keys)?;
    let author = own.current_manifest().manifest();
    if author
        .device(device)
        .is_none_or(wobbegong_secure_identity::DeviceRecord::is_revoked)
    {
        return Err(EndpointError::AuthorizationRejected);
    }
    // Binding::check has authenticated the entire pin and its metadata at this
    // exact immutable model/anchor. Do not reopen it or create VerifiedContact.
    let pin = model
        .pinned_contact_history(identity_commitment(request.binding.peer)?)
        .ok_or(EndpointError::AuthorizationRejected)?;
    Ok(ClientMessageDraftV1 {
        conversation: ClientConversationV1 {
            binding: request.binding,
        },
        body: request.body,
        author_generation: author.generation(),
        author_manifest: author.manifest_hash(),
        peer_manifest: ManifestHash::from_bytes(pin.current_manifest_digest().as_bytes()),
    })
}

impl fmt::Debug for ClientMessageDraftRequestV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientMessageDraftRequestV1([redacted])")
    }
}
impl fmt::Debug for ClientMessageDraftV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientMessageDraftV1([redacted])")
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl ClientMessageDraftV1 {
    #[cfg(test)]
    pub(super) fn native_grow_backing_for_test(&mut self, capacity: usize) {
        assert!(capacity > self.body.len());
        let additional = capacity - self.body.len();
        self.body.reserve_exact(additional);
    }

    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        self.body
            .capacity()
            .checked_add(size_of::<Self>() + 64)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
