//! Owned native catalogue projection. No issued references or output authority.
use super::{
    ClientConversationListCursorV1, ClientConversationListV1, ClientConversationV1,
    MAX_CLIENT_CONVERSATION_ITEMS_V1,
};
use crate::EndpointError;
use std::fmt;
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{ConversationEntriesV1, ConversationEntryV1, UntrustedViewV1},
};
use zeroize::Zeroizing;

/// Bounded catalogue data with its exact native descriptor order, not permission.
///
/// Owns the original descriptor vector without copying or re-resolving identities.
/// A future resource table must bind each issued name to the corresponding actual
/// descriptor and the returned native cursor. A persisted pin is not fresh human
/// verification, network reachability or proof that any messages are stored.
///
/// No live custody, request, attachment, source, desktop or output check occurs
/// here. Lock does not revoke already-returned data or erase caller/OS copies.
/// The enclosing owner must charge retained allocations and the complete encoded
/// response, check its actual authorization on every use and clear GUI copies.
/// Ordinary launchers do not use this conversion or enable discovery output.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientConversationViewV1;
/// let forged = ClientConversationViewV1 { conversations: vec![], has_more: false };
/// ```
pub struct ClientConversationViewV1 {
    conversations: Vec<ClientConversationV1>,
    has_more: bool,
}

impl ClientConversationViewV1 {
    /// Consume an intact native page and move its continuation once beside it.
    ///
    /// Rechecks bounded shape, original local root/device, deterministic DM
    /// identities, commitment order and continuation snapshot. This is not a
    /// new native read, fresh authentication, reference issuer or output permit.
    /// # Errors
    /// A previously extracted cursor (including EOF), inconsistent native page
    /// provenance, invalid order or size. No partial view or cursor is returned.
    pub fn from_page(
        page: ClientConversationListV1,
    ) -> Result<(Self, Option<ClientConversationListCursorV1>), EndpointError> {
        let (conversations, next) = page.into_client_parts()?;
        Ok((
            Self {
                conversations,
                has_more: next.is_some(),
            },
            next,
        ))
    }

    /// Actual ordered descriptors to bind to separately issued conversation refs.
    /// Their presence is not live custody or authorization to read/display/send.
    #[must_use]
    pub fn conversations(&self) -> &[ClientConversationV1] {
        &self.conversations
    }

    /// Bounded number of descriptors in this page.
    #[must_use]
    pub fn len(&self) -> usize {
        self.conversations.len()
    }

    /// Whether this native page returned no persisted contacts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.conversations.is_empty()
    }

    /// Borrow literal peer identities and caller-supplied UNTRUSTED names.
    ///
    /// Names must correspond one-for-one, in order, to `conversations()`. Shape
    /// validation does NOT establish that correspondence, issuance, publication
    /// or current ownership; the enclosing core resource table must do so. This
    /// method deliberately does not resolve a name, authorize I/O or publish it.
    /// The cursor name must represent the cursor returned by `from_page`, not
    /// another scan or an invented continuation. Full envelope size and retained
    /// memory accounting remain the enclosing owner's responsibility.
    /// # Errors
    /// Wrong reference count/kinds, duplicate names, cursor alias or inconsistent
    /// cursor presence, invalid view shape or scratch allocation failure. The
    /// callback is never invoked for rejected input; no data is truncated.
    pub fn with_view<R>(
        &self,
        conversations: &[UntrustedReferenceV1<'_>],
        cursor: Option<UntrustedReferenceV1<'_>>,
        use_view: impl FnOnce(UntrustedViewV1<'_>) -> R,
    ) -> Result<R, EndpointError> {
        if conversations.len() != self.conversations.len()
            || cursor.is_some() != self.has_more
            || cursor.as_ref().is_some_and(|cursor| {
                cursor.kind() != ReferenceKindV1::Cursor
                    || conversations
                        .iter()
                        .any(|conversation| conversation.opaque() == cursor.opaque())
            })
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        // Fixed-size stack scratch; no root/device/DM ID is encoded. Peer roots
        // are public identities but this association remains private view data.
        let peers = Zeroizing::new(
            std::array::from_fn::<_, MAX_CLIENT_CONVERSATION_ITEMS_V1, _>(|index| {
                self.conversations
                    .get(index)
                    .map_or([0; 32], |value| value.peer_identity().to_bytes())
            }),
        );
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(conversations.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?;
        for (index, conversation) in conversations.iter().enumerate() {
            entries.push(ConversationEntryV1 {
                conversation: UntrustedReferenceV1::new(conversation.kind(), conversation.opaque())
                    .map_err(|_| EndpointError::AuthorizationRejected)?,
                ordinal: u8::try_from(index + 1).map_err(|_| EndpointError::EnvelopeBounds)?,
                peer_identity: &peers[index],
            });
        }
        let entries = ConversationEntriesV1::new(&entries)
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        Ok(use_view(UntrustedViewV1::ConversationList {
            entries,
            cursor,
        }))
    }
}

impl fmt::Debug for ClientConversationViewV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientConversationViewV1([redacted])")
    }
}
