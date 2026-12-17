//! Minimal literal view data from a typed native snapshot, never publication authority.
use super::{ClientConversationV1, MessagePageCursorV1, MessagePageV1};
use crate::EndpointError;
use std::fmt;
use wobbegong_secure_client_contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{AuthorV1, MessageItemV1, MessageItemsV1, UntrustedViewV1},
};
use zeroize::Zeroizing;

struct Text {
    author: AuthorV1,
    body: Zeroizing<String>,
}

/// Minimal client-view evidence, NOT a GUI reference or private-output permit.
///
/// Conversion consumes an intact typed native page and its exact conversation
/// descriptor, then moves (does not copy) the zeroizing text owners. Retains only
/// local/peer labels and literal bodies, not event/device/root/storage IDs,
/// retention buckets, signatures or deletion capabilities. Order is still opaque
/// handle order, not chronology; ordinals are page-local display labels.
///
/// No I/O, scope/reference issuance, authentication or live lifecycle check occurs.
/// An admitted core must separately bind supplied names to this conversation and
/// returned cursor, charge retained buffers, and fence every publication and GUI
/// use. Lock does not revoke already-returned data or clear caller/GTK/OS copies.
/// This API does not change the normal launcher or enable any client command.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientMessageViewV1;
/// let forged = ClientMessageViewV1 { messages: vec![], has_more: false };
/// ```
pub struct ClientMessageViewV1 {
    messages: Vec<Text>,
    has_more: bool,
}

impl ClientMessageViewV1 {
    /// Consume one complete typed page and separate its native continuation.
    /// No authority is transferred: the caller must still issue and scope actual
    /// conversation/cursor references. A new device needs its own descriptor.
    /// # Errors
    /// Raw-ID page, wrong local device/root/peer/conversation, moved continuation,
    /// invalid page bounds or allocation failure. Refused bodies clear on drop.
    pub fn from_page(
        context: &ClientConversationV1,
        page: MessagePageV1,
    ) -> Result<(Self, Option<MessagePageCursorV1>), EndpointError> {
        let (items, next) = page.into_client_parts(context)?;
        let mut messages = Vec::new();
        messages
            .try_reserve_exact(items.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?;
        for item in items {
            let (identity, body) = item.into_client_text();
            let author = if identity == context.local_identity() {
                AuthorV1::SelfAuthored
            } else if identity == context.peer_identity() {
                AuthorV1::Peer
            } else {
                return Err(EndpointError::AuthorizationRejected);
            };
            messages.push(Text { author, body });
        }
        Ok((
            Self {
                messages,
                has_more: next.is_some(),
            },
            next,
        ))
    }

    /// Bounded count of literal messages; an empty page can still need a cursor.
    #[must_use]
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Whether this particular scan returned no live messages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// Borrow the existing `MessagePage` syntax without copying bodies or doing I/O.
    ///
    /// References are UNTRUSTED syntax here. Kind/presence/distinctness checks are
    /// not issuance, current ownership, target binding or output authorization.
    /// The core must bind the cursor returned by `from_page` before calling this;
    /// it may not invent a replacement, drop pagination or treat empty as EOF.
    /// The caller must also validate/charge the complete response envelope and
    /// clear all its copies on invalidation. No owned-event ref is fabricated.
    /// # Errors
    /// Wrong reference kinds, duplicate names, missing/invented cursor, invalid
    /// item shape or bounded scratch-allocation failure. Callback is not invoked.
    pub fn with_view<R>(
        &self,
        conversation: UntrustedReferenceV1<'_>,
        cursor: Option<UntrustedReferenceV1<'_>>,
        use_view: impl FnOnce(UntrustedViewV1<'_>) -> R,
    ) -> Result<R, EndpointError> {
        if conversation.kind() != ReferenceKindV1::Conversation
            || cursor.is_some() != self.has_more
            || cursor.as_ref().is_some_and(|value| {
                value.kind() != ReferenceKindV1::Cursor || value.opaque() == conversation.opaque()
            })
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        let mut items = Vec::new();
        items
            .try_reserve_exact(self.messages.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?;
        for (index, message) in self.messages.iter().enumerate() {
            items.push(MessageItemV1 {
                ordinal: u8::try_from(index + 1).map_err(|_| EndpointError::EnvelopeBounds)?,
                author: message.author,
                body: &message.body,
                owned_event: None,
            });
        }
        let items = MessageItemsV1::new(&items).map_err(|_| EndpointError::EnvelopeBounds)?;
        Ok(use_view(UntrustedViewV1::MessagePage {
            conversation,
            items,
            cursor,
        }))
    }
}

impl fmt::Debug for ClientMessageViewV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientMessageViewV1([redacted])")
    }
}
