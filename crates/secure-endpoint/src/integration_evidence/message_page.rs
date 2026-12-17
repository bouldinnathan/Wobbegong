//! Bounded private snapshot projection, not GUI admission or a chronological index.

use super::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, CanonicalDmTextV1, DmTextDecodeLimits, EvidenceStorageKeys,
    MAX_DM_TEXT_EVENT_BYTES_V1,
    client_conversation::{Binding, ClientConversationV1},
    decode_canonical_dm_text_v1,
    device_bound_history::open_pinned_history_record_v2,
    dm_text_authorization_statement, open_content_for_recovery_digest,
    owned_dm::historical_manifest,
    recovery_delete::{
        OpenedRegisteredCatalog, identity_commitment, open_registered_catalog_record,
    },
    sealed_value_nonce,
};
use crate::{ConversationId, DmTextEventV1, EndpointError, EventId};
use std::fmt;
use wobbegong_secure_identity::{DeviceId, IdentityRoot, verify_device_authorization};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryContractModel, StoreAnchor};

/// Maximum private messages in a single native evidence result.
pub const MAX_MESSAGE_PAGE_ITEMS_V1: usize = 64;
/// Sum of canonical message bytes plus eight bytes per local retention bucket.
/// This is not the size of a future GUI/wire encoding; that needs its own bound.
pub const MAX_MESSAGE_PAGE_BYTES_V1: usize = 48 * 1024;
/// Maximum catalogue entries inspected per call, including other conversations.
pub const MAX_MESSAGE_PAGE_SCAN_V1: usize = 128;
const SEALED_OVERHEAD: usize = 1 + AEAD_NONCE_BYTES + AEAD_TAG_BYTES;

/// In-process continuation of one exact store snapshot, device and conversation.
/// No public constructor, serialization, raw handle getter or authorization role.
/// A changed anchor refuses continuation: explicitly start a new page instead.
pub struct MessagePageCursorV1 {
    anchor: StoreAnchor,
    identity: IdentityRoot,
    device: DeviceId,
    conversation: ConversationId,
    binding: Option<Binding>,
    after: OpaqueStateHandle,
}

/// Trusted-core query context, not permission to view a conversation.
/// No path, wrapping key, plaintext callback or freely encoded cursor is accepted.
/// A future client adapter must resolve issued conversation refs and output
/// admission independently; passing a conversation ID is not that resolution.
pub struct MessagePageRequestV1 {
    conversation: ConversationId,
    binding: Option<Binding>,
    limit: usize,
    cursor: Option<MessagePageCursorV1>,
}

impl MessagePageRequestV1 {
    /// Sets a positive count no larger than 64 and an optional native cursor.
    ///
    /// # Errors
    /// Refuses zero/excessive counts and a cursor for a different conversation.
    /// The native reader additionally rechecks store/device/snapshot binding.
    pub fn new(
        conversation: ConversationId,
        limit: usize,
        cursor: Option<MessagePageCursorV1>,
    ) -> Result<Self, EndpointError> {
        Self::with_binding(conversation, None, limit, cursor)
    }

    /// Constrains a native page to the resolved local device and verified peer.
    /// The reader reauthenticates the pin even for an empty page. This is NOT
    /// a GUI reference or private-output permit; lock still requires re-unlock.
    ///
    /// # Errors
    /// Refuses invalid counts or a cursor from another binding, including a
    /// raw-ID query. Changed storage/device state is checked by the native read.
    pub fn for_conversation(
        conversation: &ClientConversationV1,
        limit: usize,
        cursor: Option<MessagePageCursorV1>,
    ) -> Result<Self, EndpointError> {
        Self::with_binding(
            conversation.conversation_id(),
            Some(conversation.binding),
            limit,
            cursor,
        )
    }

    fn with_binding(
        conversation: ConversationId,
        binding: Option<Binding>,
        limit: usize,
        cursor: Option<MessagePageCursorV1>,
    ) -> Result<Self, EndpointError> {
        if !(1..=MAX_MESSAGE_PAGE_ITEMS_V1).contains(&limit) {
            return Err(EndpointError::EnvelopeBounds);
        }
        if cursor
            .as_ref()
            .is_some_and(|value| value.conversation != conversation || value.binding != binding)
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            conversation,
            binding,
            limit,
            cursor,
        })
    }
}

/// One locally stored, reauthenticated signed message. The body is cleared on
/// drop; caller copies, the allocator, OS and display are separate lifetimes.
/// No deletion capability, content key, path, route or repository handle escapes.
pub struct StoredMessageV1 {
    event: DmTextEventV1,
    retained_bucket: u64,
}

impl StoredMessageV1 {
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    pub(super) fn into_client_text(self) -> (IdentityRoot, zeroize::Zeroizing<String>) {
        (self.event.author_identity, self.event.body)
    }

    /// Literal UTF-8, never markup or a command. No permission to display it.
    #[must_use]
    pub fn body(&self) -> &str {
        self.event.body()
    }
    /// Signed logical event identity, not a GUI-issued resource reference.
    #[must_use]
    pub const fn event_id(&self) -> EventId {
        self.event.event_id
    }
    /// Root authenticated through the local or pinned historical author chain.
    #[must_use]
    pub const fn author_identity(&self) -> IdentityRoot {
        self.event.author_identity
    }
    /// Device authorized at the event's signed manifest generation, not a claim
    /// that this device remains authorized to send new messages now.
    #[must_use]
    pub const fn author_device(&self) -> DeviceId {
        self.event.author_device
    }
    /// Signed historical generation used to recheck the device signature.
    #[must_use]
    pub const fn author_manifest_generation(&self) -> u64 {
        self.event.author_manifest_generation
    }
    /// Local retention convention, not trusted receipt time or signed send time.
    #[must_use]
    pub const fn retained_bucket(&self) -> u64 {
        self.retained_bucket
    }
}

/// Private bounded messages in stable opaque-handle order, NOT time order.
/// Tombstones never return deleted bodies. An empty page may have a cursor when
/// the scan budget was spent on other conversations or tombstones. No Clone,
/// serialization, raw canonical-event getter or production-send capability.
pub struct MessagePageV1 {
    messages: Vec<StoredMessageV1>,
    next: Option<MessagePageCursorV1>,
    plaintext_bytes: usize,
    // Do not let later client projection relabel a raw-ID or other-device page.
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    binding: Option<Binding>,
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    cursor_taken: bool,
}

impl MessagePageV1 {
    /// Borrow the bounded zeroizing-body owners for this completed snapshot.
    #[must_use]
    pub fn messages(&self) -> &[StoredMessageV1] {
        &self.messages
    }
    /// Move the opaque continuation out once. Only the FIRST call's absence
    /// means this scan ended; later absence can mean it was already moved.
    /// A page whose continuation was moved cannot become a client projection.
    pub fn take_next_cursor(&mut self) -> Option<MessagePageCursorV1> {
        #[cfg(all(
            target_os = "linux",
            any(test, feature = "native-linux-client-session-evidence")
        ))]
        {
            self.cursor_taken |= self.next.is_some();
        }
        self.next.take()
    }
    /// Count budgeted canonical-event bytes and local retention buckets only.
    #[must_use]
    pub const fn plaintext_bytes(&self) -> usize {
        self.plaintext_bytes
    }

    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    pub(super) fn into_client_parts(
        self,
        context: &ClientConversationV1,
    ) -> Result<(Vec<StoredMessageV1>, Option<MessagePageCursorV1>), EndpointError> {
        if self.binding != Some(context.binding)
            || self.cursor_taken
            || self.messages.len() > MAX_MESSAGE_PAGE_ITEMS_V1
            || self.plaintext_bytes > MAX_MESSAGE_PAGE_BYTES_V1
            || self.messages.iter().any(|item| {
                item.event.conversation_id != context.conversation_id()
                    || !context.binding.admits_author(item.author_identity())
            })
        {
            return Err(rejected());
        }
        Ok((self.messages, self.next))
    }
}

macro_rules! redacted_debug {
    ($($ty:ty),+ $(,)?) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+};
}
redacted_debug!(
    MessagePageCursorV1,
    MessagePageRequestV1,
    StoredMessageV1,
    MessagePageV1
);

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

fn verify_author(
    model: &RepositoryContractModel,
    own: &CanonicalIdentityHistoryV2,
    event: &CanonicalDmTextV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    let remote;
    let history = if event.author_identity() == own.current_manifest().manifest().identity_root() {
        own
    } else {
        let record = model
            .pinned_contact_history(identity_commitment(event.author_identity())?)
            .ok_or_else(rejected)?;
        remote = open_pinned_history_record_v2(model, record, keys)?;
        &remote
    };
    if history.current_manifest().manifest().identity_root() != event.author_identity() {
        return Err(rejected());
    }
    let manifest = historical_manifest(history, event.author_manifest_generation())?;
    let statement = dm_text_authorization_statement(
        event.conversation_id(),
        event.event_id(),
        event.author_identity(),
        event.author_device(),
        event.author_manifest_generation(),
        event.body(),
    )?;
    verify_device_authorization(
        &manifest,
        event.author_device(),
        &statement,
        event.authorization_signature(),
    )
    .map_err(|_| rejected())?;
    Ok(())
}

fn check_context(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: &MessagePageRequestV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    if !model.recovery_catalog_is_complete() {
        return Err(rejected());
    }
    let identity = own.current_manifest().manifest().identity_root();
    if let Some(binding) = request.binding {
        if binding.conversation != request.conversation {
            return Err(rejected());
        }
        binding.check(model, expected, own, device, keys)?;
    }
    if request.cursor.as_ref().is_some_and(|cursor| {
        cursor.anchor != expected
            || cursor.identity != identity
            || cursor.device != device
            || cursor.conversation != request.conversation
            || cursor.binding != request.binding
            || model.recovery_catalog_record(cursor.after).is_none()
    }) {
        return Err(rejected());
    }
    Ok(())
}

// Only the native owner supplies this already authenticated local role/history.
// No mutation, fallback decoder or implicit migration. Completeness/cursor
// bookkeeping visits at most the repository's bounded catalogue; at most 128
// records are decrypted per call. This is not an indexed-query performance claim.
pub(super) fn read(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: &MessagePageRequestV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<MessagePageV1, EndpointError> {
    check_context(model, expected, own, device, request, keys)?;
    let identity = own.current_manifest().manifest().identity_root();
    let mut after = request.cursor.as_ref().map(|value| value.after);
    let start_after = after;
    let mut records = model
        .recovery_catalog_records()
        .filter(|record| start_after.is_none_or(|previous| record.handle() > previous))
        .peekable();
    let mut messages = Vec::with_capacity(request.limit);
    let mut plaintext_bytes = 0;
    let mut scanned = 0;
    while let Some(catalogue) = records.peek() {
        if scanned == MAX_MESSAGE_PAGE_SCAN_V1 || messages.len() == request.limit {
            break;
        }
        if catalogue.sealed_metadata().as_bytes().len() > 81 + SEALED_OVERHEAD
            || !model.has_state_aead_nonce(catalogue.metadata_nonce())
        {
            return Err(rejected());
        }
        let opened = open_registered_catalog_record(catalogue, keys)?;
        match opened {
            OpenedRegisteredCatalog::Tombstone { target } => {
                if model.tombstone(target).is_none() || model.encrypted_content(target).is_some() {
                    return Err(rejected());
                }
            }
            OpenedRegisteredCatalog::Live {
                target,
                timestamp_bucket,
                event_digest,
            } => {
                let content = model.encrypted_content(target).ok_or_else(rejected)?;
                if model.has_tombstone(target)
                    || content.sealed_content().as_bytes().len()
                        > MAX_DM_TEXT_EVENT_BYTES_V1 + SEALED_OVERHEAD
                    || content.wrapped_content_key().as_bytes().len() != 72 + SEALED_OVERHEAD
                    || !model
                        .has_state_aead_nonce(sealed_value_nonce(content.wrapped_content_key())?)
                {
                    return Err(rejected());
                }
                let (plaintext, capability) =
                    open_content_for_recovery_digest(target, content, event_digest, keys)?;
                drop(capability);
                let event = decode_canonical_dm_text_v1(&plaintext, DmTextDecodeLimits::default())
                    .map_err(|_| rejected())?;
                if event.conversation_id() == request.conversation {
                    if request
                        .binding
                        .is_some_and(|binding| !binding.admits_author(event.author_identity()))
                    {
                        return Err(rejected());
                    }
                    let size = plaintext.len() + 8;
                    if plaintext_bytes + size > MAX_MESSAGE_PAGE_BYTES_V1 {
                        break;
                    }
                    verify_author(model, own, &event, keys)?;
                    messages.push(StoredMessageV1 {
                        event: event.to_event(),
                        retained_bucket: timestamp_bucket,
                    });
                    plaintext_bytes += size;
                }
            }
        }
        // A candidate that did not fit the byte budget is NOT consumed above.
        after = Some(catalogue.handle());
        records.next();
        scanned += 1;
    }
    let next = if records.peek().is_some() {
        Some(MessagePageCursorV1 {
            anchor: expected,
            identity,
            device,
            conversation: request.conversation,
            binding: request.binding,
            after: after.ok_or_else(rejected)?,
        })
    } else {
        None
    };
    Ok(MessagePageV1 {
        messages,
        next,
        plaintext_bytes,
        #[cfg(all(
            target_os = "linux",
            any(test, feature = "native-linux-client-session-evidence")
        ))]
        binding: request.binding,
        #[cfg(all(
            target_os = "linux",
            any(test, feature = "native-linux-client-session-evidence")
        ))]
        cursor_taken: false,
    })
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl MessagePageV1 {
    #[cfg(test)]
    pub(super) fn native_grow_vector_for_test(&mut self, capacity: usize) {
        assert!(capacity > self.messages.len());
        self.messages.reserve_exact(capacity - self.messages.len());
    }

    #[cfg(test)]
    pub(super) fn native_grow_body_for_test(&mut self, index: usize, capacity: usize) {
        let body = &mut self.messages[index].event.body;
        assert!(capacity > body.len());
        let additional = capacity - body.len();
        body.reserve_exact(additional);
    }

    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        let fixed = self
            .messages
            .capacity()
            .checked_mul(size_of::<StoredMessageV1>())
            .and_then(|bytes| bytes.checked_add(size_of::<Self>() + 64))
            .ok_or(EndpointError::EnvelopeBounds)?;
        self.messages.iter().try_fold(fixed, |bytes, message| {
            bytes
                .checked_add(message.event.body.capacity())
                .and_then(|bytes| bytes.checked_add(64))
                .ok_or(EndpointError::EnvelopeBounds)
        })
    }
}
