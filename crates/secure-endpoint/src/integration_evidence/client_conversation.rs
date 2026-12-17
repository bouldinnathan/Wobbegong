//! Versioned client single-DM context. Public identity binding, not admission.

use super::{
    EvidenceStorageKeys,
    device_bound_history::{open_identity_history_record_v2, open_pinned_history_record_v2},
    recovery_delete::identity_commitment,
};
use crate::{ConversationId, EndpointError};
use sha2::{Digest, Sha256};
use std::fmt;
use wobbegong_secure_identity::{DeviceId, IdentityRoot, VerifiedContact};
use wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2;
use wobbegong_secure_repository::{OpaqueStateHandle, RepositoryContractModel, StoreAnchor};

const DOMAIN: &[u8] = b"wobbegong.client.one-to-one-conversation.v1\0";

/// Maximum authenticated persisted contacts returned by one native catalogue read.
pub const MAX_CLIENT_CONVERSATION_ITEMS_V1: usize = 32;
/// Maximum sealed peer-history bytes opened per catalogue read. Local role/history
/// restoration has its separate existing bounds; this is not a wall-clock budget.
pub const MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1: usize = 512 * 1024;

/// Bounded native query; no caller-selected root, path, device or arbitrary ID.
/// A cursor is a snapshot continuation, not a GUI reference or unlock capability.
pub struct ClientConversationListRequestV1 {
    limit: usize,
    cursor: Option<ClientConversationListCursorV1>,
}

impl ClientConversationListRequestV1 {
    /// Start a scan or continue the exact native snapshot under fresh custody.
    ///
    /// # Errors
    /// Refuses zero or more than [`MAX_CLIENT_CONVERSATION_ITEMS_V1`] results.
    pub fn new(
        limit: usize,
        cursor: Option<ClientConversationListCursorV1>,
    ) -> Result<Self, EndpointError> {
        if !(1..=MAX_CLIENT_CONVERSATION_ITEMS_V1).contains(&limit) {
            return Err(EndpointError::EnvelopeBounds);
        }
        Ok(Self { limit, cursor })
    }
}

/// Nonconstructible, nonserializable continuation bound to a native snapshot
/// and its local account/device. It never grants custody, display or send rights.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientConversationListCursorV1;
/// fn duplicate(cursor: &ClientConversationListCursorV1) -> ClientConversationListCursorV1 {
///     cursor.clone()
/// }
/// ```
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientConversationListCursorV1;
/// use wobbegong_secure_identity::{IdentityRoot, DeviceId};
/// use wobbegong_secure_repository::{StoreAnchor, OpaqueStateHandle};
/// fn forge(anchor: StoreAnchor, local: IdentityRoot, device: DeviceId, after: OpaqueStateHandle)
///     -> ClientConversationListCursorV1 {
///     ClientConversationListCursorV1 { anchor, local, device, after }
/// }
/// ```
pub struct ClientConversationListCursorV1 {
    anchor: StoreAnchor,
    local: IdentityRoot,
    device: DeviceId,
    after: OpaqueStateHandle,
}

/// Authenticated persisted pins mapped to single-DM descriptors, in opaque
/// commitment order, not time/name order. A pin does not imply stored messages,
/// current network reachability or fresh out-of-band human verification.
/// No plaintext body, private role, new GUI reference or output permit escapes.
pub struct ClientConversationListV1 {
    conversations: Vec<ClientConversationV1>,
    next: Option<ClientConversationListCursorV1>,
    history_bytes: usize,
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    projection: Projection,
}

#[cfg(all(
    target_os = "linux",
    any(test, feature = "native-linux-client-session-evidence")
))]
struct Projection {
    anchor: StoreAnchor,
    local: IdentityRoot,
    device: DeviceId,
    cursor_taken: bool,
}

impl ClientConversationListV1 {
    /// Borrow the bounded native descriptors. Recheck custody before their use.
    #[must_use]
    pub fn conversations(&self) -> &[ClientConversationV1] {
        &self.conversations
    }

    /// Move the continuation once. Only the first call's absence means EOF;
    /// subsequent absence can mean the continuation was already moved.
    /// Any extraction attempt prevents later intact client-view conversion.
    pub fn take_next_cursor(&mut self) -> Option<ClientConversationListCursorV1> {
        #[cfg(all(
            target_os = "linux",
            any(test, feature = "native-linux-client-session-evidence")
        ))]
        {
            self.projection.cursor_taken = true;
        }
        self.next.take()
    }

    /// Sealed peer-history bytes authenticated in this call, excluding local
    /// role restoration and bounded opaque catalogue bookkeeping.
    #[must_use]
    pub const fn history_bytes(&self) -> usize {
        self.history_bytes
    }

    // Consume actual native provenance, never a caller-supplied replacement
    // page, local root/device or cursor. This is data consistency, not authority.
    #[cfg(all(
        target_os = "linux",
        any(test, feature = "native-linux-client-session-evidence")
    ))]
    pub(super) fn into_client_parts(
        self,
    ) -> Result<
        (
            Vec<ClientConversationV1>,
            Option<ClientConversationListCursorV1>,
        ),
        EndpointError,
    > {
        if self.projection.cursor_taken
            || self.conversations.len() > MAX_CLIENT_CONVERSATION_ITEMS_V1
            || self.conversations.capacity() > MAX_CLIENT_CONVERSATION_ITEMS_V1
            || self.history_bytes > MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1
            || self.conversations.is_empty() != (self.history_bytes == 0)
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        let mut last = None;
        for conversation in &self.conversations {
            let binding = conversation.binding;
            let commitment = identity_commitment(binding.peer)?;
            if binding.local != self.projection.local
                || binding.device != self.projection.device
                || binding.conversation != derive(binding.local, binding.peer)?
                || last.is_some_and(|last| commitment <= last)
            {
                return Err(EndpointError::AuthorizationRejected);
            }
            last = Some(commitment);
        }
        if self.next.as_ref().is_some_and(|cursor| {
            cursor.anchor != self.projection.anchor
                || cursor.local != self.projection.local
                || cursor.device != self.projection.device
                || Some(cursor.after) != last
        }) {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok((self.conversations, self.next))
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
    ClientConversationListRequestV1,
    ClientConversationListCursorV1,
    ClientConversationListV1,
);

/// Native-resolved context for one DM between two distinct account roots.
/// No public constructor, serialization, GUI reference or private-output permit.
/// The ID is deterministic/public, independent of devices/history generations,
/// and linkable by anyone knowing both roots. Never publish it in discovery/logs.
/// It does not rename arbitrary existing conversation IDs or create group IDs.
pub struct ClientConversationV1 {
    pub(super) binding: Binding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Binding {
    pub(super) local: IdentityRoot,
    pub(super) device: DeviceId,
    // Authenticated persisted pin, not a fabricated fresh VerifiedContact.
    pub(super) peer: IdentityRoot,
    pub(super) conversation: ConversationId,
}

impl ClientConversationV1 {
    /// Endpoint-internal logical ID, not a carrier-visible routing identifier.
    #[must_use]
    pub const fn conversation_id(&self) -> ConversationId {
        self.binding.conversation
    }

    /// Local account root authenticated at resolution, not a live unlock claim.
    #[must_use]
    pub const fn local_identity(&self) -> IdentityRoot {
        self.binding.local
    }

    /// Persisted pinned peer root authenticated at resolution. Not a fresh
    /// verification ceremony or a claim of current network freshness.
    #[must_use]
    pub const fn peer_identity(&self) -> IdentityRoot {
        self.binding.peer
    }
}

impl fmt::Debug for ClientConversationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientConversationV1([redacted])")
    }
}

pub(super) fn derive(
    local: IdentityRoot,
    peer: IdentityRoot,
) -> Result<ConversationId, EndpointError> {
    if local == peer {
        return Err(EndpointError::AuthorizationRejected);
    }
    let (left, right) = (local.to_bytes(), peer.to_bytes());
    let (low, high) = if left < right {
        (left, right)
    } else {
        (right, left)
    };
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(low);
    hash.update(high);
    Ok(ConversationId::from_bytes(hash.finalize().into()))
}

// Only native callers supply restored current roles. Recheck the encrypted own
// history and pin at this exact anchor; a verified contact alone is insufficient.
pub(super) fn resolve(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    peer: VerifiedContact,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ClientConversationV1, EndpointError> {
    resolve_root(model, expected, own, device, peer.identity_root(), keys)
}

fn check_local(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<IdentityRoot, EndpointError> {
    model
        .verify_anchor(expected)
        .map_err(|_| EndpointError::AuthorizationRejected)?;
    if open_identity_history_record_v2(model, keys)?.as_bytes() != own.as_bytes() {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(own.current_manifest().manifest().identity_root())
}

fn resolve_root(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    peer: IdentityRoot,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ClientConversationV1, EndpointError> {
    let local = check_local(model, expected, own, keys)?;
    let conversation = derive(local, peer)?;
    let record = model
        .pinned_contact_history(identity_commitment(peer)?)
        .ok_or(EndpointError::RecoveryUnavailable)?;
    let pinned = open_pinned_history_record_v2(model, record, keys)?;
    if pinned.current_manifest().manifest().identity_root() != peer {
        return Err(EndpointError::AuthorizationRejected);
    }
    Ok(ClientConversationV1 {
        binding: Binding {
            local,
            device,
            peer,
            conversation,
        },
    })
}

// The native owner supplies already restored roles. This bounded read never
// creates a contact verification token, consults remote metadata or mutates pins.
// Bookkeeping visits at most the repository's 4096-entry opaque pin map; only
// returned records are opened, within both fixed item and history-byte budgets.
pub(super) fn list(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: &ClientConversationListRequestV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ClientConversationListV1, EndpointError> {
    list_bounded(
        model,
        expected,
        own,
        device,
        request,
        keys,
        MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1,
    )
}

fn list_bounded(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: &ClientConversationListRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    budget: usize,
) -> Result<ClientConversationListV1, EndpointError> {
    let local = check_local(model, expected, own, keys)?;
    if !(1..=MAX_CLIENT_CONVERSATION_ITEMS_V1).contains(&request.limit)
        || budget > MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1
    {
        return Err(EndpointError::EnvelopeBounds);
    }
    if request.cursor.as_ref().is_some_and(|cursor| {
        cursor.anchor != expected
            || cursor.local != local
            || cursor.device != device
            || model.pinned_contact_history(cursor.after).is_none()
    }) {
        return Err(EndpointError::AuthorizationRejected);
    }
    let after = request.cursor.as_ref().map(|cursor| cursor.after);
    let records = model
        .pinned_contact_histories()
        .filter(|record| after.is_none_or(|after| record.contact_identity_commitment() > after));
    let mut conversations = Vec::with_capacity(request.limit);
    let mut history_bytes: usize = 0;
    let mut last = None;
    let mut next = None;
    for record in records {
        let cost = record.sealed_history().as_bytes().len();
        let total = history_bytes
            .checked_add(cost)
            .ok_or(EndpointError::EnvelopeBounds)?;
        if conversations.len() == request.limit || total > budget {
            let after = last.ok_or(EndpointError::EnvelopeBounds)?;
            next = Some(ClientConversationListCursorV1 {
                anchor: expected,
                local,
                device,
                after,
            });
            break;
        }
        // Any selected malformed/legacy pin rejects the entire page, never a
        // silent omission or a partial success. The next unprocessed record is
        // not lost when either budget stops this page.
        let history = open_pinned_history_record_v2(model, record, keys)?;
        let peer = history.current_manifest().manifest().identity_root();
        conversations.push(ClientConversationV1 {
            binding: Binding {
                local,
                device,
                peer,
                conversation: derive(local, peer)?,
            },
        });
        history_bytes = total;
        last = Some(record.contact_identity_commitment());
    }
    Ok(ClientConversationListV1 {
        conversations,
        next,
        history_bytes,
        #[cfg(all(
            target_os = "linux",
            any(test, feature = "native-linux-client-session-evidence")
        ))]
        projection: Projection {
            anchor: expected,
            local,
            device,
            cursor_taken: false,
        },
    })
}

// Lower-only budget probe exercises the actual read/continuation loop. Absent
// from library builds; cannot increase either production work bound.
#[cfg(test)]
pub(super) fn list_with_test_budget(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    own: &CanonicalIdentityHistoryV2,
    device: DeviceId,
    request: &ClientConversationListRequestV1,
    keys: &EvidenceStorageKeys<'_>,
    budget: usize,
) -> Result<ClientConversationListV1, EndpointError> {
    list_bounded(model, expected, own, device, request, keys, budget)
}

impl Binding {
    pub(super) fn check(
        self,
        model: &RepositoryContractModel,
        expected: StoreAnchor,
        own: &CanonicalIdentityHistoryV2,
        device: DeviceId,
        keys: &EvidenceStorageKeys<'_>,
    ) -> Result<(), EndpointError> {
        if self != resolve_root(model, expected, own, device, self.peer, keys)?.binding {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(())
    }

    pub(super) fn admits_author(self, author: IdentityRoot) -> bool {
        author == self.local || author == self.peer
    }
}

// Deliberately fabricated private values test conversion invariants only. They
// are not public page constructors, authenticated histories or native evidence.
#[cfg(all(test, target_os = "linux"))]
mod projection_checks {
    use super::*;
    use crate::integration_evidence::{ClientConversationViewV1, tests::repository};

    fn root(byte: u8) -> IdentityRoot {
        IdentityRoot::from_bytes(
            ed25519_dalek::SigningKey::from_bytes(&[byte; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap()
    }

    fn page() -> ClientConversationListV1 {
        let local = root(1);
        let device = DeviceId::from_bytes([2; 32]);
        let anchor = repository().anchor();
        let mut peers = [root(3), root(4)];
        peers.sort_by_key(|peer| identity_commitment(*peer).unwrap());
        let conversations = peers
            .iter()
            .map(|peer| ClientConversationV1 {
                binding: Binding {
                    local,
                    device,
                    peer: *peer,
                    conversation: derive(local, *peer).unwrap(),
                },
            })
            .collect();
        ClientConversationListV1 {
            conversations,
            next: Some(ClientConversationListCursorV1 {
                anchor,
                local,
                device,
                after: identity_commitment(peers[1]).unwrap(),
            }),
            history_bytes: 2,
            projection: Projection {
                anchor,
                local,
                device,
                cursor_taken: false,
            },
        }
    }

    #[test]
    fn projection_refuses_substituted_descriptor_root_device_id_or_order() {
        assert!(ClientConversationViewV1::from_page(page()).is_ok());
        for case in 0..7 {
            let mut value = page();
            match case {
                0 => value.conversations[0].binding.local = root(9),
                1 => value.conversations[0].binding.device = DeviceId::from_bytes([9; 32]),
                2 => {
                    value.conversations[0].binding.conversation =
                        ConversationId::from_bytes([9; 32]);
                }
                3 => value.conversations.swap(0, 1),
                4 => value.conversations[1].binding = value.conversations[0].binding,
                5 => value.conversations[0].binding.peer = value.projection.local,
                _ => value.projection.local = root(9),
            }
            assert!(
                ClientConversationViewV1::from_page(value).is_err(),
                "case {case}"
            );
        }
    }

    #[test]
    fn projection_refuses_cursor_snapshot_root_device_or_last_record_substitution() {
        for case in 0..5 {
            let mut value = page();
            let cursor = value.next.as_mut().unwrap();
            match case {
                0 => cursor.local = root(9),
                1 => cursor.device = DeviceId::from_bytes([9; 32]),
                2 => cursor.after = OpaqueStateHandle::from_opaque_bytes([9; 32]).unwrap(),
                3 => {
                    cursor.anchor = StoreAnchor::new(
                        cursor.anchor.generation(),
                        cursor.anchor.writer_epoch(),
                        wobbegong_secure_repository::AuthenticatedStoreTip::from_opaque_bytes(
                            [9; 32],
                        )
                        .unwrap(),
                    );
                }
                _ => value.projection.cursor_taken = true,
            }
            assert!(
                ClientConversationViewV1::from_page(value).is_err(),
                "case {case}"
            );
        }
    }

    #[test]
    fn projection_refuses_excessive_or_inconsistent_backing_before_exposing_parts() {
        for case in 0..6 {
            let mut value = page();
            match case {
                0 => value.history_bytes = 0,
                1 => value.history_bytes = MAX_CLIENT_CONVERSATION_HISTORY_BYTES_V1 + 1,
                2 => value.conversations.clear(),
                3 => {
                    value.conversations.clear();
                    value.history_bytes = 0;
                }
                4 => {
                    let mut excessive = Vec::with_capacity(MAX_CLIENT_CONVERSATION_ITEMS_V1 + 1);
                    excessive.extend(value.conversations);
                    value.conversations = excessive;
                }
                _ => {
                    let binding = value.conversations[0].binding;
                    while value.conversations.len() <= MAX_CLIENT_CONVERSATION_ITEMS_V1 {
                        value.conversations.push(ClientConversationV1 { binding });
                    }
                }
            }
            assert!(
                ClientConversationViewV1::from_page(value).is_err(),
                "case {case}"
            );
        }
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl ClientConversationListV1 {
    #[cfg(test)]
    pub(super) fn native_grow_backing_for_test(&mut self, capacity: usize) {
        assert!(capacity > self.conversations.len());
        self.conversations
            .reserve_exact(capacity - self.conversations.len());
    }

    pub(super) fn native_backing_bound(&self) -> Result<usize, EndpointError> {
        self.conversations
            .capacity()
            .checked_mul(size_of::<ClientConversationV1>())
            .and_then(|bytes| bytes.checked_add(size_of::<Self>() + 64))
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
