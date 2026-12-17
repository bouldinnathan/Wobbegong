//! Fixed charged catalogue names and current publication lookup, not authority.
use super::{CoreConversationListWorkV1, CoreSessionErrorV1, Result};
use crate::{core_session::tokens::Tokens, retained::MetadataCharge};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use contract::response::{ConversationEntriesV1, ConversationEntryV1, UntrustedViewV1};
use std::{cell::Cell, fmt, mem, rc::Rc, time::Duration, vec::Vec};
use zeroize::Zeroizing;

const ITEMS: usize = 32;
const BACKING: usize = 16 * 1024;
const OUTPUT_BACKING: usize = 4 * 1024;

pub(super) struct Names {
    conversations: [Option<Zeroizing<[u8; 16]>>; ITEMS],
    cursor: Zeroizing<[u8; 16]>,
}
impl Names {
    pub(super) fn issue(issuer: &mut Tokens, limit: usize) -> Result<Self> {
        if !(1..=ITEMS).contains(&limit) {
            return Err(CoreSessionErrorV1);
        }
        let mut conversations = std::array::from_fn(|_| None);
        for name in &mut conversations[..limit] {
            *name = Some(issuer.issue()?);
        }
        Ok(Self {
            conversations,
            cursor: issuer.issue()?,
        })
    }

    fn reference_bit(&self, reference: &UntrustedReferenceV1<'_>) -> Option<u64> {
        match reference.kind() {
            ReferenceKindV1::Conversation => self
                .conversations
                .iter()
                .position(|name| name.as_deref() == Some(reference.opaque()))
                .map(|index| 1_u64 << index),
            ReferenceKindV1::Cursor if reference.opaque() == &*self.cursor => Some(1_u64 << ITEMS),
            _ => None,
        }
    }
}

/// Charged preparation for one exact request's bounded native catalogue page.
///
/// Owns the original work and names reserved by its core's nonrepeating issuer.
/// Reservation alone publishes no references and grants no native/output
/// permission. This type cannot publish a name. Its lookup observes only names
/// already published and not released by its own core. Only the
/// exact core completion/delivery path may publish its checked native bindings;
/// undispatched and correctly guessed unpublished names remain unusable.
///
/// Reserve BEFORE starting the native read. The fixed backing allowance covers
/// one native page, its continuation, descriptor/name bindings and bounded view
/// scratch; the endpoint must verify their actual retained sizes fit. Complete
/// encoded output and queued copies need their own charged storage. This owner
/// neither authenticates native data nor checks source/desktop/child liveness.
/// Dropping unfinished current work abandons its core intake. Explicit refusal
/// or actual cancellation retires it; charges persist through the last owner.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationListReservationV1;
/// fn duplicate(value: &CoreConversationListReservationV1) -> CoreConversationListReservationV1 {
///     value.clone()
/// }
/// ```
pub struct CoreConversationListReservationV1 {
    names: Names,
    work: CoreConversationListWorkV1,
    preparing: Cell<bool>,
    _memory: MetadataCharge,
}

// The one fixed scratch allowance cannot back recursively overlapping borrows.
// Restore it on callback unwind as well as ordinary return; no panic is hidden.
struct Preparation<'a>(&'a Cell<bool>);
impl Drop for Preparation<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}
impl CoreConversationListWorkV1 {
    /// Match the retained predecessor without consuming its actual native cursor.
    /// This is routing only; the fixed adapter must still claim the exact transfer.
    /// # Errors
    /// Either original request, owner or clock is no longer current.
    pub fn is_continuation_of(&self, source: &CoreConversationListReservationV1) -> Result<bool> {
        self.check_current()?;
        source.check_current()?;
        let matches = Rc::ptr_eq(&self.shared, &source.work.shared)
            && self.shared.request(self.number)?.parent == Some(source.work.number);
        source.check_current()?;
        self.check_current()?;
        Ok(matches)
    }

    /// Move this exact work into a fixed, charged unpublished resource owner.
    ///
    /// No caller supplies names, a byte allowance, data, completion or permission.
    /// Reserving does not start/reset the original request clock or perform I/O.
    /// # Errors
    /// Stale work, repeated reservation, or insufficient ordinary data budget.
    /// Failure consumes/abandons this work; reserved names are never recycled.
    pub fn reserve_catalogue_resources(self) -> Result<CoreConversationListReservationV1> {
        self.check_current()?;
        let (names, memory) = {
            let pending = self.shared.request(self.number)?;
            let memory = pending
                .original
                .charge_core_work_metadata(
                    BACKING + mem::size_of::<CoreConversationListReservationV1>() + 1024,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let names = pending
                .names
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .take()
                .ok_or(CoreSessionErrorV1)?;
            (names, memory)
        };
        self.check_current()?;
        Ok(CoreConversationListReservationV1 {
            names,
            work: self,
            preparing: Cell::new(false),
            _memory: memory,
        })
    }
}
impl CoreConversationListReservationV1 {
    pub(super) fn matches_request(&self, shared: &Rc<super::Shared>, number: u64) -> Result<bool> {
        self.check_current()?;
        Ok(Rc::ptr_eq(&self.work.shared, shared) && self.work.number == number)
    }

    /// Claim the exact continuation relationship captured by this core once.
    ///
    /// The accepted command already consumed the parent's published cursor name.
    /// This bookkeeping check permits the fixed native adapter to move its actual
    /// cursor into this request, never to recreate a scan or supply a new cursor.
    /// No native provenance, output authority or extended lifetime is granted.
    /// # Errors
    /// First-page work, foreign parent/core, duplicate claim, stale owners or clocks.
    pub fn claim_continuation_from(&self, parent: &Self) -> Result<()> {
        self.check_current()?;
        parent.check_current()?;
        if !Rc::ptr_eq(&self.work.shared, &parent.work.shared) {
            return Err(CoreSessionErrorV1);
        }
        {
            let child = self.work.shared.request(self.work.number)?;
            let source = parent.work.shared.request(parent.work.number)?;
            if child.parent != Some(source.number)
                || child.deadline > source.deadline
                || !source.completed.get()
                || source
                    .published
                    .get()
                    .is_none_or(|mask| mask & (1_u64 << ITEMS) != 0)
                || child.cursor_claimed.replace(true)
            {
                return Err(CoreSessionErrorV1);
            }
        }
        parent.check_current()?;
        self.check_current()
    }

    /// Observe an exact name in this reservation's currently published table.
    ///
    /// Unknown, wrong-kind, unpublished, unused and released names return false.
    /// This is only a local bookkeeping snapshot: it grants no native custody,
    /// child/desktop permission or asynchronous use. The concrete retained native
    /// owner must resolve its own descriptor and recheck this and all native
    /// fences before/after use. No native operation, core polling, output or
    /// deadline renewal occurs; the existing registry/storage checks still run.
    /// # Errors
    /// Retired/abandoned work, selection/storage loss or original expiry.
    pub fn is_published_reference(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let published = {
            let pending = self.work.shared.request(self.work.number)?;
            if pending.number != self.work.number {
                return Err(CoreSessionErrorV1);
            }
            pending.published.get().is_some_and(|mask| {
                self.names
                    .reference_bit(reference)
                    .is_some_and(|bit| mask & bit != 0)
            })
        };
        self.check_current()?;
        Ok(published)
    }

    pub(super) fn check_for(&self, shared: &Rc<super::Shared>) -> Result<u64> {
        self.check_current()?;
        if !Rc::ptr_eq(&self.work.shared, shared) {
            return Err(CoreSessionErrorV1);
        }
        Ok(self.work.number)
    }

    pub(super) fn capture_page(&self, view: &UntrustedViewV1<'_>) -> Result<Page> {
        self.check_current()?;
        let UntrustedViewV1::ConversationList { entries, cursor } = view else {
            return Err(CoreSessionErrorV1);
        };
        if entries.len() > self.limit()? || (entries.is_empty() && cursor.is_some()) {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .work
            .shared
            .request(self.work.number)?
            .original
            .charge_core_work_metadata(
                mem::size_of::<Page>()
                    + ITEMS * mem::size_of::<ConversationEntryV1<'static>>()
                    + 1024,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let mut page = Page {
            entries: std::array::from_fn(|_| None),
            cursor: None,
            _memory: memory,
        };
        for index in 0..entries.len() {
            let entry = entries.get(index).ok_or(CoreSessionErrorV1)?;
            let name = self.names.conversations[index]
                .as_deref()
                .ok_or(CoreSessionErrorV1)?;
            if entry.conversation.kind() != ReferenceKindV1::Conversation
                || entry.conversation.opaque() != name
                || usize::from(entry.ordinal) != index + 1
            {
                return Err(CoreSessionErrorV1);
            }
            page.entries[index] = Some(Entry {
                name: Zeroizing::new(*name),
                peer: Zeroizing::new(*entry.peer_identity),
                ordinal: entry.ordinal,
            });
        }
        if let Some(cursor) = cursor {
            if cursor.kind() != ReferenceKindV1::Cursor || cursor.opaque() != &*self.names.cursor {
                return Err(CoreSessionErrorV1);
            }
            page.cursor = Some(Zeroizing::new(*self.names.cursor));
        }
        page.with_view(|_| Ok(()))?;
        self.check_current()?;
        Ok(page)
    }

    /// Precharge one data-free restriction on this exact unfinished request.
    ///
    /// The separate fixed allowance covers an enclosing native constraint and
    /// its callback metadata, never encoded output. Repeated reservations use
    /// the same bounded ordinary data budget; none renew the original deadline.
    /// The fence is not a work handle: dropping/refusing this reservation still
    /// immediately invalidates it. Charges persist through the fence's actual drop.
    /// # Errors
    /// Noncurrent work, storage/selection loss, expiry or data-budget exhaustion.
    pub fn reserve_output_fence(&self) -> Result<CoreConversationListOutputFenceV1> {
        self.check_current()?;
        let memory = {
            let pending = self.work.shared.request(self.work.number)?;
            pending
                .original
                .charge_core_work_metadata(
                    OUTPUT_BACKING + mem::size_of::<CoreConversationListOutputFenceV1>(),
                )
                .map_err(|_| CoreSessionErrorV1)?
        };
        let fence = CoreConversationListOutputFenceV1 {
            shared: Rc::clone(&self.work.shared),
            number: self.work.number,
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }

    /// Require the original completed unlock, not an equal profile description.
    /// # Errors
    /// Foreign or retired unlock, lost work/storage/selection or original expiry.
    pub fn check_completed_unlock(&self, intent: &crate::CoreUnlockIntentV1) -> Result<()> {
        self.work.check_completed_unlock(intent)
    }

    /// Fixed precharged native backing/scratch ceiling, excluding encoded output.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }

    /// Original requested count. Not caller-selected data or current native state.
    /// # Errors
    /// Retired work or lost request/storage/selection/clock.
    pub fn limit(&self) -> Result<usize> {
        self.work.limit()
    }

    /// Original request allowance; reservation cannot renew it.
    /// # Errors
    /// Retired/expired work or lost ownership/clock.
    pub fn remaining(&self) -> Result<Duration> {
        self.work.remaining()
    }

    /// Require the original core request and completed-unlock lifetime.
    /// # Errors
    /// Lost/cancelled work, storage, selected registry or original deadline.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()
    }

    /// Observe orderly core retirement without granting use of any resource.
    /// # Errors
    /// Abandoned work, failed ownership/clock checks or lost storage.
    pub fn is_current(&self) -> Result<bool> {
        self.work.is_current()
    }

    /// Borrow reserved syntax for one bounded page; NOT publication or resolution.
    ///
    /// The native owner must bind these names to its exact descriptor order and
    /// continuation. Shape is not proof of native provenance. No callback runs
    /// for rejected shape or stale work. A post-callback failure cannot undo its
    /// side effects: callbacks must only prepare data, never authorize/publish it.
    /// # Errors
    /// Count beyond the original limit, empty continuation, stale/reentrant work
    /// or scratch allocation failure. No truncation or fallback name generation.
    pub fn with_reserved_names<R>(
        &self,
        count: usize,
        has_more: bool,
        prepare: impl FnOnce(&[UntrustedReferenceV1<'_>], Option<UntrustedReferenceV1<'_>>) -> R,
    ) -> Result<R> {
        self.check_current()?;
        if self.preparing.replace(true) {
            return Err(CoreSessionErrorV1);
        }
        let _preparation = Preparation(&self.preparing);
        if count > self.limit()? || (has_more && count == 0) {
            return Err(CoreSessionErrorV1);
        }
        let mut names = Vec::new();
        names
            .try_reserve_exact(count)
            .map_err(|_| CoreSessionErrorV1)?;
        if names.capacity() > ITEMS {
            return Err(CoreSessionErrorV1);
        }
        for name in &self.names.conversations[..count] {
            names.push(
                UntrustedReferenceV1::new(
                    ReferenceKindV1::Conversation,
                    name.as_deref().ok_or(CoreSessionErrorV1)?,
                )
                .map_err(|_| CoreSessionErrorV1)?,
            );
        }
        let cursor = has_more
            .then(|| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &self.names.cursor))
            .transpose()
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        let value = prepare(&names, cursor);
        self.check_current()?;
        Ok(value)
    }

    /// Retire preparation with the existing fixed Unavailable terminal path.
    /// # Errors
    /// Lost/cancelled work or original deadline; no successful output is implied.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}

struct Entry {
    name: Zeroizing<[u8; 16]>,
    peer: Zeroizing<[u8; 32]>,
    ordinal: u8,
}

// Fixed core-owned copy, independently charged before copying native syntax.
// Stored in State, never Shared: guards retain Shared and must not form a cycle.
pub(super) struct Page {
    entries: [Option<Entry>; ITEMS],
    cursor: Option<Zeroizing<[u8; 16]>>,
    _memory: MetadataCharge,
}
impl Page {
    pub(super) fn conversation_bit(&self, token: &[u8; 16]) -> Option<u64> {
        self.entries
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|entry| &*entry.name == token))
            .map(|index| 1_u64 << index)
    }

    pub(super) fn publication_mask(&self) -> u64 {
        self.entries.iter().enumerate().fold(
            if self.cursor.is_some() {
                1_u64 << ITEMS
            } else {
                0
            },
            |mask, (index, entry)| mask | if entry.is_some() { 1_u64 << index } else { 0 },
        )
    }

    pub(super) fn with_view<R>(
        &self,
        use_view: impl FnOnce(UntrustedViewV1<'_>) -> Result<R>,
    ) -> Result<R> {
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(ITEMS)
            .map_err(|_| CoreSessionErrorV1)?;
        if entries.capacity() > ITEMS {
            return Err(CoreSessionErrorV1);
        }
        for entry in self.entries.iter().flatten() {
            entries.push(ConversationEntryV1 {
                conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &entry.name)
                    .map_err(|_| CoreSessionErrorV1)?,
                ordinal: entry.ordinal,
                peer_identity: &entry.peer,
            });
        }
        use_view(UntrustedViewV1::ConversationList {
            entries: ConversationEntriesV1::new(&entries).map_err(|_| CoreSessionErrorV1)?,
            cursor: self
                .cursor
                .as_ref()
                .map(|name| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, name))
                .transpose()
                .map_err(|_| CoreSessionErrorV1)?,
        })
    }
    pub(super) fn contains(&self, kind: ReferenceKindV1, token: &[u8; 16]) -> bool {
        match kind {
            ReferenceKindV1::Conversation => self
                .entries
                .iter()
                .flatten()
                .any(|entry| &*entry.name == token),
            ReferenceKindV1::Cursor => self.cursor.as_deref() == Some(token),
            _ => false,
        }
    }
    pub(super) fn release(&mut self, kind: ReferenceKindV1, token: &[u8; 16]) -> Result<()> {
        if !self.contains(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        match kind {
            ReferenceKindV1::Conversation => {
                let entry = self
                    .entries
                    .iter_mut()
                    .find(|entry| entry.as_ref().is_some_and(|e| &*e.name == token))
                    .ok_or(CoreSessionErrorV1)?;
                *entry = None;
            }
            ReferenceKindV1::Cursor => self.cursor = None,
            _ => return Err(CoreSessionErrorV1),
        }
        Ok(())
    }
    pub(super) fn count(&self) -> usize {
        self.entries.iter().flatten().count() + usize::from(self.cursor.is_some())
    }
}
impl fmt::Debug for CoreConversationListReservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationListReservationV1([redacted])")
    }
}

/// Charged request-lifetime restriction, never native or private-output authority.
///
/// Exports no page, cursor, resource names, payload, mutable work or success
/// setter. It cannot prolong the original work's eligibility: dropping/refusing
/// that work invalidates this fence even without core polling. Shared metadata
/// and its separate fixed backing remain charged until their last actual owner.
/// Enclosing native/child/desktop checks and charged delivery remain mandatory.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationListOutputFenceV1;
/// fn duplicate(value: &CoreConversationListOutputFenceV1) -> CoreConversationListOutputFenceV1 {
///     value.clone()
/// }
/// ```
pub struct CoreConversationListOutputFenceV1 {
    shared: Rc<super::Shared>,
    number: u64,
    failed: Cell<bool>,
    // Drop shared allocations before releasing this object's separate backing.
    _memory: MetadataCharge,
}

impl CoreConversationListOutputFenceV1 {
    /// Fixed ceiling for the enclosing native restriction, excluding output bytes.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        OUTPUT_BACKING
    }

    /// Check exact original request/unlock/storage/selection and BOOTTIME fences.
    /// # Errors
    /// Any loss, work drop/refusal, original expiry or prior failed observation.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        let result = self
            .shared
            .is_work_current(self.number)
            .and_then(|current| current.then_some(()).ok_or(CoreSessionErrorV1));
        self.failed.set(result.is_err());
        result
    }
}

impl fmt::Debug for CoreConversationListOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationListOutputFenceV1([redacted])")
    }
}
