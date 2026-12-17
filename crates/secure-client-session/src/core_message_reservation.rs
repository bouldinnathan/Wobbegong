//! Unpublished message names and charged narrowing fences, not output authority.
use super::{CoreMessagePageWorkV1, Shared};
use crate::{
    CoreConversationListReservationV1, CoreConversationResourcesV1, CoreSessionErrorV1,
    CoreUnlockIntentV1, retained::MetadataCharge,
};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use std::{cell::Cell, fmt, mem, rc::Rc, time::Duration};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, CoreSessionErrorV1>;
const OUTPUT_BACKING: usize = 4 * 1024;

/// Original message work and one unpublished cursor from its exact core issuer.
///
/// Reservation publishes nothing and authenticates neither native data nor a
/// human. The conversation is the already accepted parent reference; the cursor
/// is issued once at request capture and cannot be supplied/replaced by a caller.
/// A fixed native result must retain its own actual continuation before successful
/// delivery publishes the name. Only its exact accepted successor may claim it.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessagePageReservationV1;
/// fn duplicate(value: &CoreMessagePageReservationV1) -> CoreMessagePageReservationV1 { value.clone() }
/// ```
pub struct CoreMessagePageReservationV1 {
    pub(super) cursor: Zeroizing<[u8; 16]>,
    pub(super) work: CoreMessagePageWorkV1,
    preparing: Cell<bool>,
    _memory: MetadataCharge,
}

impl CoreMessagePageWorkV1 {
    /// Match the exact predecessor without claiming or extracting its cursor.
    /// The fixed native adapter must independently claim and move it once.
    /// # Errors
    /// Either original work, publication, ownership or clock is no longer current.
    pub fn is_continuation_of(&self, source: &CoreMessagePageReservationV1) -> Result<bool> {
        self.check_current()?;
        source.check_current()?;
        let matches = Rc::ptr_eq(&self.shared, &source.work.shared)
            && self.shared.request(self.number)?.predecessor == Some(source.work.number);
        source.check_current()?;
        self.check_current()?;
        Ok(matches)
    }

    /// Move this exact work into its once-issued unpublished resource owner.
    /// Existing native backing stays charged; wrapper metadata is charged first.
    /// # Errors
    /// Lost/expired/released work, a repeated claim or exhausted ordinary budget.
    /// A failed reservation abandons live work rather than returning a partial one.
    pub fn reserve_message_resources(self) -> Result<CoreMessagePageReservationV1> {
        let (cursor, memory) = self.with_pending(|pending| {
            if pending.reserved.get() {
                return Err(CoreSessionErrorV1);
            }
            let memory = pending
                .original
                .charge_core_work_metadata(mem::size_of::<CoreMessagePageReservationV1>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            let cursor = pending
                .cursor
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?
                .take()
                .ok_or(CoreSessionErrorV1)?;
            pending.reserved.set(true);
            Ok((cursor, memory))
        })?;
        let reservation = CoreMessagePageReservationV1 {
            cursor,
            work: self,
            preparing: Cell::new(false),
            _memory: memory,
        };
        reservation.check_current()?;
        Ok(reservation)
    }
}

struct Preparation<'a>(&'a Cell<bool>);
impl Drop for Preparation<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl CoreMessagePageReservationV1 {
    /// Retain original message backing for the actual native queue and reply.
    /// # Errors
    /// Noncurrent work or repeated extraction. No work authority is transferred.
    pub fn reserve_native_data(&mut self) -> Result<super::CoreMessagePageDataChargeV1> {
        self.work.reserve_native_data()
    }

    /// Release temporary preparation backing after the fixed adapter has consumed
    /// the native result and projected it into the bounded retained representation.
    /// This does not grant result or output authority. Retained data stays charged.
    /// # Errors
    /// Original loss, unissued/still-held native token, repeated release, active
    /// name preparation, or a retained representation exceeding its allowance.
    pub fn finish_native_preparation(&mut self, retained_bytes: usize) -> Result<()> {
        if self.preparing.get() {
            return Err(CoreSessionErrorV1);
        }
        self.work.finish_native_preparation(retained_bytes)
    }

    /// Observe normal completed-page retirement after output drain: unpublished
    /// view disposal, or ACK plus release of every published cursor.
    /// False permits dropping this owner, never another read or output operation.
    /// # Errors
    /// Uncompleted, cancelled, expired active work, abandonment or lost scope.
    pub fn is_core_current(&self) -> Result<bool> {
        self.work.is_core_current()
    }

    /// Claim transfer from the exact message page whose cursor this request consumed.
    /// The fixed endpoint must move its actual native cursor once; no fallback scan
    /// or replacement cursor is authorized. Original conversation/clocks persist.
    /// # Errors
    /// Foreign/released parent, first-page work, repeated claim or original expiry.
    pub fn claim_continuation_from(&self, source: &Self) -> Result<()> {
        self.check_current()?;
        source.check_current()?;
        if !Rc::ptr_eq(&self.work.shared, &source.work.shared) {
            return Err(CoreSessionErrorV1);
        }
        let child = self.work.shared.request(self.work.number)?;
        let parent = source.work.shared.request(source.work.number)?;
        if child.predecessor != Some(parent.number)
            || !child.parent.same(&parent.parent)
            || child.conversation != parent.conversation
            || child.deadline > parent.deadline
            || !parent.completed.get()
            || parent.published.get() != Some(false)
            || child.cursor_claimed.replace(true)
        {
            return Err(CoreSessionErrorV1);
        }
        source.check_current()?;
        self.check_current()
    }

    /// Check original work, parent publication, completed scope and BOOTTIME.
    /// # Errors
    /// Lost, released, cancelled, expired or previously retired work.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()
    }

    /// Require the exact original completed unlock.
    /// # Errors
    /// Foreign/retired unlock, lost request or parent resource.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.work.check_completed_unlock(intent)
    }

    /// Match the original published parent reservation, not an equal request ID.
    /// # Errors
    /// Foreign/retired parent or released conversation.
    pub fn check_catalogue(&self, catalogue: &CoreConversationListReservationV1) -> Result<()> {
        self.work.check_catalogue(catalogue)
    }

    /// Require the exact original selected-conversation resource owner.
    /// Matching core ancestry is not native descriptor or output authority.
    /// # Errors
    /// Catalogue ancestry, foreign/released selection or original loss/expiry.
    pub fn check_selected_conversation(
        &self,
        selected: &CoreConversationResourcesV1,
    ) -> Result<()> {
        self.work.check_selected_conversation(selected)
    }

    /// Borrow only the accepted target/count for a fixed native descriptor query.
    /// # Errors
    /// Original request/publication/clock checks fail before or after preparation.
    pub fn with_conversation_reference<R>(
        &self,
        prepare: impl FnOnce(UntrustedReferenceV1<'_>, usize) -> R,
    ) -> Result<R> {
        self.work.with_conversation_reference(prepare)
    }

    /// Borrow exact untrusted syntax; neither name is published by this call.
    ///
    /// The fixed adapter must use the cursor only if its actual intact native
    /// result has continuation. A Boolean shape hint is never output authority.
    /// The callback must prepare data only; late refusal cannot retract copies.
    /// # Errors
    /// Reentrant preparation, lost work/publication or original expiry.
    ///
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreMessagePageReservationV1;
    /// use wobbegong_secure_client_contract::command::UntrustedReferenceV1;
    /// fn escape(value: &CoreMessagePageReservationV1) -> UntrustedReferenceV1<'_> {
    ///     value.with_reserved_names(true, |_, cursor| cursor.unwrap()).unwrap()
    /// }
    /// ```
    pub fn with_reserved_names<R>(
        &self,
        has_more: bool,
        prepare: impl FnOnce(UntrustedReferenceV1<'_>, Option<UntrustedReferenceV1<'_>>) -> R,
    ) -> Result<R> {
        self.check_current()?;
        if self.preparing.replace(true) {
            return Err(CoreSessionErrorV1);
        }
        let _preparation = Preparation(&self.preparing);
        let value = self.work.with_conversation_reference(|conversation, _| {
            let cursor = has_more
                .then(|| UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &self.cursor))
                .transpose()
                .map_err(|_| CoreSessionErrorV1)?;
            Ok(prepare(conversation, cursor))
        })??;
        self.check_current()?;
        Ok(value)
    }

    /// Original remaining allowance; no reservation or check renews a clock.
    /// # Errors
    /// Lost/retired/expired work or parent publication.
    pub fn remaining(&self) -> Result<Duration> {
        self.work.remaining()
    }

    /// Original fixed native backing ceiling, excluding encoded output copies.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.work.backing_limit()
    }

    /// Precharge one data-free original-request restriction for queued output.
    ///
    /// This is not a work owner or an output grant. Dropping/refusing the resource
    /// owner invalidates it without any native/core progress, while its own charge
    /// stays held until the fence actually drops. Every copy needs a new charge.
    /// # Errors
    /// Original owner loss/expiry or exhausted ordinary budget; no partial fence.
    pub fn reserve_output_fence(&self) -> Result<CoreMessagePageOutputFenceV1> {
        let memory = self.work.with_pending(|pending| {
            pending
                .original
                .charge_core_work_metadata(
                    OUTPUT_BACKING + mem::size_of::<CoreMessagePageOutputFenceV1>(),
                )
                .map_err(|_| CoreSessionErrorV1)
        })?;
        let fence = CoreMessagePageOutputFenceV1 {
            shared: Rc::clone(&self.work.shared),
            number: self.work.number,
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }

    /// Retire this resource owner and request only a fixed Unavailable refusal.
    /// # Errors
    /// Lost/expired work; this never completes a successful message operation.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}

/// Charged narrowing fence for one exact message request; not output permission.
///
/// Holds no native lease or message bytes. Checks permanently refuse after loss
/// of the original work, published conversation, storage, scope or clocks.
///
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessagePageOutputFenceV1;
/// fn duplicate(value: &CoreMessagePageOutputFenceV1) -> CoreMessagePageOutputFenceV1 { value.clone() }
/// ```
pub struct CoreMessagePageOutputFenceV1 {
    shared: Rc<Shared>,
    number: u64,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreMessagePageOutputFenceV1 {
    /// Check the same original request before each actual output edge.
    /// # Errors
    /// Original owner/publication/storage/clock loss or any earlier failed check.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        let result = (|| {
            let pending = self.shared.request(self.number)?;
            if !pending.taken.get() || !pending.held.get() || !pending.reserved.get() {
                return Err(CoreSessionErrorV1);
            }
            self.shared
                .pending_current(&pending)?
                .then_some(())
                .ok_or(CoreSessionErrorV1)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    /// Fixed allowance for an enclosing native callback and queue wrapper only.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        OUTPUT_BACKING
    }
}

impl fmt::Debug for CoreMessagePageReservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessagePageReservationV1([redacted])")
    }
}
impl fmt::Debug for CoreMessagePageOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessagePageOutputFenceV1([redacted])")
    }
}
