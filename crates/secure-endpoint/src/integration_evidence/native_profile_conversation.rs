//! Resolve only the peer in the exact recorded contact, retaining original fences.
use super::super::super::super::CatalogueRead;
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileContactPromptV1,
    NativeProfileLifecycleV1, Rc, Result, Retained, TrustedDesktopWaylandV1,
};
use crate::integration_evidence::{
    ClientConversationV1, FirstDeviceUnlockStateV1, NativeLifecycleErrorV1, client_conversation,
};
use std::{
    cell::Cell,
    fmt,
    future::Future,
    mem,
    pin::Pin,
    task::{Context, Poll},
};
use wobbegong_secure_client_session::{
    CoreConversationResourcesV1, CoreConversationSelectionHandoffV1,
    CoreConversationSelectionWorkV1,
};

#[path = "native_profile_conversation_delivery.rs"]
mod delivery;

#[path = "native_profile_selected_messages.rs"]
mod messages;
pub use messages::{NativeProfileSelectedMessagePageV1, NativeProfileSelectedMessageReadV1};

#[path = "native_profile_selected_drafts.rs"]
mod drafts;
pub use drafts::{NativeProfileSelectedDraftReadV1, NativeProfileSelectedDraftV1};

type Operation = Pin<
    Box<dyn Future<Output = std::result::Result<ClientConversationV1, NativeLifecycleErrorV1>>>,
>;

// Strong ownership keeps the original contact data/backing alive, but its native
// selection and queue remain weak. Retaining data never prolongs live authority.
struct Selection {
    contact: Rc<Retained>,
    fence: CatalogueRead,
    resources: CoreConversationResourcesV1,
    failed: Cell<bool>,
}
impl Selection {
    fn check(&self, response: bool) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            if !self.contact.data.recorded.get()
                || !self
                    .resources
                    .matches_outcome(&self.contact.data.resources)
                    .map_err(|_| LOST)?
                || self.fence.status.borrow().state != FirstDeviceUnlockStateV1::Unlocked
            {
                return Err(LOST);
            }
            self.contact.check()?;
            if response {
                self.fence.check_response().map_err(|_| LOST)?;
            } else {
                self.fence.check_pending().map_err(|_| LOST)?;
            }
            self.resources.check_current().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        response: bool,
    ) -> Result<()> {
        let result = (|| {
            self.check(response)?;
            self.resources
                .check_completed_unlock(intent)
                .map_err(|_| LOST)?;
            self.contact.data.original.check_native(native, intent)?;
            self.check(response)
        })();
        self.failed.set(result.is_err());
        result
    }
    // check_child delegates the original contact's complete native brackets to
    // its own child check. Keep this selection's independent resource/intent
    // binding and both lifetime checks on either side of that delegation.
    fn check_resource_owner(&self, intent: &CoreUnlockIntentV1, response: bool) -> Result<()> {
        let result = (|| {
            self.check(response)?;
            self.resources
                .check_completed_unlock(intent)
                .map_err(|_| LOST)?;
            self.check(response)
        })();
        self.failed.set(result.is_err());
        result
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
        response: bool,
    ) -> Result<()> {
        let result = (|| {
            self.check_resource_owner(intent, response)?;
            self.contact
                .data
                .original
                .check_child(child, native, intent, desktop)?;
            self.check_resource_owner(intent, response)
        })();
        self.failed.set(result.is_err());
        result
    }
    fn check_data(&self, conversation: &ClientConversationV1) -> Result<()> {
        let result = (|| {
            self.check(true)?;
            if conversation.peer_identity() != self.contact.data.original.verified.identity_root()
                || conversation.local_identity()
                    != self.contact.data.original.retained.data.local_identity()
                || conversation.conversation_id()
                    != client_conversation::derive(
                        conversation.local_identity(),
                        conversation.peer_identity(),
                    )
                    .map_err(|_| LOST)?
            {
                return Err(LOST);
            }
            self.check(true)
        })();
        self.failed.set(result.is_err());
        result
    }
}

/// Fixed native resolution from an actual committed contact and its exact core work.
/// No peer, query, replacement future or result can be supplied. Construction
/// captures source/epoch and shortens the existing native deadline before polling.
/// Each poll needs the same child, desktop, native owner and completed unlock.
/// Supervision of account/source membership remains the enclosing driver's duty.
/// Drop cancels its receiver and abandons unfinished core work; it proves no join.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileConversationReadV1;
/// fn duplicate(v: &NativeProfileConversationReadV1) -> NativeProfileConversationReadV1 { v.clone() }
/// ```
pub struct NativeProfileConversationReadV1 {
    operation: Option<Operation>,
    selection: Option<Selection>,
}

/// The actual native descriptor with its original contact/request/native fences.
/// The fixed completion method binds only this actual result to the core's fresh
/// name under original output restrictions. No raw descriptor, supplied result
/// or output permit is exported. This does not install ordinary dispatch.
/// Keep this owner until exact core collection; active drop abandons core work.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileConversationV1;
/// fn duplicate(v: &NativeProfileConversationV1) -> NativeProfileConversationV1 { v.clone() }
/// ```
pub struct NativeProfileConversationV1 {
    retained: Rc<Resolved>,
}
// Weak output callbacks keep only this small allocation. Original data/backing
// remain together until the last actual strong owner is destroyed.
struct Resolved {
    data: Box<ResolvedData>,
}
struct ResolvedData {
    conversation: ClientConversationV1,
    selection: Selection,
    recorded: Cell<bool>,
}

impl NativeProfileContactPromptV1 {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn install_selection_component(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<CoreConversationSelectionHandoffV1> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                let contact = owner
                    .commit
                    .as_ref()
                    .ok_or(LOST)?
                    .delivery
                    .as_ref()
                    .ok_or(LOST)?;
                if !contact.data.recorded.get() {
                    return Err(LOST);
                }
                contact.check()?;
                core.install_conversation_selection_handoff(&contact.data.resources)
                    .map_err(|_| LOST)
            },
        )
    }

    /// Install exact selection intake only after this owner's guarded result was
    /// recorded. Requests still need actual contact publication. Ordinary content
    /// dispatch does not call this API until the complete output/message route exists.
    /// # Errors
    /// Missing/foreign/repeated result, original loss or core admission failure.
    pub fn install_conversation_selection_handoff(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<CoreConversationSelectionHandoffV1> {
        let mut guard = super::super::super::Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let contact = guard
            .owner
            .commit
            .as_ref()
            .ok_or(LOST)?
            .delivery
            .as_ref()
            .ok_or(LOST)?;
        if !contact.data.recorded.get() {
            return Err(LOST);
        }
        contact.check()?;
        let intake = child
            .install_conversation_selection_handoff(&contact.data.resources, desktop)
            .map_err(|_| LOST)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(intake)
    }

    /// Derive the peer only from this owner's actual retained pin and prompt.
    /// Enqueues nothing until the returned fixed operation is polled.
    /// # Errors
    /// Wrong work/result/unlock/child/desktop, original expiry or backing overflow.
    pub fn begin_conversation_selection(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationSelectionWorkV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<NativeProfileConversationReadV1> {
        let mut guard = super::super::super::Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let read = NativeProfileConversationReadV1::prepare(guard.owner, native, intent, work)?;
        read.selection
            .as_ref()
            .ok_or(LOST)?
            .check_child(child, native, intent, desktop, false)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(read)
    }
}

impl NativeProfileConversationReadV1 {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_resource_owner_for_test(
        &self,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.selection
            .as_ref()
            .ok_or(LOST)?
            .check_resource_owner(intent, false)
    }

    // Same fixed operation as the public entry, without child admission for
    // component tests. No injected future or native result is accepted here.
    pub(in crate::integration_evidence) fn prepare(
        owner: &mut NativeProfileContactPromptV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        work: CoreConversationSelectionWorkV1,
    ) -> Result<Self> {
        owner.check_native(native, intent)?;
        work.check_completed_unlock(intent).map_err(|_| LOST)?;
        let contact = owner
            .commit
            .as_ref()
            .ok_or(LOST)?
            .delivery
            .as_ref()
            .ok_or(LOST)?;
        contact.check()?;
        if !contact.data.recorded.get()
            || !work
                .matches_outcome(&contact.data.resources)
                .map_err(|_| LOST)?
        {
            return Err(LOST);
        }
        let earlier = tokio::time::Instant::now();
        let resources = work.reserve_conversation_resources().map_err(|_| LOST)?;
        let deadline = earlier
            .checked_add(resources.remaining().map_err(|_| LOST)?)
            .ok_or(LOST)?;
        let (fence, operation) = native
            .controller
            .as_ref()
            .ok_or(LOST)?
            .resolve_client_conversation_before(contact.data.original.verified, deadline)
            .map_err(|_| LOST)?;
        let bytes = mem::size_of_val(&operation)
            + mem::size_of::<Self>()
            + mem::size_of::<NativeProfileConversationV1>()
            + mem::size_of::<Resolved>()
            + mem::size_of::<ResolvedData>()
            + mem::size_of::<Selection>()
            + 1024;
        if bytes > resources.backing_limit() {
            return Err(LOST);
        }
        let selection = Selection {
            contact: Rc::clone(contact),
            fence,
            resources,
            failed: Cell::new(false),
        };
        selection.check_native(native, intent, false)?;
        Ok(Self {
            operation: Some(Box::pin(operation)),
            selection: Some(selection),
        })
    }

    /// Poll only the fixed captured operation. No repoll can start another read.
    /// The returned owner must still use its fixed guarded completion method.
    /// # Errors
    /// Owner substitution/loss, stale native response or original expiry cancels
    /// the receiver and unfinished core work; no retry or replacement is made.
    pub fn poll_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<NativeProfileConversationV1>> {
        let result: Result<_> = (|| {
            self.selection
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            let result = self.poll_native(cx, native, intent);
            self.selection
                .as_ref()
                .ok_or(LOST)?
                .check_child(child, native, intent, desktop, false)?;
            Ok(result)
        })();
        match result {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(Ok(conversation))) => {
                let result = self.finish(conversation).and_then(|value| {
                    value.check_current(child, native, intent, desktop)?;
                    Ok(value)
                });
                self.retire();
                Poll::Ready(result)
            }
            Ok(Poll::Ready(Err(_))) | Err(_) => {
                self.retire();
                Poll::Ready(Err(LOST))
            }
        }
    }
    fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<ClientConversationV1>> {
        self.selection
            .as_ref()
            .ok_or(LOST)?
            .check_native(native, intent, false)?;
        let result = self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx);
        self.selection
            .as_ref()
            .ok_or(LOST)?
            .check_native(native, intent, false)?;
        result.map(|value| value.map_err(|_| LOST))
    }
    fn finish(
        &mut self,
        conversation: ClientConversationV1,
    ) -> Result<NativeProfileConversationV1> {
        self.selection
            .as_ref()
            .ok_or(LOST)?
            .check_data(&conversation)?;
        drop(self.operation.take().ok_or(LOST)?);
        Ok(NativeProfileConversationV1 {
            retained: Rc::new(Resolved {
                data: Box::new(ResolvedData {
                    conversation,
                    selection: self.selection.take().ok_or(LOST)?,
                    recorded: Cell::new(false),
                }),
            }),
        })
    }
    fn retire(&mut self) {
        self.operation = None;
        self.selection = None;
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn poll_component(
        &mut self,
        cx: &mut Context<'_>,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Poll<Result<NativeProfileConversationV1>> {
        match self.poll_native(cx, native, intent) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                let result = result.and_then(|data| self.finish(data));
                self.retire();
                Poll::Ready(result)
            }
        }
    }
}
impl NativeProfileConversationV1 {
    /// Check the retained descriptor under all original owners, without exposing it.
    /// # Errors
    /// Original contact release/loss, foreign child/native/unlock or expiry.
    pub fn check_current(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.retained
            .data
            .selection
            .check_child(child, native, intent, desktop, true)?;
        self.retained.check()
    }
    /// Consume only a fixed unavailable refusal; this cannot publish a conversation.
    /// # Errors
    /// Original owner loss/expiry or completion failure; consumes on error.
    pub fn refuse_unavailable(
        self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_current(child, native, intent, desktop)?;
        if self.retained.data.recorded.get() {
            return Err(LOST);
        }
        let ResolvedData { selection, .. } = *Rc::try_unwrap(self.retained).map_err(|_| LOST)?.data;
        let Selection {
            contact,
            fence,
            resources,
            ..
        } = selection;
        resources.refuse_unavailable().map_err(|_| LOST)?;
        contact
            .data
            .original
            .check_child(child, native, intent, desktop)?;
        fence.check_response().map_err(|_| LOST)
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn check_component(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.retained
            .data
            .selection
            .check_native(native, intent, true)?;
        self.retained.check()
    }
}
impl fmt::Debug for NativeProfileConversationReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileConversationReadV1([redacted])")
    }
}
impl fmt::Debug for NativeProfileConversationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileConversationV1([redacted])")
    }
}
