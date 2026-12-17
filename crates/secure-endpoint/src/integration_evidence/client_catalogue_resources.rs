//! Native data paired with core-issued names; no publication or native operation.
use super::{
    ClientConversationListCursorV1, ClientConversationListRequestV1, ClientConversationListV1,
    ClientConversationV1, ClientConversationViewV1, MAX_CLIENT_CONVERSATION_ITEMS_V1,
};
use crate::EndpointError;
use std::{fmt, mem, time::Duration};
use wobbegong_secure_client_contract::{
    command::UntrustedReferenceV1,
    response::{ConversationEntryV1, UntrustedViewV1},
};
use wobbegong_secure_client_session::{
    CoreConversationListReservationV1, CoreConversationListWorkV1,
};

/// Precharged preparation for the actual request, not native-read authorization.
///
/// Begin before starting the fixed selected native read. The enclosing dispatcher
/// must match the work's actual completed unlock to its native owner and continue
/// all source/child/desktop checks. This type cannot establish that association or
/// substitute for authentication. The explicit authenticated supervisor supplies
/// the concrete native request/result path separately.
pub struct ClientCatalogueReservationV1 {
    core: CoreConversationListReservationV1,
}
impl ClientCatalogueReservationV1 {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_completed_unlock(
        &self,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
    ) -> Result<(), EndpointError> {
        self.core
            .check_completed_unlock(intent)
            .map_err(|_| refused())
    }

    // Only the fixed native adapter may account its actual concrete future and
    // wrapper. There is no public arbitrary-allocation grant or caller budget.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_native_backing(&self, bytes: usize) -> Result<(), EndpointError> {
        self.core.check_current().map_err(|_| refused())?;
        if retained_bound()
            .checked_add(bytes)
            .is_none_or(|total| total > self.core.backing_limit())
        {
            return Err(refused());
        }
        Ok(())
    }

    /// Reserve fixed backing and derive the first-page query from the exact work.
    /// No GUI-supplied native selector, name, cursor or byte allowance enters.
    /// # Errors
    /// Lost/expired work, ordinary data-budget exhaustion or invalid query shape.
    pub fn begin(
        work: CoreConversationListWorkV1,
    ) -> Result<(Self, ClientConversationListRequestV1), EndpointError> {
        if work.is_continuation().map_err(|_| refused())? {
            return Err(refused());
        }
        let core = work.reserve_catalogue_resources().map_err(|_| refused())?;
        let request =
            ClientConversationListRequestV1::new(core.limit().map_err(|_| refused())?, None)?;
        if retained_bound() > core.backing_limit() {
            return Err(refused());
        }
        core.check_current().map_err(|_| refused())?;
        Ok((Self { core }, request))
    }

    // Only the fixed native adapter may join an accepted continuation to its
    // original retained cursor. No public cursor selector or fallback scan.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn begin_continuation(
        work: CoreConversationListWorkV1,
        source: &mut ClientCatalogueResourcesV1,
    ) -> Result<(Self, ClientConversationListRequestV1), EndpointError> {
        let core = work.reserve_catalogue_resources().map_err(|_| refused())?;
        core.claim_continuation_from(&source.core)
            .map_err(|_| refused())?;
        let cursor = source.cursor.take().ok_or_else(refused)?;
        let request = ClientConversationListRequestV1::new(
            core.limit().map_err(|_| refused())?,
            Some(cursor),
        )?;
        if retained_bound() > core.backing_limit() {
            return Err(refused());
        }
        source.core.check_current().map_err(|_| refused())?;
        core.check_current().map_err(|_| refused())?;
        Ok((Self { core }, request))
    }

    /// Original request allowance, not a new native-operation deadline.
    /// # Errors
    /// Work/selection/storage loss or original clock expiry.
    pub fn remaining(&self) -> Result<Duration, EndpointError> {
        self.core.remaining().map_err(|_| refused())
    }

    /// Retain the actual intact native page and cursor under reserved names.
    ///
    /// This pairs DATA only. A caller can hold a page from another native owner;
    /// this method cannot authenticate that it belongs to this request/profile.
    /// The fixed supervised native dispatcher must supply and recheck its own
    /// result. No caller-supplied reference or published-state flag is accepted.
    /// # Errors
    /// Lost work, extracted cursor, native consistency failure, or a result larger
    /// than the original requested count. Failure abandons unfinished core work.
    pub fn bind(
        self,
        page: ClientConversationListV1,
    ) -> Result<ClientCatalogueResourcesV1, EndpointError> {
        self.core.check_current().map_err(|_| refused())?;
        let limit = self.core.limit().map_err(|_| refused())?;
        let (view, cursor) = native_parts(page, limit)?;
        if retained_bound() > self.core.backing_limit() {
            return Err(refused());
        }
        self.core.check_current().map_err(|_| refused())?;
        Ok(ClientCatalogueResourcesV1 {
            view,
            cursor,
            core: self.core,
        })
    }

    /// Retire a failed native preparation without any successful result/output.
    /// # Errors
    /// Lost or expired work.
    pub fn refuse_unavailable(self) -> Result<(), EndpointError> {
        self.core.refuse_unavailable().map_err(|_| refused())
    }
}

// Include worst-case retained vector capacity and simultaneously borrowed view
// scratch. Core metadata is separately charged (and conservatively counted here).
fn retained_bound() -> usize {
    mem::size_of::<ClientCatalogueResourcesV1>()
        + MAX_CLIENT_CONVERSATION_ITEMS_V1
            * (mem::size_of::<ClientConversationV1>()
                + mem::size_of::<UntrustedReferenceV1<'static>>()
                + mem::size_of::<ConversationEntryV1<'static>>()
                + 32)
        + 1024
}

pub(super) fn native_parts(
    page: ClientConversationListV1,
    limit: usize,
) -> Result<
    (
        ClientConversationViewV1,
        Option<ClientConversationListCursorV1>,
    ),
    EndpointError,
> {
    if !(1..=MAX_CLIENT_CONVERSATION_ITEMS_V1).contains(&limit)
        || page.conversations().len() > limit
    {
        return Err(refused());
    }
    ClientConversationViewV1::from_page(page)
}

/// One-to-one name/data bindings with their actual native cursor.
///
/// Owns both resources and their request-bound charge. Only the fixed native
/// adapter can resolve a descriptor after the core publishes its exact name;
/// this type cannot publish, deliver or grant successful core completion itself.
/// Neither encoding syntax nor retaining a cursor authorizes further reads.
/// Expiry/cancellation prevents further borrowing without core polling; actual
/// native/source/desktop checks and charged encoded delivery remain mandatory.
///
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ClientCatalogueResourcesV1;
/// fn duplicate(value: &ClientCatalogueResourcesV1) -> ClientCatalogueResourcesV1 { value.clone() }
/// ```
pub struct ClientCatalogueResourcesV1 {
    // Drop data BEFORE releasing its core-backed charge or abandoning the work.
    view: ClientConversationViewV1,
    cursor: Option<ClientConversationListCursorV1>,
    core: CoreConversationListReservationV1,
}
impl ClientCatalogueResourcesV1 {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn matches_draft(
        &self,
        work: &wobbegong_secure_client_session::CoreMessageDraftWorkV1,
    ) -> Result<bool, EndpointError> {
        work.belongs_to_catalogue(&self.core).map_err(|_| refused())
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_draft_work(
        &self,
        work: &wobbegong_secure_client_session::CoreMessageDraftWorkV1,
    ) -> Result<(), EndpointError> {
        work.check_catalogue(&self.core).map_err(|_| refused())
    }

    // The only lookup binds original core name/text to the exact retained row.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn prepare_draft(
        &self,
        work: &wobbegong_secure_client_session::CoreMessageDraftWorkV1,
    ) -> Result<super::ClientMessageDraftRequestV1, EndpointError> {
        self.check_draft_work(work)?;
        let request = work
            .with_inputs(|reference, body| {
                self.with_published_conversation(&reference, |conversation| {
                    super::ClientMessageDraftRequestV1::new(conversation, body)
                })?
                .ok_or_else(refused)?
            })
            .map_err(|_| refused())??;
        self.check_draft_work(work)?;
        Ok(request)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_draft_result(
        &self,
        work: &wobbegong_secure_client_session::CoreMessageDraftWorkV1,
        draft: &super::ClientMessageDraftV1,
    ) -> Result<(), EndpointError> {
        self.check_draft_work(work)?;
        let matches = work
            .with_inputs(|reference, body| {
                self.with_published_conversation(&reference, |conversation| {
                    conversation.binding == draft.conversation().binding && body == draft.body()
                })?
                .ok_or_else(refused)
            })
            .map_err(|_| refused())??;
        if !matches {
            return Err(refused());
        }
        self.check_draft_work(work)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn matches_continuation(
        &self,
        work: &CoreConversationListWorkV1,
    ) -> Result<bool, EndpointError> {
        work.is_continuation_of(&self.core).map_err(|_| refused())
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn matches_message(
        &self,
        work: &wobbegong_secure_client_session::CoreMessagePageWorkV1,
    ) -> Result<bool, EndpointError> {
        work.belongs_to_catalogue(&self.core).map_err(|_| refused())
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_message_work(
        &self,
        work: &wobbegong_secure_client_session::CoreMessagePageReservationV1,
    ) -> Result<(), EndpointError> {
        work.check_catalogue(&self.core).map_err(|_| refused())
    }

    // Resolve only the exact accepted target under this page's original order.
    // Both the request and publication are checked after borrowed preparation.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn with_message_conversation<R>(
        &self,
        work: &wobbegong_secure_client_session::CoreMessagePageReservationV1,
        prepare: impl FnOnce(&ClientConversationV1, usize) -> R,
    ) -> Result<R, EndpointError> {
        self.check_message_work(work)?;
        let value = work
            .with_conversation_reference(|reference, limit| {
                self.with_published_conversation(&reference, |conversation| {
                    prepare(conversation, limit)
                })?
                .ok_or_else(refused)
            })
            .map_err(|_| refused())??;
        self.check_message_work(work)?;
        Ok(value)
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn is_published_reference(
        &self,
        reference: &UntrustedReferenceV1<'_>,
    ) -> Result<bool, EndpointError> {
        if !self
            .core
            .is_published_reference(reference)
            .map_err(|_| refused())?
        {
            return Ok(false);
        }
        let matches = self
            .core
            .with_reserved_names(self.view.len(), self.cursor.is_some(), |names, cursor| {
                names.iter().chain(cursor.iter()).any(|name| {
                    name.kind() == reference.kind() && name.opaque() == reference.opaque()
                })
            })
            .map_err(|_| refused())?;
        if !matches
            || !self
                .core
                .is_published_reference(reference)
                .map_err(|_| refused())?
        {
            return Err(refused());
        }
        Ok(true)
    }

    // The original native vector never compacts on reference release: a live
    // name always selects its original descriptor, not a peer/root re-resolution.
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn with_published_conversation<R>(
        &self,
        reference: &UntrustedReferenceV1<'_>,
        prepare: impl FnOnce(&ClientConversationV1) -> R,
    ) -> Result<Option<R>, EndpointError> {
        if reference.kind()
            != wobbegong_secure_client_contract::command::ReferenceKindV1::Conversation
            || !self.is_published_reference(reference)?
        {
            return Ok(None);
        }
        self.core
            .with_reserved_names(self.view.len(), self.cursor.is_some(), |names, _| {
                let index = names
                    .iter()
                    .position(|name| name.opaque() == reference.opaque())
                    .ok_or_else(refused)?;
                let conversation = self.view.conversations().get(index).ok_or_else(refused)?;
                if !self
                    .core
                    .is_published_reference(reference)
                    .map_err(|_| refused())?
                {
                    return Err(refused());
                }
                let value = prepare(conversation);
                if !self
                    .core
                    .is_published_reference(reference)
                    .map_err(|_| refused())?
                {
                    return Err(refused());
                }
                Ok(Some(value))
            })
            .map_err(|_| refused())?
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn core_is_current(&self) -> Result<bool, EndpointError> {
        self.core.is_current().map_err(|_| refused())
    }
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn with_core_view<R>(
        &self,
        prepare: impl FnOnce(&CoreConversationListReservationV1, UntrustedViewV1<'_>) -> R,
    ) -> Result<R, EndpointError> {
        self.with_view(|view| prepare(&self.core, view))
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn reserve_output_fence(
        &self,
    ) -> Result<wobbegong_secure_client_session::CoreConversationListOutputFenceV1, EndpointError>
    {
        self.core.reserve_output_fence().map_err(|_| refused())
    }

    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(crate) fn check_completed_unlock(
        &self,
        intent: &wobbegong_secure_client_session::CoreUnlockIntentV1,
    ) -> Result<(), EndpointError> {
        self.core
            .check_completed_unlock(intent)
            .map_err(|_| refused())
    }

    /// Prepare literal syntax under still-unpublished, exact core-issued names.
    /// The callback must not publish data or perform effects. A late failure
    /// cannot retract callback/OS copies; it is not a private-output fence.
    /// # Errors
    /// Stale work, invalid backing/shape, scratch failure or native-view rejection.
    pub fn with_view<R>(
        &self,
        prepare: impl FnOnce(UntrustedViewV1<'_>) -> R,
    ) -> Result<R, EndpointError> {
        self.core
            .with_reserved_names(self.view.len(), self.cursor.is_some(), |names, cursor| {
                self.view.with_view(names, cursor, prepare)
            })
            .map_err(|_| refused())?
    }

    /// Retire the actual data/cursor and complete only an Unavailable refusal.
    /// # Errors
    /// Lost/cancelled work or original clock expiry.
    pub fn refuse_unavailable(self) -> Result<(), EndpointError> {
        let core = {
            let Self {
                view,
                cursor: _cursor,
                core,
            } = self;
            drop(view);
            core
        };
        core.refuse_unavailable().map_err(|_| refused())
    }
}

fn refused() -> EndpointError {
    EndpointError::AuthorizationRejected
}

macro_rules! redacted {
    ($($ty:ty),+ $(,)?) => {$(
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($ty), "([redacted])"))
            }
        }
    )+};
}
redacted!(ClientCatalogueReservationV1, ClientCatalogueResourcesV1);

#[cfg(test)]
mod bounds_tests {
    #[test]
    fn actual_native_backing_and_scratch_fit_fixed_precharge() {
        assert!(super::retained_bound() <= 16 * 1024);
        assert!(super::retained_bound() > 32 * std::mem::size_of::<super::ClientConversationV1>());
    }
}
