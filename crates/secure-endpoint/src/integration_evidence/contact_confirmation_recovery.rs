//! Authenticated historical journal data; never a replayable ceremony or pin grant.
use super::{
    ContactConfirmationBindingV1, ContactConfirmationClaimV1, ContactConfirmationPhaseV1,
    ContactConfirmationRecordV1, ContractCommit, EndpointError, EvidenceStorageKeys, Identity,
    OpaqueStateHandle, RepositoryContractModel, RepositoryMutation, RepositoryProfile,
    RepositoryTransaction, StoreAnchor, authenticate_record, refused, resulting_anchor,
};
use std::fmt;

/// Fixed per-page bound, independent of the repository's lifetime journal limit.
pub const CONTACT_JOURNAL_PAGE_ENTRIES_V1: usize = 32;

/// Exact historical operation state at one authenticated store snapshot.
///
/// Not a GUI reference, current contact verification, original prompt receipt or
/// permission to retry. Native abandonment separately requires current exclusive
/// custody, the unchanged snapshot and an exact still-Prepared record. A later
/// contact change does not rewrite this historical result.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ContactJournalEntryV1;
/// fn duplicate(entry: ContactJournalEntryV1) { let _ = entry.clone(); }
/// ```
pub struct ContactJournalEntryV1 {
    profile: RepositoryProfile,
    anchor: StoreAnchor,
    claim: ContactConfirmationClaimV1,
    binding: ContactConfirmationBindingV1,
    phase: ContactConfirmationPhaseV1,
    terminal: Option<ContractCommit>,
}
impl ContactJournalEntryV1 {
    #[cfg(all(
        feature = "native-linux-contact-ceremony-prompt-evidence",
        feature = "native-linux-authentication-host-evidence"
    ))]
    pub(in crate::integration_evidence) fn matches_abandoned(&self, outcome: &Self) -> bool {
        let expected = RepositoryTransaction::new_canonical(
            self.profile,
            self.anchor,
            vec![RepositoryMutation::AbandonContactConfirmation(self.claim)],
        )
        .ok()
        .and_then(|transaction| resulting_anchor(&transaction).ok());
        self.phase == ContactConfirmationPhaseV1::Prepared
            && self.terminal.is_none()
            && outcome.profile == self.profile
            && outcome.claim == self.claim
            && outcome.binding == self.binding
            && outcome.phase == ContactConfirmationPhaseV1::Abandoned
            && outcome.terminal.is_some_and(|commit| {
                commit.anchor() == outcome.anchor && expected == Some(outcome.anchor)
            })
    }
    pub(in crate::integration_evidence) fn same_snapshot(&self, other: &Self) -> bool {
        self.profile == other.profile
            && self.anchor == other.anchor
            && self.claim == other.claim
            && self.binding == other.binding
            && self.phase == other.phase
            && self.terminal == other.terminal
    }
    // Only the fixed trusted adapter copies an already selected immutable entry,
    // after precharging its queued backing. No arbitrary-ID or public Clone path.
    pub(in crate::integration_evidence) fn copy_for_preflight(
        &self,
    ) -> Result<Self, EndpointError> {
        if self.phase != ContactConfirmationPhaseV1::Prepared || self.terminal.is_some() {
            return Err(refused());
        }
        Ok(Self {
            profile: self.profile,
            anchor: self.anchor,
            claim: self.claim,
            binding: self.binding,
            phase: self.phase,
            terminal: self.terminal,
        })
    }
    /// Original operation identity and preparation commit; data, not authority.
    #[must_use]
    pub const fn claim(&self) -> ContactConfirmationClaimV1 {
        self.claim
    }
    /// Authenticated immutable comparison commitments, not clear comparison data.
    #[must_use]
    pub const fn binding(&self) -> ContactConfirmationBindingV1 {
        self.binding
    }
    /// Historical journal phase, not a statement that the current pin is unchanged.
    #[must_use]
    pub const fn phase(&self) -> ContactConfirmationPhaseV1 {
        self.phase
    }
    /// Commit recording the terminal phase, never a fabricated installation receipt.
    #[must_use]
    pub const fn result_commit(&self) -> Option<ContractCommit> {
        self.terminal
    }
}

/// Read-only reauthentication of one exact still-Prepared journal snapshot.
///
/// Contains no transaction, live storage lease, fresh human authorization or GUI
/// intent. A later mutation can make this snapshot stale; final abandonment must
/// revalidate it again under custody. A client adapter must retain and charge its
/// original native/core scope before using these immutable data in a preview.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ContactAbandonmentCheckV1;
/// fn duplicate(value: ContactAbandonmentCheckV1) { let _ = value.clone(); }
/// ```
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::{ContactAbandonmentCheckV1, ContactJournalEntryV1};
/// fn fabricate(entry: ContactJournalEntryV1) { let _ = ContactAbandonmentCheckV1 { entry }; }
/// ```
pub struct ContactAbandonmentCheckV1 {
    entry: ContactJournalEntryV1,
}
impl ContactAbandonmentCheckV1 {
    /// Exact authenticated record and snapshot; borrowed data, not mutation authority.
    #[must_use]
    pub const fn entry(&self) -> &ContactJournalEntryV1 {
        &self.entry
    }
}

/// Non-cloneable continuation for one exact authenticated journal snapshot.
/// No constructor, clock renewal, profile selection or native lease is exposed.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::ContactJournalCursorV1;
/// fn duplicate(cursor: ContactJournalCursorV1) { let _ = cursor.clone(); }
/// ```
pub struct ContactJournalCursorV1 {
    profile: RepositoryProfile,
    anchor: StoreAnchor,
    after: OpaqueStateHandle,
}

/// Fixed first-page or original-snapshot continuation request, never a page provider.
pub struct ContactJournalRequestV1 {
    cursor: Option<ContactJournalCursorV1>,
}
impl ContactJournalRequestV1 {
    /// Start a bounded authenticated enumeration; this does not unlock a profile.
    #[must_use]
    pub const fn first() -> Self {
        Self { cursor: None }
    }
    /// Consume the original continuation once, without changing its snapshot.
    #[must_use]
    pub const fn continue_from(cursor: ContactJournalCursorV1) -> Self {
        Self {
            cursor: Some(cursor),
        }
    }
}

/// Bounded historical entries and one continuation, not a retained native view.
/// The future client adapter must charge backing and bind live core/native owners
/// before exposing any data. Returned data alone cannot authorize abandonment.
pub struct ContactJournalPageV1 {
    entries: Vec<ContactJournalEntryV1>,
    continuation: Option<ContactJournalCursorV1>,
}
impl ContactJournalPageV1 {
    #[cfg(all(
        test,
        target_os = "linux",
        feature = "native-linux-integration-evidence"
    ))]
    pub(in crate::integration_evidence) fn reserve_backing_for_test(&mut self, capacity: usize) {
        self.entries
            .reserve_exact(capacity.saturating_sub(self.entries.len()));
    }

    /// Borrow authenticated historical entries without extracting a native permit.
    #[must_use]
    pub fn entries(&self) -> &[ContactJournalEntryV1] {
        &self.entries
    }
    /// Move each entry and the optional continuation; no copy or renewed lookup.
    #[must_use]
    pub fn into_parts(self) -> (Vec<ContactJournalEntryV1>, Option<ContactJournalCursorV1>) {
        (self.entries, self.continuation)
    }
}

macro_rules! redacted {
    ($($name:ident),+ $(,)?) => {$(impl fmt::Debug for $name {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(concat!(stringify!($name), "([redacted])"))
        }
    })+};
}
redacted!(
    ContactJournalEntryV1,
    ContactJournalCursorV1,
    ContactJournalRequestV1,
    ContactJournalPageV1,
    ContactAbandonmentCheckV1
);

fn authenticate(
    model: &RepositoryContractModel,
    record: &ContactConfirmationRecordV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<(), EndpointError> {
    authenticate_record(
        model,
        record,
        Identity {
            operation: record.claim().operation(),
            context: record.intent().binding().context(),
        },
        keys,
    )
}

fn entry(
    model: &RepositoryContractModel,
    record: &ContactConfirmationRecordV1,
) -> ContactJournalEntryV1 {
    ContactJournalEntryV1 {
        profile: model.profile(),
        anchor: model.anchor(),
        claim: record.claim(),
        binding: record.intent().binding(),
        phase: record.phase(),
        terminal: record.result_commit(),
    }
}

pub(in crate::integration_evidence) fn read(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    request: &ContactJournalRequestV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContactJournalPageV1, EndpointError> {
    model.verify_anchor(anchor).map_err(|_| refused())?;
    if let Some(cursor) = &request.cursor {
        if cursor.profile != model.profile() || cursor.anchor != anchor {
            return Err(refused());
        }
        // Revalidate the exact predecessor as well as the new page. No guessed
        // or absent lower bound can turn a stale cursor into a fresh enumeration.
        authenticate(
            model,
            model.contact_confirmation(cursor.after).ok_or(refused())?,
            keys,
        )?;
    }
    let mut entries: Vec<ContactJournalEntryV1> =
        Vec::with_capacity(CONTACT_JOURNAL_PAGE_ENTRIES_V1);
    let mut continuation = None;
    for record in model.contact_confirmations().filter(|record| {
        request
            .cursor
            .as_ref()
            .is_none_or(|cursor| record.claim().operation() > cursor.after)
    }) {
        if entries.len() == CONTACT_JOURNAL_PAGE_ENTRIES_V1 {
            continuation = Some(ContactJournalCursorV1 {
                profile: model.profile(),
                anchor,
                after: entries.last().ok_or(refused())?.claim.operation(),
            });
            break;
        }
        authenticate(model, record, keys)?;
        entries.push(entry(model, record));
    }
    Ok(ContactJournalPageV1 {
        entries,
        continuation,
    })
}

pub(in crate::integration_evidence) struct Abandon {
    transaction: Option<RepositoryTransaction>,
    entry: ContactJournalEntryV1,
    expected: StoreAnchor,
}
impl Abandon {
    pub(in crate::integration_evidence) fn take_transaction(
        &mut self,
    ) -> Option<RepositoryTransaction> {
        self.transaction.take()
    }
    pub(in crate::integration_evidence) fn finish(
        mut self,
        commit: Option<ContractCommit>,
    ) -> Result<ContactJournalEntryV1, EndpointError> {
        let commit = commit.ok_or(refused())?;
        if self.transaction.is_some() || commit.anchor() != self.expected {
            return Err(refused());
        }
        self.entry.anchor = self.expected;
        self.entry.phase = ContactConfirmationPhaseV1::Abandoned;
        self.entry.terminal = Some(commit);
        Ok(self.entry)
    }
}

fn exact_prepared<'a>(
    model: &'a RepositoryContractModel,
    anchor: StoreAnchor,
    selected: &ContactJournalEntryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<&'a ContactConfirmationRecordV1, EndpointError> {
    model.verify_anchor(anchor).map_err(|_| refused())?;
    if selected.profile != model.profile()
        || selected.anchor != anchor
        || selected.phase != ContactConfirmationPhaseV1::Prepared
        || selected.terminal.is_some()
    {
        return Err(refused());
    }
    let record = model
        .contact_confirmation(selected.claim.operation())
        .ok_or(refused())?;
    if record.claim() != selected.claim
        || record.intent().binding() != selected.binding
        || record.phase() != selected.phase
        || record.result_commit() != selected.terminal
    {
        return Err(refused());
    }
    authenticate(model, record, keys)?;
    Ok(record)
}

pub(in crate::integration_evidence) fn check_abandonment(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    selected: &ContactJournalEntryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<ContactAbandonmentCheckV1, EndpointError> {
    let record = exact_prepared(model, anchor, selected, keys)?;
    Ok(ContactAbandonmentCheckV1 {
        entry: entry(model, record),
    })
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl ContactJournalPageV1 {
    pub(in crate::integration_evidence) fn native_backing_bound(
        &self,
    ) -> Result<usize, EndpointError> {
        self.entries
            .capacity()
            .checked_mul(std::mem::size_of::<ContactJournalEntryV1>())
            .and_then(|bytes| bytes.checked_add(std::mem::size_of::<Self>() + 64))
            .ok_or(EndpointError::EnvelopeBounds)
    }
}
#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
impl Abandon {
    pub(in crate::integration_evidence) fn native_backing_bound(
        &self,
    ) -> Result<usize, EndpointError> {
        let transaction = self.transaction.as_ref().map_or(Ok(0), |value| {
            value
                .backing_bound_v1()
                .map_err(|_| EndpointError::EnvelopeBounds)
        })?;
        std::mem::size_of::<Self>()
            .checked_add(transaction)
            .ok_or(EndpointError::EnvelopeBounds)
    }
}

pub(in crate::integration_evidence) fn prepare_abandon(
    model: &RepositoryContractModel,
    anchor: StoreAnchor,
    selected: &ContactJournalEntryV1,
    keys: &EvidenceStorageKeys<'_>,
) -> Result<Abandon, EndpointError> {
    let record = exact_prepared(model, anchor, selected, keys)?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        anchor,
        vec![RepositoryMutation::AbandonContactConfirmation(
            record.claim(),
        )],
    )
    .map_err(|_| refused())?;
    Ok(Abandon {
        expected: resulting_anchor(&transaction)?,
        transaction: Some(transaction),
        entry: entry(model, record),
    })
}
