//! Fixed first-device genesis under the actual registry/storage owner.
use super::native_custody::restore_roles;
use super::{EvidenceStorageKeys, genesis_admission};
use std::{
    fmt,
    future::Future,
    time::{Duration, Instant},
};
use wobbegong_secure_repository_linux::{NativeProfileAttachmentV1, ProfileSlotV1};

/// Content-free failure: uncertain profile/custody state must be reconciled
/// explicitly, never overwritten or retried as a new genesis.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeProfileInitializationErrorV1;
impl fmt::Display for NativeProfileInitializationErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native profile initialization unavailable")
    }
}
impl std::error::Error for NativeProfileInitializationErrorV1 {}
type Result<T> = std::result::Result<T, NativeProfileInitializationErrorV1>;
const LOST: NativeProfileInitializationErrorV1 = NativeProfileInitializationErrorV1;
const LIMIT: Duration = Duration::from_secs(30);

/// Resume pending native creation with existing custody, then install the first
/// endpoint identity. Requires explicit `ResumeInitialization` intent and the
/// original pending generation-one root; never creates replacement custody or
/// retries an installed identity. Ready-empty storage and installed identities
/// require their separate explicit operations. The same owner, pins and original
/// capped 30-second deadline cover recovery, genesis, authentication and cleanup.
/// No human approval, private-output admission or GUI command is supplied here.
/// # Errors
/// Wrong intent, missing/nonpending/legacy custody, partial or substituted storage,
/// expired deadline, cancellation or uncertain authentication/cleanup refuses.
pub fn resume_native_profile_creation_v1(
    attachment: NativeProfileAttachmentV1,
    slot: ProfileSlotV1,
    deadline: Instant,
) -> impl Future<Output = Result<NativeProfileAttachmentV1>> {
    let deadline = deadline.min(Instant::now() + LIMIT);
    let creation = attachment.resume_repository_creation(slot, deadline);
    Box::pin(async move {
        let attachment = creation.await.map_err(|_| LOST)?;
        initialize_native_profile_v1(attachment, slot, deadline).await
    })
}

/// Create custody and install a first-device identity in one fixed owned flow.
/// Consumes an unselected attachment with explicit `CreateNew` intent. Only
/// existing OS entropy, native custody and endpoint cryptography are used.
/// Success returns the same unselected owner after authenticated role restoration
/// and native cleanup, with `OpenExisting` intent, not an unlocked session.
///
/// This separate evidence feature is not enabled by the normal launcher. Fresh
/// human authorization and native-source/private-output admission are still
/// required before any product command can expose this operation. No caller
/// configuration, provider, keys, success flag or receipt is accepted.
/// Original deadline is capped at 30 seconds from invocation across both phases;
/// checks are cooperative, not hard real-time interruption of OS/library work.
/// # Errors
/// Any wrong intent, ownership/custody/identity/deadline/cleanup failure refuses.
/// Started cancellation retains uncertain state and fences registry ownership.
pub fn create_native_profile_v1(
    attachment: NativeProfileAttachmentV1,
    slot: ProfileSlotV1,
    deadline: Instant,
) -> impl Future<Output = Result<NativeProfileAttachmentV1>> {
    let deadline = deadline.min(Instant::now() + LIMIT);
    let creation = attachment.create_repository(slot, deadline);
    Box::pin(async move {
        let attachment = creation.await.map_err(|_| LOST)?;
        initialize_native_profile_v1(attachment, slot, deadline).await
    })
}

/// Initialize only an explicit, already ready and pristine
/// `ResumeInitialization` profile. No replacement file, custody key or identity
/// is generated over installed or uncertain state. The same owner returns
/// unselected after authenticated restoration and checked native retirement.
/// This does not authenticate a person, unlock a session or authorize private
/// output. All original deadlines, pins and one-shot storage checks remain.
/// # Errors
/// Nonpristine state, wrong intent, cancellation or any uncertain boundary
/// refuses. A possibly committed identity requires explicit authenticated reopen.
pub fn initialize_native_profile_v1(
    attachment: NativeProfileAttachmentV1,
    slot: ProfileSlotV1,
    deadline: Instant,
) -> impl Future<Output = Result<NativeProfileAttachmentV1>> {
    let opening = attachment.open_initialization(slot, deadline.min(Instant::now() + LIMIT));
    Box::pin(async move {
        let mut store = opening.await.map_err(|_| LOST)?;
        let expected = store.anchor().map_err(|_| LOST)?;
        let prepared = store
            .with_endpoint_wrapping_keys(|model, keys| {
                let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).map_err(|_| LOST)?;
                genesis_admission::prepare(model, expected.as_store_anchor(), &keys)
                    .map_err(|_| LOST)
            })
            .await
            .map_err(|_| LOST)??;
        let (identity, device) = prepared
            .commit_profile(&mut store)
            .await
            .map_err(|()| LOST)?;
        let expected = store.anchor().map_err(|_| LOST)?;
        store
            .with_endpoint_wrapping_keys(|model, keys| {
                let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).map_err(|_| LOST)?;
                let restored =
                    restore_roles(model, expected.as_store_anchor(), &keys).map_err(|_| LOST)?;
                if restored
                    .history
                    .current_manifest()
                    .manifest()
                    .identity_root()
                    != identity
                    || restored.roles.device != device
                {
                    return Err(LOST);
                }
                // Only an empty success escapes; actual private roles are dropped
                // inside this trusted synchronous boundary before final publication.
                Ok(())
            })
            .await
            .map_err(|_| LOST)??;
        store.finish().await.map_err(|_| LOST)
    })
}

/// Reconcile an already installed identity after an interrupted initialization
/// outcome, without retrying genesis or changing endpoint keys/history. Consumes
/// an unselected explicit `ResumeInitialization` owner, authenticates existing
/// roles and history with actual native custody, drops private roles, then awaits
/// native retirement before returning the same unselected `OpenExisting` owner.
///
/// The store must already exist. Native journal recovery may resolve its original
/// pending transaction; an empty result is refused, never automatically initialized.
/// This separate evidence API does not update installed configuration, authenticate
/// a person, unlock a session, or authorize a GUI/private view. Invocation starts
/// the original capped 30-second cooperative deadline, not first polling.
/// # Errors
/// Missing/empty/invalid/substituted state, authentication/custody/ownership loss,
/// expired deadline or uncertain cleanup refuses and retains state. Cancellation
/// fences ownership; no automatic retry or replacement follows.
pub fn reconcile_native_profile_v1(
    attachment: NativeProfileAttachmentV1,
    slot: ProfileSlotV1,
    deadline: Instant,
) -> impl Future<Output = Result<NativeProfileAttachmentV1>> {
    let opening =
        attachment.open_identity_reconciliation(slot, deadline.min(Instant::now() + LIMIT));
    Box::pin(async move {
        let mut store = opening.await.map_err(|_| LOST)?;
        let expected = store.anchor().map_err(|_| LOST)?;
        store
            .with_endpoint_wrapping_keys(|model, keys| {
                let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).map_err(|_| LOST)?;
                let restored =
                    restore_roles(model, expected.as_store_anchor(), &keys).map_err(|_| LOST)?;
                // Explicitly retire actual decrypted roles inside this callback.
                // No caller observation or synthetic success receipt is accepted.
                drop(restored);
                Ok(())
            })
            .await
            .map_err(|_| LOST)??;
        store.finish().await.map_err(|_| LOST)
    })
}
