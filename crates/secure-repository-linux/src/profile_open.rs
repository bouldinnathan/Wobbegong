//! Exact selected storage ownership, not fresh authentication or GUI authority.
use super::{
    Cell, Fence, NativeProfileAttachmentV1, NativeRepositoryConfig, ProfileRegistryErrorV1,
    ProfileSelectionV1, ProfileSlotIntentV1, Rc, Result, Shared, State,
};
use crate::{
    ErrorKind, ErrorStage, LinuxEncryptedRepository, LinuxStorageError, platform::Backend,
};
use std::{
    future::Future,
    time::{Duration, Instant},
};

const OPEN_LIMIT: Duration = Duration::from_secs(30);
const LOST: ProfileRegistryErrorV1 = ProfileRegistryErrorV1::Unavailable;

// The registry keeps only a Weak reference. This lease retains its exact
// selection but not the public attachment: closing that owner must still fence.
// All copies are private and drop after the native resources they guard.
pub(super) struct Lease {
    shared: Rc<Shared>,
    id: u64,
    selected: ProfileSelectionV1,
    deadline: Instant,
    started: Cell<bool>,
    ready: Cell<bool>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if self.started.get() && !self.ready.get() {
            // Cancellation or failed native opening is not clean retirement.
            self.shared.close();
        }
    }
}

#[derive(Clone)]
pub(crate) struct Witness(Rc<Lease>);
impl Witness {
    fn begin(
        owner: &NativeProfileAttachmentV1,
        deadline: Instant,
    ) -> Result<(Self, NativeRepositoryConfig)> {
        if Instant::now() >= deadline {
            return Err(LOST);
        }
        owner.run(|state, id| {
            let selected = state.selection(id)?.ok_or(LOST)?;
            if selected.intent() != ProfileSlotIntentV1::OpenExisting {
                return Err(LOST);
            }
            let slot = state.slots[selected.slot.index()].as_mut().ok_or(LOST)?;
            if slot
                .opened
                .as_ref()
                .is_some_and(|lease| lease.strong_count() != 0)
            {
                return Err(ProfileRegistryErrorV1::Busy);
            }
            let witness = Self(Rc::new(Lease {
                shared: Rc::clone(&owner.shared),
                id,
                selected,
                deadline,
                started: Cell::new(false),
                ready: Cell::new(false),
            }));
            slot.opened = Some(Rc::downgrade(&witness.0));
            Ok((witness, slot.config.clone()))
        })
    }

    fn selected(&self, state: &State) -> Result<()> {
        if state.selection(self.0.id)? != Some(self.0.selected) {
            return Err(LOST);
        }
        let slot = state.slots[self.0.selected.slot.index()]
            .as_ref()
            .ok_or(LOST)?;
        let lease = slot
            .opened
            .as_ref()
            .and_then(std::rc::Weak::upgrade)
            .ok_or(LOST)?;
        if !Rc::ptr_eq(&lease, &self.0) {
            return Err(LOST);
        }
        Ok(())
    }

    fn timely(&self) -> Result<()> {
        if self.0.shared.active.get() && (self.0.ready.get() || Instant::now() < self.0.deadline) {
            Ok(())
        } else {
            Err(LOST)
        }
    }

    fn current(&self) -> Result<()> {
        let mut fence = Fence {
            shared: &self.0.shared,
            armed: true,
        };
        self.timely()?;
        self.0.shared.run(|state| self.selected(state))?;
        self.timely()?;
        fence.armed = false;
        Ok(())
    }

    pub(crate) fn check(&self) -> std::result::Result<(), LinuxStorageError> {
        self.current()
            .map_err(|_| LinuxStorageError::new(ErrorKind::RepositoryFenced, ErrorStage::Configure))
    }

    fn start(&self) -> Result<()> {
        self.current()?;
        if self.0.started.replace(true) || self.0.ready.get() {
            self.0.shared.close();
            return Err(LOST);
        }
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        self.current()?;
        if !self.0.started.get() || self.0.ready.replace(true) {
            self.0.shared.close();
            return Err(LOST);
        }
        // The opening clock ends here, not the profile/owner fences. Native
        // lifecycle and fresh-auth deadlines remain the endpoint's obligation.
        self.current()?;
        if Instant::now() >= self.0.deadline {
            self.0.shared.close();
            return Err(LOST);
        }
        Ok(())
    }
}

impl NativeProfileAttachmentV1 {
    /// Open only this owner's currently selected, pinned `OpenExisting` store.
    ///
    /// Separate `profile-open-evidence` opt-in for trusted Rust endpoint code,
    /// never a GUI configuration/path API or proof of a human password check.
    /// Selection is reserved at invocation; the original opening deadline is
    /// capped at 30 seconds then, not on first poll. No creation, initialization,
    /// configuration getter or fallback is available. The native backend retains
    /// the exact lease and rechecks it at its existing custody/write boundaries.
    ///
    /// Registry/attachment loss, deselection or switching with a live repository
    /// fences ownership. Drop the repository before releasing its attachment.
    /// Drop is not an acknowledged native/bus cleanup result: a later attempt is
    /// still subject to the existing nonqueued writer/custody reservation checks.
    /// Cached anchor/recovery metadata and already returned values are not revoked.
    /// The caller must separately retain/drive session, human-authentication,
    /// private-output, cancellation and idle controls; this opens storage only.
    /// # Errors
    /// Wrong intent, concurrent opening, expired original deadline, changed
    /// owner/topology, uncertain custody or database state refuses. Cancellation
    /// after native work starts fences the registry; an unpolled future is inert
    /// apart from its bounded temporary selection reservation.
    pub fn open_selected_repository(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = Result<LinuxEncryptedRepository>> + use<> {
        let opening = Witness::begin(self, deadline.min(Instant::now() + OPEN_LIMIT));
        async move {
            let (witness, config) = opening?;
            witness.start()?;
            let backend = Backend::open_selected(config, witness.clone())
                .await
                .map_err(|_| LOST)?;
            witness.finish()?;
            Ok(LinuxEncryptedRepository { backend })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::tests::{Fixture, config, registry};
    use crate::{NativeProfileRegistryV1, ProfileSlotV1, SecretStoreHandle};
    use std::{fs, future::poll_fn, os::unix::fs::PermissionsExt, task::Poll};
    use wobbegong_secure_repository::{RepositoryProfile, SealedState};

    fn selected(registry: &NativeProfileRegistryV1) -> NativeProfileAttachmentV1 {
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        owner
    }

    fn reserve(owner: &NativeProfileAttachmentV1) -> Witness {
        Witness::begin(owner, Instant::now() + OPEN_LIMIT)
            .unwrap()
            .0
    }

    #[test]
    fn exact_selection_has_one_lease_without_blocking_other_slots() {
        let fixture = Fixture::new();
        let registry = registry(vec![
            (
                config(&fixture.file("one.db"), 1),
                ProfileSlotIntentV1::OpenExisting,
            ),
            (
                config(&fixture.file("two.db"), 2),
                ProfileSlotIntentV1::OpenExisting,
            ),
        ]);
        let owner = selected(&registry);
        let witness = reserve(&owner);
        assert!(matches!(
            Witness::begin(&owner, Instant::now() + OPEN_LIMIT),
            Err(ProfileRegistryErrorV1::Busy)
        ));
        let mut other = registry.attach().unwrap();
        assert_eq!(
            other.select(ProfileSlotV1::One),
            Err(ProfileRegistryErrorV1::Busy)
        );
        assert!(other.select(ProfileSlotV1::Two).is_ok());
        witness.current().unwrap();
        assert_eq!(owner.selection().unwrap(), Some(witness.0.selected));
        assert!(!registry.is_closed());
    }

    #[test]
    fn wrong_or_missing_selection_and_expired_request_cannot_open() {
        for intent in [
            ProfileSlotIntentV1::CreateNew,
            ProfileSlotIntentV1::ResumeInitialization,
        ] {
            let fixture = Fixture::new();
            let absent = fixture.path("absent.db");
            let registry = registry(vec![(config(&absent, 1), intent)]);
            let owner = selected(&registry);
            assert!(Witness::begin(&owner, Instant::now() + OPEN_LIMIT).is_err());
            assert!(!absent.exists());
            assert!(!fixture.path("absent.db.lock").exists());
        }
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::OpenExisting,
        )]);
        let owner = registry.attach().unwrap();
        assert!(Witness::begin(&owner, Instant::now() + OPEN_LIMIT).is_err());
        let registry = crate::profiles::tests::registry(vec![(
            config(&fixture.file("two.db"), 2),
            ProfileSlotIntentV1::OpenExisting,
        )]);
        let owner = selected(&registry);
        assert!(Witness::begin(&owner, Instant::now()).is_err());
        assert!(!registry.is_closed());
        assert!(!fixture.path("two.db.lock").exists());
    }

    #[test]
    fn all_unpolled_copies_must_drop_before_selection_can_be_reused() {
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::OpenExisting,
        )]);
        let mut owner = selected(&registry);
        let witness = reserve(&owner);
        let copy = witness.clone();
        drop(witness);
        assert!(matches!(
            Witness::begin(&owner, Instant::now() + OPEN_LIMIT),
            Err(ProfileRegistryErrorV1::Busy)
        ));
        drop(copy);
        owner.deselect().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        reserve(&owner).current().unwrap();
        assert!(!registry.is_closed());
    }

    #[test]
    fn selection_release_switch_and_owner_loss_fence_live_lease() {
        for action in 0..4 {
            let fixture = Fixture::new();
            let mut registry = registry(vec![
                (
                    config(&fixture.file("one.db"), 1),
                    ProfileSlotIntentV1::OpenExisting,
                ),
                (
                    config(&fixture.file("two.db"), 2),
                    ProfileSlotIntentV1::OpenExisting,
                ),
            ]);
            let mut owner = selected(&registry);
            let witness = reserve(&owner);
            match action {
                0 => assert!(owner.deselect().is_err()),
                1 => assert!(owner.select(ProfileSlotV1::Two).is_err()),
                2 => owner.close(),
                _ => registry.close(),
            }
            assert!(witness.current().is_err());
            assert!(registry.is_closed());
            assert!(owner.select(ProfileSlotV1::One).is_err());
        }
    }

    #[test]
    fn target_or_unrelated_substitution_and_permissions_refuse_without_repinning() {
        for action in 0..3 {
            let fixture = Fixture::new();
            let registry = registry(vec![
                (
                    config(&fixture.file("one.db"), 1),
                    ProfileSlotIntentV1::OpenExisting,
                ),
                (
                    config(&fixture.file("two.db"), 2),
                    ProfileSlotIntentV1::OpenExisting,
                ),
            ]);
            let owner = selected(&registry);
            let witness = reserve(&owner);
            if action == 2 {
                fs::set_permissions(fixture.path("one.db"), fs::Permissions::from_mode(0o644))
                    .unwrap();
            } else {
                let target = if action == 0 { "one.db" } else { "two.db" };
                fs::rename(fixture.path(target), fixture.path("retained.db")).unwrap();
                fixture.file(target);
            }
            assert!(witness.current().is_err());
            assert!(registry.is_closed());
        }
    }

    #[test]
    fn started_cancellation_and_double_completion_are_not_clean_retirement() {
        for complete in [false, true] {
            let fixture = Fixture::new();
            let registry = registry(vec![(
                config(&fixture.file("one.db"), 1),
                ProfileSlotIntentV1::OpenExisting,
            )]);
            let owner = selected(&registry);
            let witness = reserve(&owner);
            witness.start().unwrap();
            if complete {
                // Private state predicate only; this is not native opening proof.
                witness.finish().unwrap();
                assert!(witness.finish().is_err());
            }
            drop(witness);
            assert!(registry.is_closed());
        }
    }

    #[tokio::test]
    async fn public_future_reserves_at_invocation_and_never_renews_expiry() {
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::OpenExisting,
        )]);
        let owner = selected(&registry);
        let future = owner.open_selected_repository(Instant::now() + Duration::from_millis(20));
        assert!(matches!(
            Witness::begin(&owner, Instant::now() + OPEN_LIMIT),
            Err(ProfileRegistryErrorV1::Busy)
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(future.await.is_err());
        assert!(registry.is_closed());
        assert!(!fixture.path("one.db.lock").exists());
    }

    #[test]
    fn unpolled_public_open_is_bounded_and_has_no_native_effects() {
        let fixture = Fixture::new();
        let registry = registry(vec![(
            config(&fixture.file("one.db"), 1),
            ProfileSlotIntentV1::OpenExisting,
        )]);
        let owner = selected(&registry);
        let future = owner.open_selected_repository(Instant::now() + OPEN_LIMIT * 10);
        let retained = owner.shared.state.borrow();
        let lease = retained.as_ref().unwrap().slots[0]
            .as_ref()
            .unwrap()
            .opened
            .as_ref()
            .unwrap()
            .upgrade()
            .unwrap();
        assert!(lease.deadline <= Instant::now() + OPEN_LIMIT);
        drop(retained);
        drop(lease);
        drop(future);
        assert!(!registry.is_closed());
        reserve(&owner).current().unwrap();
        assert!(!fixture.path("one.db.lock").exists());
    }

    async fn native_config(name: &str, custody: bool) -> Option<NativeRepositoryConfig> {
        let root = crate::platform::profile_creation_test_root()?;
        let config = NativeRepositoryConfig::new(
            root.join(name),
            SecretStoreHandle::generate().unwrap(),
            RepositoryProfile::new(1, 1).unwrap(),
        )
        .unwrap();
        let repository = if custody {
            LinuxEncryptedRepository::create_custodied(config.clone()).await
        } else {
            LinuxEncryptedRepository::create(config.clone()).await
        }
        .unwrap();
        drop(repository);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
        Some(config)
    }

    fn native_registry(config: &NativeRepositoryConfig) -> NativeProfileRegistryV1 {
        registry(vec![(config.clone(), ProfileSlotIntentV1::OpenExisting)])
    }

    #[tokio::test]
    async fn live_selected_roundtrip_retains_custody_and_fences_owner_loss_when_requested() {
        let Some(config) = native_config("profile-open-roundtrip.db", true).await else {
            return;
        };
        let mut before = LinuxEncryptedRepository::open(config.clone())
            .await
            .unwrap();
        let fingerprint = before
            .with_endpoint_wrapping_keys(before.anchor(), |_, keys| {
                <[u8; 32]>::from(sha2::Sha256::digest(keys[0]))
            })
            .await
            .unwrap();
        drop(before);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
        let registry = native_registry(&config);
        let mut owner = selected(&registry);
        let mut store = owner
            .open_selected_repository(Instant::now() + OPEN_LIMIT)
            .await
            .unwrap();
        let observed = store
            .with_endpoint_wrapping_keys(store.anchor(), |_, keys| {
                <[u8; 32]>::from(sha2::Sha256::digest(keys[0]))
            })
            .await
            .unwrap();
        assert!(
            observed == fingerprint,
            "fixture custody changed across selected opening"
        );
        let payload = SealedState::from_sealed_bytes(&[7; 40]).unwrap();
        let committed = store.commit_sealed(store.anchor(), &payload).await.unwrap();
        assert!(
            store
                .read_sealed(committed.anchor().generation())
                .unwrap()
                .is_some()
        );
        assert!(
            owner
                .open_selected_repository(Instant::now() + OPEN_LIMIT)
                .await
                .is_err()
        );
        assert!(!registry.is_closed());
        drop(store);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
        let mut reopened = owner
            .open_selected_repository(Instant::now() + OPEN_LIMIT)
            .await
            .unwrap();
        assert!(
            reopened
                .read_sealed(committed.anchor().generation())
                .unwrap()
                .is_some()
        );
        owner.close();
        assert!(registry.is_closed());
        assert!(
            reopened
                .read_sealed(committed.anchor().generation())
                .is_err()
        );
        assert!(
            reopened
                .commit_sealed(reopened.anchor(), &payload)
                .await
                .is_err()
        );
        drop(reopened);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
    }

    #[tokio::test]
    async fn live_revocation_inside_key_borrow_discards_result_when_requested() {
        let Some(config) = native_config("profile-open-reentrant.db", true).await else {
            return;
        };
        let mut registry = native_registry(&config);
        let owner = selected(&registry);
        let mut store = owner
            .open_selected_repository(Instant::now() + OPEN_LIMIT)
            .await
            .unwrap();
        let called = Cell::new(false);
        let result = store
            .with_endpoint_wrapping_keys(store.anchor(), |_, _| {
                called.set(true);
                registry.close();
                17_u8
            })
            .await;
        assert!(called.get());
        assert!(result.is_err());
        assert!(store.contract_model().is_err());
        drop(store);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
    }

    #[tokio::test]
    async fn live_startup_revocation_cancellation_and_expiry_refuse_when_requested() {
        for (name, action) in [
            ("profile-open-revoked.db", 0),
            ("profile-open-cancelled.db", 1),
            ("profile-open-expired.db", 2),
        ] {
            let Some(config) = native_config(name, true).await else {
                return;
            };
            let mut registry = native_registry(&config);
            let owner = selected(&registry);
            let duration = if action == 2 {
                Duration::from_millis(200)
            } else {
                OPEN_LIMIT
            };
            let mut future = Box::pin(owner.open_selected_repository(Instant::now() + duration));
            assert!(
                poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );
            if action == 1 {
                drop(future);
            } else {
                if action == 2 {
                    tokio::time::sleep(duration).await;
                } else {
                    registry.close();
                }
                assert!(future.await.is_err());
            }
            assert!(registry.is_closed());
            crate::platform::profile_open_test_release(config.secret_handle()).await;
        }
    }

    #[tokio::test]
    async fn live_legacy_store_never_acquires_missing_custody_when_requested() {
        let Some(config) = native_config("profile-open-legacy.db", false).await else {
            return;
        };
        let registry = native_registry(&config);
        let owner = selected(&registry);
        assert!(
            owner
                .open_selected_repository(Instant::now() + OPEN_LIMIT)
                .await
                .is_err()
        );
        assert!(registry.is_closed());
        crate::platform::profile_open_test_release(config.secret_handle()).await;
        let mut ordinary = LinuxEncryptedRepository::open(config.clone())
            .await
            .unwrap();
        assert_eq!(
            ordinary
                .with_endpoint_wrapping_keys(ordinary.anchor(), |_, _| ())
                .await
                .unwrap_err()
                .code(),
            "WB-LNX-024"
        );
        drop(ordinary);
        crate::platform::profile_open_test_release(config.secret_handle()).await;
    }

    use sha2::Digest;
}
