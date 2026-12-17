//! Trusted Rust configuration ownership; never GUI registration or fresh auth.
use crate::NativeRepositoryConfig;
use std::{
    cell::{Cell, RefCell},
    fmt,
    rc::{Rc, Weak},
    sync::atomic::{AtomicBool, Ordering},
};

#[path = "profile_path.rs"]
mod path;

#[cfg(feature = "profile-creation-evidence")]
#[path = "profile_creation.rs"]
pub(crate) mod creation;

#[cfg(feature = "profile-initialization-evidence")]
#[path = "profile_initialization.rs"]
pub(crate) mod initialization;

#[cfg(feature = "profile-open-evidence")]
#[path = "profile_open.rs"]
pub(crate) mod open;

type Result<T> = std::result::Result<T, ProfileRegistryErrorV1>;
type Configured = [Option<(NativeRepositoryConfig, ProfileSlotIntentV1)>; 4];
static REGISTRY_LIVE: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
thread_local! {
    static REGISTRY_CHECKS: Cell<u32> = const { Cell::new(0) };
}

/// Content-free registry refusal; no path, custody handle or OS error string.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileRegistryErrorV1 {
    /// Owner, process, topology or namespace was lost, or construction refused.
    Unavailable,
    /// The ordinal is not configured in this exact registry.
    InvalidSlot,
    /// Another current attachment owns the requested selection lease.
    Busy,
    /// All four attachment slots are retained; no live owner is evicted.
    Limit,
}
impl fmt::Display for ProfileRegistryErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("native profile registry unavailable")
    }
}
impl std::error::Error for ProfileRegistryErrorV1 {}

/// Closed installed slot ordinal, not an issued client reference or authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ProfileSlotV1 {
    /// First configured slot.
    One = 1,
    /// Second configured slot.
    Two = 2,
    /// Third configured slot.
    Three = 3,
    /// Fourth configured slot.
    Four = 4,
}
impl ProfileSlotV1 {
    const fn index(self) -> usize {
        self as usize - 1
    }
    /// Ordinal for a future minimal view; not a wire token or native permit.
    #[must_use]
    pub const fn ordinal(self) -> u8 {
        self as u8
    }
}

/// Explicit trusted configuration intent, never inferred from a missing file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProfileSlotIntentV1 {
    /// Target must be absent. Registration creates no database, lock or secret.
    CreateNew,
    /// Existing or absent target is pinned as observed, without repairing it.
    ResumeInitialization,
    /// Target must be an existing private single-link regular file.
    OpenExisting,
}

/// Minimal selected configuration description; not proof of an unlocked store.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ProfileSelectionV1 {
    slot: ProfileSlotV1,
    intent: ProfileSlotIntentV1,
}
impl ProfileSelectionV1 {
    /// Current ordinal in this registry, not transferable client authority.
    #[must_use]
    pub const fn slot(self) -> ProfileSlotV1 {
        self.slot
    }
    /// Explicit registered or owned-transition intent, never an inferred mode.
    #[must_use]
    pub const fn intent(self) -> ProfileSlotIntentV1 {
        self.intent
    }
}
impl fmt::Debug for ProfileSelectionV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProfileSelectionV1([redacted])")
    }
}

struct Slot {
    config: NativeRepositoryConfig,
    intent: ProfileSlotIntentV1,
    pin: path::Pin,
    owner: Option<u64>,
    #[cfg(feature = "profile-creation-evidence")]
    creation: Option<creation::Phase>,
    #[cfg(feature = "profile-initialization-evidence")]
    initializing: bool,
    #[cfg(feature = "profile-open-evidence")]
    opened: Option<Weak<open::Lease>>,
}
impl Slot {
    fn pin_intent(&self) -> ProfileSlotIntentV1 {
        #[cfg(feature = "profile-creation-evidence")]
        if self.creation == Some(creation::Phase::FileBound) {
            return ProfileSlotIntentV1::OpenExisting;
        }
        self.intent
    }
}
struct Attachment {
    id: u64,
    selected: Option<ProfileSlotV1>,
    // Checked local lifetime counter, not a profile ID or authorization token.
    // Equal descriptions after release/reselection must not revive old work.
    selection_revision: u64,
}
struct State {
    scope: path::Scope,
    slots: [Option<Slot>; 4],
    attachments: [Option<Attachment>; 4],
    next_attachment: Option<u64>,
}
impl State {
    fn new(configured: Configured) -> Result<Self> {
        let scope = path::Scope::new()?;
        let mut slots: [Option<Slot>; 4] = std::array::from_fn(|_| None);
        for (i, input) in configured.into_iter().enumerate() {
            let Some((config, intent)) = input else {
                continue;
            };
            let pin = path::Pin::new(&scope, config.database_path(), intent)?;
            for other in slots.iter().flatten() {
                if config.secret_handle() == other.config.secret_handle()
                    || pin.aliases(
                        &other.pin,
                        config.database_path(),
                        other.config.database_path(),
                    )
                {
                    return Err(ProfileRegistryErrorV1::Unavailable);
                }
            }
            slots[i] = Some(Slot {
                config,
                intent,
                pin,
                owner: None,
                #[cfg(feature = "profile-creation-evidence")]
                creation: None,
                #[cfg(feature = "profile-initialization-evidence")]
                initializing: false,
                #[cfg(feature = "profile-open-evidence")]
                opened: None,
            });
        }
        let state = Self {
            scope,
            slots,
            attachments: std::array::from_fn(|_| None),
            next_attachment: Some(1),
        };
        state.check()?;
        Ok(state)
    }
    fn check(&self) -> Result<()> {
        #[cfg(test)]
        REGISTRY_CHECKS.with(|checks| checks.set(checks.get().saturating_add(1)));
        // Each configured pin checks scope before walking the current path and
        // again after the complete traversal. The last pin's trailing scope
        // check therefore fences the complete registry observation; keep a
        // separate check only for an empty registry.
        if !self.slots.iter().any(Option::is_some) {
            self.scope.check()?;
        }
        for slot in self.slots.iter().flatten() {
            slot.pin
                .check(&self.scope, slot.config.database_path(), slot.pin_intent())?;
        }
        Ok(())
    }
    fn configured(&self) -> [bool; 4] {
        std::array::from_fn(|i| self.slots[i].is_some())
    }
    fn index(&self, id: u64) -> Result<usize> {
        self.attachments
            .iter()
            .position(|a| a.as_ref().is_some_and(|a| a.id == id))
            .ok_or(ProfileRegistryErrorV1::Unavailable)
    }
    fn deselect(&mut self, i: usize) -> Result<()> {
        let attachment = self.attachments[i]
            .as_mut()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        #[cfg(feature = "profile-open-evidence")]
        if let Some(selected) = attachment.selected
            && self.slots[selected.index()]
                .as_ref()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?
                .opened
                .as_ref()
                .is_some_and(|lease| lease.strong_count() != 0)
        {
            // A live native repository cannot silently outlive release/reselect.
            // Shared::run irreversibly fences all owners on this refusal.
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        if attachment.selected.is_some() {
            attachment.selection_revision = attachment
                .selection_revision
                .checked_add(1)
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        }
        if let Some(selected) = attachment.selected.take() {
            let slot = self.slots[selected.index()]
                .as_mut()
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            if slot.owner != Some(attachment.id) {
                return Err(ProfileRegistryErrorV1::Unavailable);
            }
            slot.owner = None;
        }
        Ok(())
    }
    fn select(&mut self, id: u64, selected: ProfileSlotV1) -> Result<ProfileSelectionV1> {
        let i = self.index(id)?;
        if self.attachments[i]
            .as_ref()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?
            .selected
            != Some(selected)
        {
            // No native controller is exported here. Switching first retires the
            // old selection; the optional opened-store lease must already be gone.
            self.deselect(i)?;
        }
        let slot = self.slots[selected.index()]
            .as_mut()
            .ok_or(ProfileRegistryErrorV1::InvalidSlot)?;
        #[cfg(feature = "profile-creation-evidence")]
        if slot.creation.is_some() {
            return Err(ProfileRegistryErrorV1::Busy);
        }
        #[cfg(feature = "profile-initialization-evidence")]
        if slot.initializing {
            return Err(ProfileRegistryErrorV1::Busy);
        }
        if slot.owner.is_some_and(|owner| owner != id) {
            return Err(ProfileRegistryErrorV1::Busy);
        }
        let attachment = self.attachments[i]
            .as_mut()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        if attachment.selected != Some(selected) {
            attachment.selection_revision = attachment
                .selection_revision
                .checked_add(1)
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        }
        slot.owner = Some(id);
        attachment.selected = Some(selected);
        Ok(ProfileSelectionV1 {
            slot: selected,
            intent: slot.intent,
        })
    }
    fn selection(&self, id: u64) -> Result<Option<ProfileSelectionV1>> {
        let attachment = self.attachments[self.index(id)?]
            .as_ref()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        let Some(selected) = attachment.selected else {
            return Ok(None);
        };
        let slot = self.slots[selected.index()]
            .as_ref()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        if slot.owner != Some(id) {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        #[cfg(feature = "profile-creation-evidence")]
        if slot.creation.is_some() {
            return Err(ProfileRegistryErrorV1::Busy);
        }
        #[cfg(feature = "profile-initialization-evidence")]
        if slot.initializing {
            return Err(ProfileRegistryErrorV1::Busy);
        }
        Ok(Some(ProfileSelectionV1 {
            slot: selected,
            intent: slot.intent,
        }))
    }
}

struct Shared {
    active: Cell<bool>,
    state: RefCell<Option<State>>,
    singleton: bool,
}
struct Fence<'a> {
    shared: &'a Shared,
    armed: bool,
}
impl Drop for Fence<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.close();
        }
    }
}
impl Shared {
    fn close(&self) {
        self.active.set(false);
        if let Ok(mut state) = self.state.try_borrow_mut() {
            *state = None;
        }
    }
    fn run<T>(&self, work: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
        let mut fence = Fence {
            shared: self,
            armed: true,
        };
        if !self.active.get() {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        let result = {
            let mut state = self
                .state
                .try_borrow_mut()
                .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
            let state = state.as_mut().ok_or(ProfileRegistryErrorV1::Unavailable)?;
            state.check()?;
            let value = work(state);
            state.check()?;
            value
        };
        if !matches!(&result, Err(ProfileRegistryErrorV1::Unavailable)) {
            fence.armed = false;
        }
        result
    }
}
impl Drop for Shared {
    fn drop(&mut self) {
        if self.singleton {
            REGISTRY_LIVE.store(false, Ordering::Release);
        }
    }
}

/// Process-local, thread-bound owner of at most four trusted profile configs.
///
/// The caller must be the future trusted launcher/core, never a GUI path parser.
/// Filesystem pinning is not ciphertext, Secret Service or human authentication.
/// This type exports no config, native handle, key or operation dispatch method.
pub struct NativeProfileRegistryV1 {
    shared: Rc<Shared>,
}
impl NativeProfileRegistryV1 {
    /// Consume four fixed optional slots without opening a keyring or store.
    ///
    /// Configurations retain exact path, custody handle, schema/profile and intent.
    /// All paths are bounded, component-walked without symlinks and descriptor-
    /// pinned. Missing files never select a creation/restore mode implicitly.
    /// # Errors
    /// Existing registry/stale attachment, duplicate custody/path/sidecar alias,
    /// unsafe or substituted topology, credentials/namespaces or I/O refusal.
    pub fn new(configured: Configured) -> Result<Self> {
        REGISTRY_LIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| ProfileRegistryErrorV1::Unavailable)?;
        Self::construct(configured, true)
    }
    fn construct(configured: Configured, singleton: bool) -> Result<Self> {
        // Allocate the singleton owner before fallible pinning, so every failed
        // constructor releases its reservation and consumes all caller inputs.
        let shared = Rc::new(Shared {
            active: Cell::new(true),
            state: RefCell::new(None),
            singleton,
        });
        *shared.state.borrow_mut() = Some(State::new(configured)?);
        Ok(Self { shared })
    }
    #[cfg(test)]
    fn test_isolated(configured: Configured) -> Result<Self> {
        Self::construct(configured, false)
    }
    /// Minimal configured ordinals; no identity, account label or storage path.
    /// # Errors
    /// Any observed owner/topology/scope loss closes the complete registry.
    pub fn configured_slots(&self) -> Result<[bool; 4]> {
        self.shared.run(|s| Ok(s.configured()))
    }
    /// Allocate one of four internal attachment leases, with a never-reused ID.
    /// This does not admit a GUI process or mint a wire attachment/reference.
    /// # Errors
    /// Full capacity returns Limit; loss or ID exhaustion closes without eviction.
    pub fn attach(&self) -> Result<NativeProfileAttachmentV1> {
        let id = self.shared.run(|state| {
            let i = state
                .attachments
                .iter()
                .position(Option::is_none)
                .ok_or(ProfileRegistryErrorV1::Limit)?;
            let id = state
                .next_attachment
                .ok_or(ProfileRegistryErrorV1::Unavailable)?;
            state.next_attachment = id.checked_add(1);
            state.attachments[i] = Some(Attachment {
                id,
                selected: None,
                selection_revision: 0,
            });
            Ok(id)
        })?;
        Ok(NativeProfileAttachmentV1 {
            shared: Rc::clone(&self.shared),
            id,
            closed: false,
        })
    }
    /// Revoke every selection and drop all retained configs/pins, not disk data.
    /// Stale attachment owners keep the singleton reserved until they are dropped.
    pub fn close(&mut self) {
        self.shared.close();
    }
    /// Observed closure only; operations recheck actual scope and filesystem pins.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        !self.shared.active.get()
    }
}
impl Drop for NativeProfileRegistryV1 {
    fn drop(&mut self) {
        self.shared.close();
    }
}
impl fmt::Debug for NativeProfileRegistryV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileRegistryV1([redacted])")
    }
}

/// Exclusive configuration selection inside one live registry, not native auth.
/// Neither the registry nor this owner can expose a config for opening a store.
pub struct NativeProfileAttachmentV1 {
    shared: Rc<Shared>,
    id: u64,
    closed: bool,
}
impl NativeProfileAttachmentV1 {
    /// Observe this exact attachment after ownership moves, without retaining it.
    /// The observer cannot select/deselect, keep a lease alive, reveal a config
    /// or authenticate a native session. It becomes unavailable on owner loss.
    /// # Errors
    /// Refuses closed/stale ownership or changed scope/filesystem pins.
    pub fn observe_lifetime(&self) -> Result<NativeProfileAttachmentWatchV1> {
        self.run(|_, _| Ok(()))?;
        Ok(NativeProfileAttachmentWatchV1 {
            shared: Rc::downgrade(&self.shared),
            id: self.id,
        })
    }

    fn run<T>(&self, work: impl FnOnce(&mut State, u64) -> Result<T>) -> Result<T> {
        if self.closed {
            return Err(ProfileRegistryErrorV1::Unavailable);
        }
        self.shared.run(|state| {
            state.index(self.id)?;
            work(state, self.id)
        })
    }
    /// Minimal configured ordinal availability, not custody/keyring readiness.
    /// # Errors
    /// Closed/stale owner or any observed scope/topology loss refuses.
    pub fn configured_slots(&self) -> Result<[bool; 4]> {
        self.run(|state, _| Ok(state.configured()))
    }
    /// Select a configured ordinal through an exclusive internal lease.
    ///
    /// A failed switch leaves this attachment unselected; it never falls back.
    /// With `profile-open-evidence`, releasing a live opened-store lease instead
    /// fences the registry; drop that repository before switching selections.
    /// No controller exists here: native cleanup/authorization must be joined
    /// before a future API may dispatch operations using the retained config.
    /// # Errors
    /// Unconfigured target, conflicting owner or observed owner/topology loss.
    pub fn select(&mut self, slot: ProfileSlotV1) -> Result<ProfileSelectionV1> {
        self.run(|state, id| state.select(id, slot))
    }
    /// Revalidated current selection description, not an unlocked lifecycle state.
    /// # Errors
    /// Closed/stale owner, topology or credential/namespace loss refuses.
    pub fn selection(&self) -> Result<Option<ProfileSelectionV1>> {
        self.run(|state, id| state.selection(id))
    }
    /// Release this configuration lease only; no native cleanup ACK is implied.
    /// # Errors
    /// Scope/topology or owner loss refuses and revokes the registry.
    pub fn deselect(&mut self) -> Result<()> {
        self.run(|state, id| state.deselect(state.index(id)?))
    }
    /// Release this attachment/selection; does not delete a store or secret.
    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let _ = self.shared.run(|state| {
            let i = state.index(self.id)?;
            state.deselect(i)?;
            state.attachments[i] = None;
            Ok(())
        });
    }
    /// Observed local/global closure, not asynchronous erasure or native cleanup.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed || !self.shared.active.get()
    }
}
impl Drop for NativeProfileAttachmentV1 {
    fn drop(&mut self) {
        self.close();
    }
}
impl fmt::Debug for NativeProfileAttachmentV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAttachmentV1([redacted])")
    }
}

/// Content-free observation of one live attachment, not native/source authority.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NativeProfileAttachmentObservationV1 {
    configured: [bool; 4],
    selection: Option<ProfileSelectionV1>,
    selection_revision: u64,
}
impl NativeProfileAttachmentObservationV1 {
    /// Exact configured ordinals; no paths, labels, keys or custody handles.
    #[must_use]
    pub const fn configured_slots(self) -> [bool; 4] {
        self.configured
    }
    /// Currently selected configuration only, not an unlocked lifecycle proof.
    #[must_use]
    pub const fn selection(self) -> Option<ProfileSelectionV1> {
        self.selection
    }
    /// Local revision of this exact attachment's selection lifetime, not authority.
    /// Starts at zero and advances on actual selection/release, including release
    /// before a failed switch. Repeating an unchanged selection/no-op deselect
    /// does not advance it. Exhaustion closes the registry instead of wrapping.
    /// Compare only together with the exact live watch/owner; never serialize or
    /// treat matching revisions in different attachments as the same lifetime.
    #[must_use]
    pub const fn selection_revision(self) -> u64 {
        self.selection_revision
    }
}
impl fmt::Debug for NativeProfileAttachmentObservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAttachmentObservationV1([redacted])")
    }
}

/// Weak, thread-bound observation of the original uncloneable attachment.
///
/// This does not retain registry/attachment ownership or the singleton lease.
/// No configuration, mutable owner, native permission or fresh-auth result can
/// be obtained. Every observation rechecks actual scope and filesystem pins.
/// A stale watch refuses without revoking unrelated live attachments.
pub struct NativeProfileAttachmentWatchV1 {
    shared: Weak<Shared>,
    id: u64,
}
impl NativeProfileAttachmentWatchV1 {
    /// Compare only the original attachment allocation and local closed flag.
    ///
    /// This performs no observation, filesystem validation or lifetime check.
    /// A match is not freshness, authentication or authorization: the caller
    /// must independently validate this watch before using its owner.
    #[must_use]
    pub fn matches_owner_identity(&self, owner: &NativeProfileAttachmentV1) -> bool {
        !owner.closed
            && self.id == owner.id
            && Weak::ptr_eq(&self.shared, &Rc::downgrade(&owner.shared))
    }

    /// Observe only the exact original live attachment; IDs are never reused.
    /// # Errors
    /// Owner/registry loss, topology/scope changes or invariant uncertainty.
    pub fn observe(&self) -> Result<NativeProfileAttachmentObservationV1> {
        let shared = self
            .shared
            .upgrade()
            .ok_or(ProfileRegistryErrorV1::Unavailable)?;
        shared
            .run(|state| {
                // Expected stale-owner loss is outside Shared::run's fail-closed
                // invariant error path: a read-only stale watch must not revoke peers.
                if !state.attachments.iter().flatten().any(|a| a.id == self.id) {
                    return Ok(None);
                }
                Ok(Some(NativeProfileAttachmentObservationV1 {
                    configured: state.configured(),
                    selection: state.selection(self.id)?,
                    selection_revision: state.attachments[state.index(self.id)?]
                        .as_ref()
                        .ok_or(ProfileRegistryErrorV1::Unavailable)?
                        .selection_revision,
                }))
            })?
            .ok_or(ProfileRegistryErrorV1::Unavailable)
    }

    /// Revalidate that a returned owner is this watch's original attachment.
    /// No path/ordinal equality, replacement attachment or new registry suffices.
    /// This checks ownership identity, not cleanup or native authorization.
    /// # Errors
    /// Either owner is stale, closed or has lost its pinned registry scope.
    pub fn observes_owner(&self, owner: &NativeProfileAttachmentV1) -> Result<bool> {
        self.observe()?;
        if self.id == owner.id && Weak::ptr_eq(&self.shared, &Rc::downgrade(&owner.shared)) {
            // observe() just checked this exact registry entry, selection and
            // full topology before/after the read. These thread-bound owners
            // cannot change their local identity/closed flag across this
            // callback-free synchronous comparison. Keep the local refusal,
            // but do not walk the same registry a second time. No check is
            // cached across calls or reused for a different owner.
            return if owner.closed {
                Err(ProfileRegistryErrorV1::Unavailable)
            } else {
                Ok(true)
            };
        }
        owner.run(|_, _| Ok(()))?;
        Ok(false)
    }
}
impl fmt::Debug for NativeProfileAttachmentWatchV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileAttachmentWatchV1([redacted])")
    }
}

#[cfg(test)]
#[path = "profile_watch_tests.rs"]
mod watch_tests;

#[cfg(test)]
#[path = "profile_tests.rs"]
mod tests;

#[cfg(test)]
mod owner_tests {
    use super::*;

    fn empty() -> NativeProfileRegistryV1 {
        NativeProfileRegistryV1::test_isolated(std::array::from_fn(|_| None)).unwrap()
    }

    #[test]
    fn singleton_covers_failed_construction_closed_registry_and_stale_attachments() {
        let invalid = NativeRepositoryConfig::new(
            "/./synthetic-profile.db",
            crate::SecretStoreHandle::from_opaque_bytes([1; 32]).unwrap(),
            wobbegong_secure_repository::RepositoryProfile::new(1, 1).unwrap(),
        )
        .unwrap();
        let mut configured = std::array::from_fn(|_| None);
        configured[0] = Some((invalid, ProfileSlotIntentV1::CreateNew));
        assert!(matches!(
            NativeProfileRegistryV1::new(configured),
            Err(ProfileRegistryErrorV1::Unavailable)
        ));
        let mut registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
        let attachment = registry.attach().unwrap();
        let watch = attachment.observe_lifetime().unwrap();
        registry.close();
        assert!(registry.shared.state.borrow().is_none());
        assert!(matches!(
            NativeProfileRegistryV1::new(std::array::from_fn(|_| None)),
            Err(ProfileRegistryErrorV1::Unavailable)
        ));
        drop(registry);
        assert!(attachment.is_closed());
        assert!(matches!(
            NativeProfileRegistryV1::new(std::array::from_fn(|_| None)),
            Err(ProfileRegistryErrorV1::Unavailable)
        ));
        drop(attachment);
        let registry = NativeProfileRegistryV1::new(std::array::from_fn(|_| None)).unwrap();
        assert!(
            watch.shared.upgrade().is_none(),
            "weak watch retained singleton"
        );
        assert_eq!(watch.observe(), Err(ProfileRegistryErrorV1::Unavailable));
        assert_eq!(registry.configured_slots(), Ok([false; 4]));
    }

    #[test]
    fn attachment_ids_never_reuse_and_exhaustion_closes_without_wrap() {
        let registry = empty();
        let mut old = registry.attach().unwrap();
        let original = old.id;
        old.close();
        let current = registry.attach().unwrap();
        assert_ne!(original, current.id);
        assert_eq!(old.selection(), Err(ProfileRegistryErrorV1::Unavailable));
        assert_eq!(current.selection(), Ok(None));
        registry
            .shared
            .state
            .borrow_mut()
            .as_mut()
            .unwrap()
            .next_attachment = Some(u64::MAX);
        let last = registry.attach().unwrap();
        assert_eq!(last.id, u64::MAX);
        assert!(matches!(
            registry.attach(),
            Err(ProfileRegistryErrorV1::Unavailable)
        ));
        assert!(registry.is_closed());
        assert!(current.is_closed());
        assert!(last.is_closed());
        assert!(registry.shared.state.borrow().is_none());
    }

    #[test]
    fn capacity_refuses_before_consuming_ids_or_evicting_owners() {
        let registry = empty();
        let mut retained = Vec::new();
        for _ in 0..4 {
            retained.push(registry.attach().unwrap());
        }
        let next = registry
            .shared
            .state
            .borrow()
            .as_ref()
            .unwrap()
            .next_attachment;
        assert!(matches!(
            registry.attach(),
            Err(ProfileRegistryErrorV1::Limit)
        ));
        assert!(!registry.is_closed());
        assert_eq!(
            registry
                .shared
                .state
                .borrow()
                .as_ref()
                .unwrap()
                .next_attachment,
            next
        );
        assert!(retained.iter().all(|a| a.selection() == Ok(None)));
        retained[0].close();
        let fresh = registry.attach().unwrap();
        assert_eq!(Some(fresh.id), next);
    }

    #[test]
    fn unavailable_private_work_and_unwinding_revoke_and_drop_state() {
        for unwind in [false, true] {
            let registry = empty();
            let attachment = registry.attach().unwrap();
            if unwind {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    registry
                        .shared
                        .run::<()>(|_| panic!("synthetic registry interruption"))
                }));
                assert!(result.is_err());
            } else {
                assert_eq!(
                    registry
                        .shared
                        .run::<()>(|_| Err(ProfileRegistryErrorV1::Unavailable)),
                    Err(ProfileRegistryErrorV1::Unavailable)
                );
            }
            assert!(registry.is_closed());
            assert!(attachment.is_closed());
            assert!(registry.shared.state.borrow().is_none());
        }
    }

    #[test]
    fn invalid_internal_attachment_owner_closes_the_entire_registry() {
        let registry = empty();
        let mut attachment = registry.attach().unwrap();
        attachment.id = 0;
        assert_eq!(
            attachment.selection(),
            Err(ProfileRegistryErrorV1::Unavailable)
        );
        assert!(registry.is_closed());
        assert!(registry.shared.state.borrow().is_none());
    }

    #[test]
    fn owners_are_not_duplicable_or_sendable_and_errors_are_content_free() {
        macro_rules! not_implemented {
            ($ty:ty, $bound:path) => {
                const _: fn() = || {
                    trait AmbiguousIfImplemented<A> {
                        fn probe() {}
                    }
                    impl<T> AmbiguousIfImplemented<()> for T {}
                    impl<T: $bound> AmbiguousIfImplemented<u8> for T {}
                    let _ = <$ty as AmbiguousIfImplemented<_>>::probe;
                };
            };
        }
        not_implemented!(NativeProfileRegistryV1, Clone);
        not_implemented!(NativeProfileRegistryV1, Copy);
        not_implemented!(NativeProfileRegistryV1, Send);
        not_implemented!(NativeProfileRegistryV1, Sync);
        not_implemented!(NativeProfileAttachmentV1, Clone);
        not_implemented!(NativeProfileAttachmentV1, Copy);
        not_implemented!(NativeProfileAttachmentV1, Send);
        not_implemented!(NativeProfileAttachmentV1, Sync);
        for error in [
            ProfileRegistryErrorV1::Unavailable,
            ProfileRegistryErrorV1::InvalidSlot,
            ProfileRegistryErrorV1::Busy,
            ProfileRegistryErrorV1::Limit,
        ] {
            assert_eq!(error.to_string(), "native profile registry unavailable");
        }
    }
}
