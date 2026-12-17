//! Actual retained buffers, not wire reference issuance or native authorization.
use core::{
    cell::{Cell, RefCell},
    fmt, mem,
    sync::atomic::{AtomicBool, Ordering},
};
use std::{
    rc::{Rc, Weak},
    sync::Arc,
    vec::Vec,
};
use zeroize::Zeroizing;

#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-client-attachment-evidence"
))]
#[path = "authentication_host_backing.rs"]
mod authentication_host;
#[cfg(all(
    feature = "linux-core-unlock-intent-evidence",
    feature = "linux-client-attachment-evidence"
))]
pub use authentication_host::CoreAuthenticationHostBackingV1;

#[cfg(feature = "linux-core-unlock-intent-evidence")]
#[path = "authentication_worker_backing.rs"]
mod authentication_worker;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub use authentication_worker::CoreAuthenticationWorkerLeaseV1;
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub(crate) use authentication_worker::WorkerCharge;

const ATTACHMENTS: usize = 4;
const ATTACHMENT_BYTES: usize = 1_048_576;
const GLOBAL_BYTES: usize = ATTACHMENTS * ATTACHMENT_BYTES;
const CONTROL_BYTES: usize = 8192;
const DATA_BYTES: usize = ATTACHMENT_BYTES - CONTROL_BYTES;
const DATA_SLOTS: usize = 512;
const CONTROL_SLOTS: usize = 3;
const SLOTS: usize = DATA_SLOTS + CONTROL_SLOTS + 1;
// Keep the fixed Control/Invalidation block partition unchanged.
const HANDLE_BYTES: usize = 512;
// Data handles are caller-retained values. The attachment/table allocation is
// charged once by its owner; each live or stale handle is charged at its actual
// in-memory size so repeated retired handles remain bounded without charging
// the shared owner allocation once per handle.
const DATA_HANDLE_BYTES: usize = mem::size_of::<RetainedBytesV1>();
const CONTROL_BLOCK_BYTES: usize = 2048 - HANDLE_BYTES;
const INVALIDATION_BYTES: usize = CONTROL_BLOCK_BYTES + HANDLE_BYTES;
static POOL_LIVE: AtomicBool = AtomicBool::new(false);

/// Closed storage refusal, without identifiers, content, allocation or OS details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageErrorV1 {
    /// Bounded byte/slot capacity or allocation could not be reserved.
    Capacity,
    /// Foreign, retired or otherwise noncurrent private handle.
    InvalidHandle,
    /// Owner loss, process change, reentrant conflict or exhausted generation.
    Unavailable,
}
impl fmt::Display for StorageErrorV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("secure-client retained storage unavailable")
    }
}
impl core::error::Error for StorageErrorV1 {}

/// Core-private memory class, not a wire record, authorization or effect label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BufferClassV1 {
    /// Ordinary request/snapshot/backing bytes; cannot borrow the control reserve.
    Data,
    /// Three independent bounded control-storage groups.
    Control,
    /// One separate storage group never lent to ordinary control or data.
    Invalidation,
}
impl BufferClassV1 {
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    fn range(self) -> core::ops::Range<usize> {
        match self {
            Self::Data => 0..DATA_SLOTS,
            Self::Control => DATA_SLOTS..DATA_SLOTS + CONTROL_SLOTS,
            Self::Invalidation => DATA_SLOTS + CONTROL_SLOTS..SLOTS,
        }
    }
    fn maximum(self) -> usize {
        if self == Self::Data {
            DATA_BYTES
        } else {
            CONTROL_BLOCK_BYTES
        }
    }
    fn budget(self) -> usize {
        match self {
            Self::Data => DATA_BYTES,
            Self::Control => CONTROL_BYTES - INVALIDATION_BYTES,
            Self::Invalidation => INVALIDATION_BYTES,
        }
    }
}

struct Global {
    active: Cell<bool>,
    process: Cell<u32>,
    bytes: Cell<usize>,
    classes: LocalBudget,
    attachments: Cell<usize>,
    reservation: Arc<PoolReservation>,
    owners: RefCell<[OwnerEntry; ATTACHMENTS]>,
}

#[derive(Default)]
struct OwnerEntry {
    // Drop the weak allocation reference before its shared allocation lease.
    owner: Weak<AttachmentState>,
    _allocation: Option<Rc<LocalBudget>>,
}
impl Global {
    fn check(&self) -> Result<(), StorageErrorV1> {
        if !self.active.get()
            || self.process.get() != std::process::id()
            || self.bytes.get() > GLOBAL_BYTES
            || self.attachments.get() > ATTACHMENTS
        {
            self.close();
            return Err(StorageErrorV1::Unavailable);
        }
        Ok(())
    }
    fn close(&self) {
        self.active.set(false);
        if let Ok(owners) = self.owners.try_borrow() {
            for owner in owners.iter() {
                if let Some(state) = owner.owner.upgrade() {
                    state.close();
                }
            }
        }
    }
}

// Feature-only, content-free capacity diagnostics for the supervised Linux
// integration campaigns. Bits describe every predicate that would refuse the
// requested Data charge; this helper never changes or reserves pool capacity.
#[cfg(all(
    feature = "linux-process-tests",
    feature = "linux-core-unlock-intent-evidence"
))]
fn data_capacity_refusal_mask(
    requested: usize,
    local_used: usize,
    global_used: usize,
    global_data_used: usize,
) -> usize {
    let mut mask = 0;
    match local_used.checked_add(requested) {
        None => mask |= 1,
        Some(total) if total > DATA_BYTES => mask |= 8,
        Some(_) => {}
    }
    match global_used.checked_add(requested) {
        None => mask |= 2,
        Some(total) if total > GLOBAL_BYTES => mask |= 16,
        Some(_) => {}
    }
    let class_limit = ATTACHMENTS * DATA_BYTES;
    match global_data_used.checked_add(requested) {
        None => mask |= 4,
        Some(total) if total > class_limit => mask |= 32,
        Some(_) => {}
    }
    mask
}
// A charged OS worker may survive the original main-thread owners. Its Send
// lease carries ONLY this exclusion reservation, never Rc/counters/authority.
struct PoolReservation {
    singleton: bool,
}
impl Drop for PoolReservation {
    fn drop(&mut self) {
        if self.singleton {
            POOL_LIVE.store(false, Ordering::Release);
        }
    }
}

#[derive(Default)]
struct LocalBudget {
    data: Cell<usize>,
    control: Cell<usize>,
    invalidation: Cell<usize>,
    // Every charge already retains this shared local ledger. Its last release
    // therefore follows all charged weak-owner handles, not just the owner value.
    allocation: OwnerAllocation,
}

#[derive(Default)]
struct OwnerAllocation {
    // A strong Global reference would cycle through the registered owner entry.
    global: Weak<Global>,
    amount: Cell<usize>,
    // Keep singleton exclusion even when the original Global is being destroyed.
    _reservation: Option<Arc<PoolReservation>>,
}
impl Drop for OwnerAllocation {
    fn drop(&mut self) {
        if let Some(global) = self.global.upgrade() {
            let amount = self.amount.get();
            match (
                global.bytes.get().checked_sub(amount),
                global.classes.data.get().checked_sub(amount),
            ) {
                (Some(bytes), Some(data)) => {
                    global.bytes.set(bytes);
                    global.classes.data.set(data);
                }
                _ => global.active.set(false),
            }
        }
    }
}

// The charge belongs to LocalBudget::allocation. This immutable size still
// participates in the original live-owner consistency and startup checks.
struct OwnerMetadata {
    amount: usize,
}
impl LocalBudget {
    fn counter(&self, class: BufferClassV1) -> &Cell<usize> {
        match class {
            BufferClassV1::Data => &self.data,
            BufferClassV1::Control => &self.control,
            BufferClassV1::Invalidation => &self.invalidation,
        }
    }
}

struct Charge {
    global: Rc<Global>,
    local: Rc<LocalBudget>,
    class: BufferClassV1,
    amount: usize,
}

// Private accounting for the request owner's actual typed table, not a public
// synthetic allocation permit. The owner retains this until its table drops.
#[cfg(feature = "linux-request-client-evidence")]
pub(crate) struct MetadataCharge(Charge);
#[cfg(feature = "linux-request-client-evidence")]
impl MetadataCharge {
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn decrease(&mut self, bytes: usize) -> Result<(), StorageErrorV1> {
        self.0.decrease(bytes)
    }

    pub(crate) fn increase(&mut self, bytes: usize) -> Result<(), StorageErrorV1> {
        self.0.increase(bytes)
    }
}
impl Charge {
    fn new(
        global: &Rc<Global>,
        local: &Rc<LocalBudget>,
        class: BufferClassV1,
        amount: usize,
    ) -> Result<Self, StorageErrorV1> {
        let mut value = Self {
            global: Rc::clone(global),
            local: Rc::clone(local),
            class,
            amount: 0,
        };
        value.increase(amount)?;
        Ok(value)
    }
    fn counter(&self) -> &Cell<usize> {
        self.local.counter(self.class)
    }
    fn increase(&mut self, amount: usize) -> Result<(), StorageErrorV1> {
        self.global.check()?;
        let bound = self.class.budget();
        let local = self
            .counter()
            .get()
            .checked_add(amount)
            .ok_or(StorageErrorV1::Capacity)?;
        let global = self
            .global
            .bytes
            .get()
            .checked_add(amount)
            .ok_or(StorageErrorV1::Capacity)?;
        let global_class = self
            .global
            .classes
            .counter(self.class)
            .get()
            .checked_add(amount)
            .ok_or(StorageErrorV1::Capacity)?;
        let total = self
            .amount
            .checked_add(amount)
            .ok_or(StorageErrorV1::Capacity)?;
        if local > bound || global > GLOBAL_BYTES || global_class > ATTACHMENTS * bound {
            return Err(StorageErrorV1::Capacity);
        }
        self.counter().set(local);
        self.global.bytes.set(global);
        self.global.classes.counter(self.class).set(global_class);
        self.amount = total;
        Ok(())
    }
    fn decrease(&mut self, amount: usize) -> Result<(), StorageErrorV1> {
        let local = self
            .counter()
            .get()
            .checked_sub(amount)
            .ok_or(StorageErrorV1::Unavailable)?;
        let global = self
            .global
            .bytes
            .get()
            .checked_sub(amount)
            .ok_or(StorageErrorV1::Unavailable)?;
        let global_class = self
            .global
            .classes
            .counter(self.class)
            .get()
            .checked_sub(amount)
            .ok_or(StorageErrorV1::Unavailable)?;
        let total = self
            .amount
            .checked_sub(amount)
            .ok_or(StorageErrorV1::Unavailable)?;
        self.counter().set(local);
        self.global.bytes.set(global);
        self.global.classes.counter(self.class).set(global_class);
        self.amount = total;
        Ok(())
    }
}
impl Drop for Charge {
    fn drop(&mut self) {
        match (
            self.counter().get().checked_sub(self.amount),
            self.global.bytes.get().checked_sub(self.amount),
            self.global
                .classes
                .counter(self.class)
                .get()
                .checked_sub(self.amount),
        ) {
            (Some(local), Some(global), Some(global_class)) => {
                self.counter().set(local);
                self.global.bytes.set(global);
                self.global.classes.counter(self.class).set(global_class);
            }
            _ => self.global.active.set(false),
        }
    }
}

struct Record {
    generation: u64,
    // Fields drop in declaration order: erase/deallocate before releasing charge.
    body: Zeroizing<Vec<u8>>,
    _charge: Charge,
}
enum Slot {
    Empty,
    Reserved(u64),
    Ready(Record),
}
impl Slot {
    fn generation(&self) -> Option<u64> {
        match self {
            Self::Empty => None,
            Self::Reserved(value) => Some(*value),
            Self::Ready(record) => Some(record.generation),
        }
    }
}

struct SlotTable {
    data: Vec<Slot>,
    control: [Slot; CONTROL_SLOTS],
    invalidation: Slot,
}
impl Default for SlotTable {
    fn default() -> Self {
        Self {
            data: Vec::new(),
            control: core::array::from_fn(|_| Slot::Empty),
            invalidation: Slot::Empty,
        }
    }
}
impl SlotTable {
    #[cfg(test)]
    fn capacity_bytes(&self) -> usize {
        self.data.capacity().saturating_mul(mem::size_of::<Slot>())
    }
    fn get(&self, index: usize) -> Option<&Slot> {
        if index < DATA_SLOTS {
            self.data.get(index)
        } else if index < DATA_SLOTS + CONTROL_SLOTS {
            self.control.get(index - DATA_SLOTS)
        } else if index < SLOTS {
            Some(&self.invalidation)
        } else {
            None
        }
    }
    fn get_mut(&mut self, index: usize) -> Option<&mut Slot> {
        if index < DATA_SLOTS {
            self.data.get_mut(index)
        } else if index < DATA_SLOTS + CONTROL_SLOTS {
            self.control.get_mut(index - DATA_SLOTS)
        } else if index < SLOTS {
            Some(&mut self.invalidation)
        } else {
            None
        }
    }
    #[cfg(any(test, feature = "linux-request-client-evidence"))]
    fn iter(&self) -> impl Iterator<Item = &Slot> {
        self.data
            .iter()
            .chain(self.control.iter())
            .chain(core::iter::once(&self.invalidation))
    }
    fn iter_mut(&mut self) -> impl Iterator<Item = &mut Slot> {
        self.data
            .iter_mut()
            .chain(self.control.iter_mut())
            .chain(core::iter::once(&mut self.invalidation))
    }
    fn find_empty(&self, class: BufferClassV1) -> Option<usize> {
        match class {
            BufferClassV1::Data => self
                .data
                .iter()
                .position(|slot| matches!(slot, Slot::Empty)),
            BufferClassV1::Control => self
                .control
                .iter()
                .position(|slot| matches!(slot, Slot::Empty))
                .map(|offset| DATA_SLOTS + offset),
            BufferClassV1::Invalidation => {
                matches!(self.invalidation, Slot::Empty).then_some(DATA_SLOTS + CONTROL_SLOTS)
            }
        }
    }
    fn grow(&mut self, class: BufferClassV1, charge: &mut Charge) -> Result<usize, StorageErrorV1> {
        if class != BufferClassV1::Data {
            return Err(StorageErrorV1::Capacity);
        }
        let current_len = self.data.len();
        let maximum = DATA_SLOTS;
        if current_len >= maximum {
            return Err(StorageErrorV1::Capacity);
        }
        let current_capacity = self.data.capacity();
        let target = if current_len < current_capacity {
            current_capacity.min(maximum)
        } else {
            current_capacity
                .max(1)
                .saturating_mul(2)
                .max(current_len + 1)
                .min(maximum)
        };
        let expected_delta = target
            .saturating_sub(current_capacity)
            .checked_mul(mem::size_of::<Slot>())
            .ok_or(StorageErrorV1::Capacity)?;
        charge.increase(expected_delta)?;
        if self
            .data
            .try_reserve_exact(target.saturating_sub(current_len))
            .is_err()
        {
            charge.decrease(expected_delta)?;
            return Err(StorageErrorV1::Capacity);
        }
        let actual_capacity = self.data.capacity();
        let actual_delta = actual_capacity
            .saturating_sub(current_capacity)
            .checked_mul(mem::size_of::<Slot>())
            .ok_or(StorageErrorV1::Capacity)?;
        if actual_delta > expected_delta {
            charge.increase(actual_delta - expected_delta)?;
        } else if expected_delta > actual_delta {
            charge.decrease(expected_delta - actual_delta)?;
        }
        while self.data.len() < target {
            self.data.push(Slot::Empty);
        }
        Ok(current_len)
    }
}
impl core::ops::Index<usize> for SlotTable {
    type Output = Slot;

    fn index(&self, index: usize) -> &Self::Output {
        self.get(index)
            .expect("slot index is outside its fixed class")
    }
}
impl core::ops::IndexMut<usize> for SlotTable {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        self.get_mut(index)
            .expect("slot index is outside its fixed class")
    }
}

struct AttachmentState {
    global: Rc<Global>,
    local: Rc<LocalBudget>,
    active: Cell<bool>,
    next: Cell<Option<u64>>,
    #[cfg(all(
        feature = "linux-core-unlock-intent-evidence",
        feature = "linux-client-attachment-evidence"
    ))]
    authentication_host_charge: Cell<Option<usize>>,
    // Slot indices remain fixed per class while each class's bounded table is
    // allocated only as its slots are used.
    records: RefCell<SlotTable>,
    // Declared after records so table allocations are freed before this charge.
    table_charge: RefCell<Charge>,
    metadata: OwnerMetadata,
}
impl AttachmentState {
    fn check(&self) -> Result<(), StorageErrorV1> {
        let accounted = self
            .metadata
            .amount
            .checked_add(self.table_charge.borrow().amount);
        if self.global.check().is_err()
            || !self.active.get()
            || accounted.is_none_or(|bytes| self.local.data.get() < bytes)
        {
            self.close();
            return Err(StorageErrorV1::Unavailable);
        }
        Ok(())
    }
    fn close(&self) {
        self.active.set(false);
        if let Ok(mut records) = self.records.try_borrow_mut() {
            for slot in records.iter_mut() {
                *slot = Slot::Empty;
            }
        }
    }
    fn remove(&self, index: usize, generation: u64) -> Result<(), StorageErrorV1> {
        let mut records = self.records.try_borrow_mut().map_err(|_| {
            self.active.set(false);
            StorageErrorV1::Unavailable
        })?;
        let slot = records
            .get_mut(index)
            .ok_or(StorageErrorV1::InvalidHandle)?;
        if slot.generation() != Some(generation) {
            return Err(StorageErrorV1::InvalidHandle);
        }
        *slot = Slot::Empty;
        Ok(())
    }
}
impl Drop for AttachmentState {
    fn drop(&mut self) {
        for slot in self.records.get_mut().iter_mut() {
            *slot = Slot::Empty;
        }
        if let Some(count) = self.global.attachments.get().checked_sub(1) {
            self.global.attachments.set(count);
        } else {
            self.global.active.set(false);
        }
        let pointer: *const Self = self;
        if let Ok(mut owners) = self.global.owners.try_borrow_mut() {
            for entry in owners.iter_mut() {
                if core::ptr::eq(entry.owner.as_ptr(), pointer) {
                    *entry = OwnerEntry::default();
                    break;
                }
            }
        }
        // A borrowed registry retains both its weak reference and its lease.
        // Replacement or Global destruction releases them in that order.
    }
}

struct OperationGuard {
    state: Rc<AttachmentState>,
    armed: bool,
}
impl Drop for OperationGuard {
    fn drop(&mut self) {
        if self.armed || !self.state.active.get() || self.state.global.check().is_err() {
            self.state.close();
        }
    }
}
struct Reservation {
    state: Rc<AttachmentState>,
    index: usize,
    generation: u64,
    armed: bool,
}
impl Drop for Reservation {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.state.remove(self.index, self.generation);
        }
    }
}

/// One process-local core storage pool; not a native profile/peer registry.
///
/// Four attachment owners share an actual four-MiB application budget. A second
/// public pool is refused while any owner or charged handle of the previous pool
/// is retained, including handles whose payloads were already retired.
/// Fixed Rust/allocator/kernel overhead is not a total-process-memory guarantee.
pub struct StoragePoolV1 {
    global: Rc<Global>,
}
impl StoragePoolV1 {
    #[cfg(test)]
    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn test_isolated() -> Self {
        Self::construct(false)
    }
    #[cfg(all(test, feature = "linux-request-client-evidence"))]
    pub(crate) fn test_usage(&self) -> (usize, usize) {
        (self.global.bytes.get(), self.global.attachments.get())
    }
    #[cfg(all(
        test,
        any(
            feature = "linux-core-session-evidence",
            feature = "linux-gui-peer-evidence"
        )
    ))]
    pub(crate) fn test_class_usage(&self) -> (usize, usize, usize) {
        (
            self.global.classes.data.get(),
            self.global.classes.control.get(),
            self.global.classes.invalidation.get(),
        )
    }
    /// Reserve the unique live pool in this process. No caller seed or permit.
    /// # Errors
    /// An existing pool (including closed owners and stale charged handles) refuses.
    pub fn new() -> Result<Self, StorageErrorV1> {
        POOL_LIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| StorageErrorV1::Unavailable)?;
        Ok(Self::construct(true))
    }
    fn construct(singleton: bool) -> Self {
        Self {
            global: Rc::new(Global {
                active: Cell::new(true),
                process: Cell::new(std::process::id()),
                bytes: Cell::new(0),
                classes: LocalBudget::default(),
                attachments: Cell::new(0),
                reservation: Arc::new(PoolReservation { singleton }),
                owners: RefCell::new(core::array::from_fn(|_| OwnerEntry::default())),
            }),
        }
    }
    /// Allocate one core-private attachment storage owner, never a GUI identity.
    /// # Errors
    /// More than four retained owners, byte/allocation failure or pool loss refuses.
    pub fn attach(&mut self) -> Result<AttachmentStorageV1, StorageErrorV1> {
        self.global.check()?;
        let index = self
            .global
            .owners
            .try_borrow()
            .map_err(|_| StorageErrorV1::Unavailable)?
            .iter()
            .position(|entry| entry.owner.strong_count() == 0)
            .ok_or(StorageErrorV1::Capacity)?;
        let count = self
            .global
            .attachments
            .get()
            .checked_add(1)
            .ok_or(StorageErrorV1::Capacity)?;
        if count > ATTACHMENTS {
            return Err(StorageErrorV1::Capacity);
        }
        let local = Rc::new(LocalBudget {
            allocation: OwnerAllocation {
                global: Rc::downgrade(&self.global),
                amount: Cell::new(0),
                _reservation: Some(Arc::clone(&self.global.reservation)),
            },
            ..LocalBudget::default()
        });
        // Charge the owner and empty table descriptors before allocation. Slot
        // backing is reserved and charged only when a class first needs capacity.
        let metadata = mem::size_of::<AttachmentState>() + mem::size_of::<LocalBudget>() + 128;
        let mut charge = Charge::new(&self.global, &local, BufferClassV1::Data, metadata)?;
        // Transfer the admitted charge once, without changing any counters.
        // Only the last shared allocation lease may refund these bytes.
        local.allocation.amount.set(charge.amount);
        charge.amount = 0;
        drop(charge);
        let table_charge = Charge::new(&self.global, &local, BufferClassV1::Data, 0)?;
        let state = Rc::new(AttachmentState {
            global: Rc::clone(&self.global),
            local,
            active: Cell::new(true),
            next: Cell::new(Some(1)),
            #[cfg(all(
                feature = "linux-core-unlock-intent-evidence",
                feature = "linux-client-attachment-evidence"
            ))]
            authentication_host_charge: Cell::new(None),
            records: RefCell::new(SlotTable::default()),
            table_charge: RefCell::new(table_charge),
            metadata: OwnerMetadata { amount: metadata },
        });
        self.global.attachments.set(count);
        self.global
            .owners
            .try_borrow_mut()
            .map_err(|_| StorageErrorV1::Unavailable)?[index] = OwnerEntry {
            owner: Rc::downgrade(&state),
            _allocation: Some(Rc::clone(&state.local)),
        };
        Ok(AttachmentStorageV1 {
            _allocation: Rc::clone(&state.local),
            state,
        })
    }
    /// Clear all owned buffers and permanently revoke this pool's attachments.
    /// Borrowed callbacks are cooperative; their return fence finishes clearing.
    pub fn close(&mut self) {
        self.global.close();
    }
}
impl Drop for StoragePoolV1 {
    fn drop(&mut self) {
        self.close();
    }
}

/// Non-cloneable storage owner; all copied bytes belong to its bounded table.
/// This does not create an admitted attachment, authorization or wire reference.
pub struct AttachmentStorageV1 {
    state: Rc<AttachmentState>,
    // The actual Rc owner allocation is deallocated before this lease drops.
    _allocation: Rc<LocalBudget>,
}
impl AttachmentStorageV1 {
    #[cfg(test)]
    pub(crate) fn test_table_capacity_bytes(&self) -> usize {
        self.state.records.borrow().capacity_bytes()
    }
    // Fixed renderer accounting only; no payload, new budget or output permit.
    #[cfg(feature = "linux-gui-peer-evidence")]
    pub(crate) fn reserve_gui_content_metadata(
        &mut self,
    ) -> Result<MetadataCharge, StorageErrorV1> {
        self.run(|state| {
            Charge::new(
                &state.global,
                &state.local,
                BufferClassV1::Data,
                crate::GuiContentBackingV1::LIMIT,
            )
            .map(MetadataCharge)
        })
    }
    // Fixed live-peer identity accounting, separate from content and pristine
    // construction. The request client enforces its once-only reservation.
    #[cfg(feature = "linux-gui-peer-evidence")]
    pub(crate) fn reserve_gui_source_metadata(&mut self) -> Result<MetadataCharge, StorageErrorV1> {
        self.run(|state| {
            Charge::new(
                &state.global,
                &state.local,
                BufferClassV1::Data,
                crate::GuiPeerSourceBindingV1::METADATA_BYTES,
            )
            .map(MetadataCharge)
        })
    }
    // Unlike the initial table reservation, this charge follows each actual
    // retained core work, including a cancelled handle not yet dropped by its owner.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn charge_core_work_metadata(
        &mut self,
        bytes: usize,
    ) -> Result<MetadataCharge, StorageErrorV1> {
        self.run(|state| {
            Charge::new(&state.global, &state.local, BufferClassV1::Data, bytes).map(MetadataCharge)
        })
    }
    #[cfg(feature = "linux-request-client-evidence")]
    pub(crate) fn reserve_client_metadata(
        &mut self,
        bytes: usize,
    ) -> Result<MetadataCharge, StorageErrorV1> {
        self.run(|state| {
            let metadata = state
                .metadata
                .amount
                .checked_add(state.table_charge.borrow().amount)
                .ok_or(StorageErrorV1::Capacity)?;
            // Only the fixed pre-custody host's still-held charge may precede
            // actual core construction. This is private accounting, not a new
            // arbitrary allocation allowance or a second core initialization.
            #[cfg(all(
                feature = "linux-core-unlock-intent-evidence",
                feature = "linux-client-attachment-evidence"
            ))]
            let metadata = metadata
                .checked_add(state.authentication_host_charge.get().unwrap_or(0))
                .ok_or(StorageErrorV1::Capacity)?;
            if state
                .records
                .borrow()
                .iter()
                .any(|slot| !matches!(slot, Slot::Empty))
                || state.local.data.get() != metadata
                || state.local.control.get() != 0
                || state.local.invalidation.get() != 0
            {
                return Err(StorageErrorV1::Unavailable);
            }
            Charge::new(&state.global, &state.local, BufferClassV1::Data, bytes).map(MetadataCharge)
        })
    }

    fn run<R>(
        &mut self,
        work: impl FnOnce(&Rc<AttachmentState>) -> Result<R, StorageErrorV1>,
    ) -> Result<R, StorageErrorV1> {
        let mut guard = OperationGuard {
            state: Rc::clone(&self.state),
            armed: true,
        };
        let result = (|| {
            self.state.check()?;
            let value = work(&self.state)?;
            self.state.check()?;
            Ok(value)
        })();
        guard.armed = false;
        result
    }
    /// Reserve bytes and a slot before initializing one immutable retained block.
    ///
    /// Actual Vec capacity is charged before the writer sees its zeroed slice.
    /// Writer refusal rolls back only this reservation; unwinding closes this
    /// attachment. The handle is available only after complete initialization.
    /// Control groups hold at most 1536 payload bytes plus 512 charged handle
    /// bytes; this is a 2048-byte storage group, not a wire frame limit.
    /// # Errors
    /// Capacity/allocation, writer refusal or owner loss returns no handle.
    pub fn capture(
        &mut self,
        class: BufferClassV1,
        length: usize,
        writer: impl FnOnce(&mut [u8]) -> Result<(), StorageErrorV1>,
    ) -> Result<RetainedBytesV1, StorageErrorV1> {
        self.run(|state| {
            if length > class.maximum() {
                return Err(StorageErrorV1::Capacity);
            }
            let generation = state.next.get().ok_or_else(|| {
                state.close();
                StorageErrorV1::Unavailable
            })?;
            state.next.set(generation.checked_add(1));
            let index = {
                let mut records = state.records.try_borrow_mut().map_err(|_| {
                    state.active.set(false);
                    StorageErrorV1::Unavailable
                })?;
                let index = if let Some(index) = records.find_empty(class) {
                    index
                } else {
                    let mut table_charge = state.table_charge.try_borrow_mut().map_err(|_| {
                        state.active.set(false);
                        StorageErrorV1::Unavailable
                    })?;
                    records.grow(class, &mut table_charge)?
                };
                *records.get_mut(index).ok_or(StorageErrorV1::Unavailable)? =
                    Slot::Reserved(generation);
                index
            };
            let mut reservation = Reservation {
                state: Rc::clone(state),
                index,
                generation,
                armed: true,
            };
            let handle_bytes = if class == BufferClassV1::Data {
                DATA_HANDLE_BYTES
            } else {
                HANDLE_BYTES
            };
            let handle_charge = Charge::new(&state.global, &state.local, class, handle_bytes)?;
            let mut charge = Charge::new(&state.global, &state.local, class, length)?;
            let mut body = Vec::new();
            body.try_reserve_exact(length)
                .map_err(|_| StorageErrorV1::Capacity)?;
            charge.increase(
                body.capacity()
                    .checked_sub(length)
                    .ok_or(StorageErrorV1::Unavailable)?,
            )?;
            body.resize(length, 0);
            let mut body = Zeroizing::new(body);
            writer(&mut body)?;
            state.check()?;
            let mut records = state.records.try_borrow_mut().map_err(|_| {
                state.active.set(false);
                StorageErrorV1::Unavailable
            })?;
            if records.get(index).and_then(Slot::generation) != Some(generation) {
                return Err(StorageErrorV1::Unavailable);
            }
            *records.get_mut(index).ok_or(StorageErrorV1::Unavailable)? = Slot::Ready(Record {
                generation,
                body,
                _charge: charge,
            });
            reservation.armed = false;
            Ok(RetainedBytesV1 {
                owner: Rc::downgrade(state),
                index,
                generation,
                _handle_charge: handle_charge,
            })
        })
    }
    /// Copy bytes only after reserving capacity; aliases are charged independently.
    /// # Errors
    /// Same capacity and ownership refusals as `capture`.
    pub fn copy_from(
        &mut self,
        class: BufferClassV1,
        bytes: &[u8],
    ) -> Result<RetainedBytesV1, StorageErrorV1> {
        self.capture(class, bytes.len(), |output| {
            output.copy_from_slice(bytes);
            Ok(())
        })
    }
    fn validate(
        state: &Rc<AttachmentState>,
        handle: &RetainedBytesV1,
    ) -> Result<(), StorageErrorV1> {
        if !Weak::ptr_eq(&handle.owner, &Rc::downgrade(state)) {
            return Err(StorageErrorV1::InvalidHandle);
        }
        Ok(())
    }
    /// Borrow one exact immutable block without exposing its allocation/identifier.
    /// Caller-made copies/effects cannot be erased or rolled back by this owner.
    /// # Errors
    /// Foreign/stale handles, callback refusal or observed owner loss refuses.
    pub fn with_bytes<R>(
        &mut self,
        handle: &RetainedBytesV1,
        reader: impl for<'a> FnOnce(&'a [u8]) -> Result<R, StorageErrorV1>,
    ) -> Result<R, StorageErrorV1> {
        self.run(|state| {
            Self::validate(state, handle)?;
            let records = state.records.try_borrow().map_err(|_| {
                state.active.set(false);
                StorageErrorV1::Unavailable
            })?;
            match records.get(handle.index) {
                Some(Slot::Ready(record)) if record.generation == handle.generation => {
                    reader(&record.body)
                }
                _ => Err(StorageErrorV1::InvalidHandle),
            }
        })
    }
    /// Remove a block before one callback; every callback outcome consumes it.
    /// # Errors
    /// A foreign/stale handle consumes nothing. Callback failure cannot restore it.
    pub fn consume<R>(
        &mut self,
        handle: &RetainedBytesV1,
        reader: impl for<'a> FnOnce(&'a [u8]) -> Result<R, StorageErrorV1>,
    ) -> Result<R, StorageErrorV1> {
        self.run(|state| {
            Self::validate(state, handle)?;
            let record = {
                let mut records = state.records.try_borrow_mut().map_err(|_| {
                    state.active.set(false);
                    StorageErrorV1::Unavailable
                })?;
                match records.get(handle.index) {
                    Some(Slot::Ready(record)) if record.generation == handle.generation => {}
                    _ => return Err(StorageErrorV1::InvalidHandle),
                }
                match mem::replace(&mut records[handle.index], Slot::Empty) {
                    Slot::Ready(record) => record,
                    _ => return Err(StorageErrorV1::Unavailable),
                }
            };
            // Its charge remains held throughout callback use, despite slot removal.
            reader(&record.body)
        })
    }
    /// Retire exactly this handle's storage, never a native resource or operation.
    /// # Errors
    /// Foreign, stale and lost owners refuse without touching another owner.
    pub fn release(&mut self, handle: &RetainedBytesV1) -> Result<(), StorageErrorV1> {
        self.run(|state| {
            Self::validate(state, handle)?;
            state.remove(handle.index, handle.generation)
        })
    }
    /// Drop all retained blocks; outstanding handles become unusable immediately.
    pub fn close(&mut self) {
        self.state.close();
    }
    /// Whether this storage owner has observed closure, not native cleanup proof.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        !self.state.active.get() || self.state.global.check().is_err()
    }
}
impl Drop for AttachmentStorageV1 {
    fn drop(&mut self) {
        self.close();
    }
}

/// Private nonserializable, non-cloneable block handle, not a wire token/permit.
/// Dropping it retires only its exact buffer; it cannot keep the owner value alive.
/// Its conservative metadata charge persists until drop, even after the payload
/// is consumed/released or its owner is dropped. This keeps weak-allocation
/// remnants bounded and retains the pool accounting, never native authority.
pub struct RetainedBytesV1 {
    owner: Weak<AttachmentState>,
    index: usize,
    generation: u64,
    _handle_charge: Charge,
}

// Non-owning attachment fence and charge for a queued copy. Releasing the
// encoded source is allowed; closing its actual storage owner is not. Weak
// allocation remnants drop before the backing charge, never retaining an owner.
#[cfg(feature = "linux-core-unlock-intent-evidence")]
pub(crate) struct OutputCopyCharge {
    owner: Weak<AttachmentState>,
    _memory: MetadataCharge,
}

#[cfg(feature = "linux-core-unlock-intent-evidence")]
impl OutputCopyCharge {
    pub(crate) fn check_current(&self) -> Result<(), StorageErrorV1> {
        self.owner
            .upgrade()
            .ok_or(StorageErrorV1::Unavailable)?
            .check()
    }
}

#[cfg(feature = "linux-core-session-evidence")]
impl RetainedBytesV1 {
    // A guarded response's transport copy consumes ordinary data capacity even
    // while the caller's encoded source remains retained. Control reserves are
    // not eligible sources. This exports neither bytes nor a storage owner.
    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(crate) fn charge_core_output_metadata(
        &self,
        bytes: usize,
    ) -> Result<OutputCopyCharge, StorageErrorV1> {
        // Class ranges are disjoint; handle construction fixes this slot.
        if !BufferClassV1::Data.range().contains(&self.index) {
            return Err(StorageErrorV1::InvalidHandle);
        }
        let memory = self.charge_core_work_metadata(bytes)?;
        let backing = OutputCopyCharge {
            owner: Weak::clone(&self.owner),
            _memory: memory,
        };
        backing.check_current()?;
        Ok(backing)
    }

    // Charge fixed backing from an exact live retained buffer, without exporting
    // a storage owner or a public arbitrary-allocation permit. The charge survives
    // cancellation until its actual typed resource owner is dropped.
    pub(crate) fn charge_core_work_metadata(
        &self,
        bytes: usize,
    ) -> Result<MetadataCharge, StorageErrorV1> {
        self.check_current()?;
        let state = self.owner.upgrade().ok_or(StorageErrorV1::Unavailable)?;
        let charge = Charge::new(&state.global, &state.local, BufferClassV1::Data, bytes)?;
        self.check_current()?;
        Ok(MetadataCharge(charge))
    }

    // Fixed aggregate values for the one bounded send-preparation diagnostic.
    // This is available only to the Linux integration-test feature and exports
    // no owner, payload, path, identity or mutable accounting handle.
    #[cfg(all(
        feature = "linux-process-tests",
        feature = "linux-core-unlock-intent-evidence"
    ))]
    pub(crate) fn core_work_capacity_diagnostic(&self, requested: usize) -> Option<[usize; 8]> {
        self.check_current().ok()?;
        let state = self.owner.upgrade()?;
        let local = state.local.data.get();
        let global = state.global.bytes.get();
        let global_data = state.global.classes.data.get();
        let class_limit = ATTACHMENTS * DATA_BYTES;
        let mask = data_capacity_refusal_mask(requested, local, global, global_data);
        Some([
            requested,
            local,
            DATA_BYTES,
            global,
            GLOBAL_BYTES,
            global_data,
            class_limit,
            mask,
        ])
    }

    // No payload or owner export. A retained core operation must independently
    // detect pool/attachment retirement before its core resumes polling.
    pub(crate) fn check_current(&self) -> Result<(), StorageErrorV1> {
        let state = self.owner.upgrade().ok_or(StorageErrorV1::Unavailable)?;
        state.check()?;
        let records = state
            .records
            .try_borrow()
            .map_err(|_| StorageErrorV1::Unavailable)?;
        if !matches!(records.get(self.index), Some(Slot::Ready(record)) if record.generation == self.generation)
        {
            return Err(StorageErrorV1::InvalidHandle);
        }
        state.check()
    }
}
impl Drop for RetainedBytesV1 {
    fn drop(&mut self) {
        if let Some(state) = self.owner.upgrade() {
            let _ = state.remove(self.index, self.generation);
            if !state.active.get() {
                state.close();
            }
        }
    }
}
macro_rules! redacted {
    ($($name:ty),+ $(,)?) => { $(impl fmt::Debug for $name {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(concat!(stringify!($name), "([redacted])")) }
    })+ };
}
redacted!(StoragePoolV1, AttachmentStorageV1, RetainedBytesV1);

#[cfg(test)]
#[path = "retained_pipe_tests.rs"]
mod pipe_tests;
#[cfg(test)]
#[path = "retained_tests.rs"]
mod tests;
