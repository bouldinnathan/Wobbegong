//! Bounded unverified input resources; never contact trust or a pin transaction.
use super::{CoreConversationListHandoffV1, Shared};
use crate::{
    AttachmentStorageV1, StorageErrorV1,
    clock::ProtocolClock,
    core_session::{
        After, BufferClassV1, CoreSessionErrorV1, LinuxCoreSessionV1, Outgoing, Phase, RefusalV1,
        Result, State,
    },
    retained::MetadataCharge,
};
use contract::{
    command::{
        CommandDecodeLimitsV1, CommandKindV1, MAX_HISTORY_CHUNK_BYTES_V1,
        MAX_HISTORY_IMPORT_BYTES_V1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
    },
    decode_canonical_command_v1,
    response::{UntrustedResponseV1, UntrustedViewV1},
};
use std::{
    cell::{Cell, RefCell},
    mem,
    rc::{Rc, Weak},
    vec::Vec,
};
use zeroize::Zeroizing;

const CANDIDATES: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Receiving,
    Sealed,
    Ready,
}

struct Resource {
    // Erase actual input before releasing its corresponding allocation charge.
    bytes: Zeroizing<Vec<u8>>,
    name: Zeroizing<[u8; 16]>,
    received: usize,
    stage: Stage,
    published: bool,
    deadline: u64,
    _memory: MetadataCharge,
}

pub(in crate::core_session) struct Table {
    rows: RefCell<[Option<Resource>; CANDIDATES]>,
    parent: Weak<Shared>,
    clock: RefCell<ProtocolClock>,
    active: Cell<bool>,
    _memory: MetadataCharge,
}

impl Table {
    // The caller has just checked this exact strong parent, with no callback,
    // mutation or suspension since that check. Keep history identity, activity
    // and the original clock fresh; this helper does not validate the parent.
    pub(in crate::core_session) fn check_parent_after_parent_check(
        &self,
        parent: &Rc<Shared>,
    ) -> Result<()> {
        if !Weak::ptr_eq(&self.parent, &Rc::downgrade(parent)) || !self.active.get() {
            return Err(CoreSessionErrorV1);
        }
        self.clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map(|_| ())
            .map_err(|_| CoreSessionErrorV1)
    }

    pub(in crate::core_session) fn check_parent(&self, parent: &Rc<Shared>) -> Result<()> {
        if !Weak::ptr_eq(&self.parent, &Rc::downgrade(parent)) {
            return Err(CoreSessionErrorV1);
        }
        self.now().map(|_| ())
    }

    #[cfg(test)]
    pub(in crate::core_session) fn ready_deadline_for_parent(
        &self,
        parent: &Rc<Shared>,
        name: &[u8; 16],
    ) -> Result<Option<u64>> {
        if !Weak::ptr_eq(&self.parent, &Rc::downgrade(parent)) {
            return Err(CoreSessionErrorV1);
        }
        // ready_deadline performs the fresh active/parent/clock checks itself.
        // There is no callback or suspension between identity and that lookup.
        self.ready_deadline(name)
    }

    // Only for a synchronous caller that has just checked this exact parent.
    // The strong parent pins its lifetime; identity, history activity and the
    // original history clock are still checked here. Never cross a callback.
    pub(super) fn ready_deadline_after_parent_check(
        &self,
        parent: &Rc<Shared>,
        name: &[u8; 16],
    ) -> Result<Option<u64>> {
        if !Weak::ptr_eq(&self.parent, &Rc::downgrade(parent)) || !self.active.get() {
            return Err(CoreSessionErrorV1);
        }
        let now = self
            .clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)?;
        self.ready_deadline_at(name, now)
    }

    pub(in crate::core_session) fn ready_deadline(&self, name: &[u8; 16]) -> Result<Option<u64>> {
        let now = self.now()?;
        self.ready_deadline_at(name, now)
    }

    fn ready_deadline_at(&self, name: &[u8; 16], now: u64) -> Result<Option<u64>> {
        let rows = self.rows.try_borrow().map_err(|_| CoreSessionErrorV1)?;
        #[cfg(feature = "linux-process-tests")]
        match rows.iter().flatten().find(|r| &*r.name == name) {
            None => std::eprintln!("native-history-row-absent"),
            Some(row) if !row.published => std::eprintln!("native-history-row-unpublished"),
            Some(row) if row.stage != Stage::Ready => {
                std::eprintln!("native-history-row-not-ready");
            }
            Some(row) if now >= row.deadline => std::eprintln!("native-history-row-expired"),
            Some(_) => (),
        }
        Ok(rows
            .iter()
            .flatten()
            .find(|r| {
                r.published && r.stage == Stage::Ready && &*r.name == name && now < r.deadline
            })
            .map(|r| r.deadline))
    }

    pub(in crate::core_session) fn with_ready<R>(
        &self,
        name: &[u8; 16],
        prepare: impl for<'a> FnOnce(&'a [u8]) -> R,
    ) -> Result<R> {
        let now = self.now()?;
        let value = {
            let rows = self.rows.try_borrow().map_err(|_| CoreSessionErrorV1)?;
            let row = rows
                .iter()
                .flatten()
                .find(|r| {
                    r.published && r.stage == Stage::Ready && &*r.name == name && now < r.deadline
                })
                .ok_or(CoreSessionErrorV1)?;
            prepare(&row.bytes)
        };
        self.ready_deadline(name)?.ok_or(CoreSessionErrorV1)?;
        Ok(value)
    }

    #[cfg(test)]
    pub(in crate::core_session) fn test_rows(&self) -> Vec<TestRow> {
        self.rows
            .borrow()
            .iter()
            .flatten()
            .map(|r| TestRow {
                name: *r.name,
                bytes: r.bytes.to_vec(),
                received: r.received,
                ready: r.stage == Stage::Ready,
                published: r.published,
                deadline: r.deadline,
            })
            .collect()
    }
    #[cfg(test)]
    pub(in crate::core_session) fn test_expire(&self) {
        for row in self.rows.borrow_mut().iter_mut().flatten() {
            row.deadline = 0;
        }
    }
    #[cfg(test)]
    pub(in crate::core_session) fn test_restore_deadline(&self, deadline: u64) {
        for row in self.rows.borrow_mut().iter_mut().flatten() {
            row.deadline = deadline;
        }
    }
    fn now(&self) -> Result<u64> {
        if !self.active.get() {
            return Err(CoreSessionErrorV1);
        }
        self.parent
            .upgrade()
            .ok_or(CoreSessionErrorV1)?
            .check_current()?;
        self.clock
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .current_time()
            .map_err(|_| CoreSessionErrorV1)
    }

    fn reap(&self) -> Result<()> {
        let now = self.now()?;
        let mut rows = self.rows.try_borrow_mut().map_err(|_| CoreSessionErrorV1)?;
        for row in rows.iter_mut() {
            if row.as_ref().is_some_and(|r| now >= r.deadline) {
                #[cfg(feature = "linux-process-tests")]
                std::eprintln!("native-history-row-reaped");
                *row = None;
            }
        }
        Ok(())
    }

    fn current(&self, name: &[u8; 16]) -> Result<()> {
        let now = self.now()?;
        let rows = self.rows.try_borrow().map_err(|_| CoreSessionErrorV1)?;
        if rows
            .iter()
            .flatten()
            .any(|r| &*r.name == name && now < r.deadline)
        {
            Ok(())
        } else {
            Err(CoreSessionErrorV1)
        }
    }

    fn retire(&self) {
        self.active.set(false);
        if let Ok(mut rows) = self.rows.try_borrow_mut() {
            *rows = std::array::from_fn(|_| None);
        }
    }

    fn input(&self, command: &UntrustedCommandV1<'_>) -> Result<Action> {
        let (candidate, chunk) = match command {
            UntrustedCommandV1::BeginHistoryImport { total_bytes } => {
                return Ok(Action::Begin(*total_bytes));
            }
            UntrustedCommandV1::AppendHistoryImport {
                candidate,
                offset,
                bytes,
            } => (candidate, Some((*offset, *bytes))),
            UntrustedCommandV1::FinishHistoryImport { candidate } => (candidate, None),
            _ => return Err(CoreSessionErrorV1),
        };
        let now = self.now()?;
        let mut rows = self.rows.try_borrow_mut().map_err(|_| CoreSessionErrorV1)?;
        let Some(row) = rows
            .iter_mut()
            .flatten()
            .find(|r| r.published && &*r.name == candidate.opaque() && now < r.deadline)
        else {
            return Ok(Action::Refused(RefusalV1::Stale));
        };
        if let Some((offset, bytes)) = chunk {
            let expected = (row.bytes.len() - row.received).min(MAX_HISTORY_CHUNK_BYTES_V1);
            if row.stage != Stage::Receiving
                || u64::from(offset) != row.received as u64
                || bytes.len() != expected
                || expected == 0
            {
                return Ok(Action::Refused(RefusalV1::Invalid));
            }
            let end = row
                .received
                .checked_add(bytes.len())
                .ok_or(CoreSessionErrorV1)?;
            row.bytes
                .get_mut(row.received..end)
                .ok_or(CoreSessionErrorV1)?
                .copy_from_slice(bytes);
            row.received = end;
        } else {
            if row.received != row.bytes.len() {
                return Ok(Action::Refused(RefusalV1::Invalid));
            }
            if row.stage == Stage::Receiving {
                row.stage = Stage::Sealed;
            }
            // Repeat finish preserves the same bytes, original deadline and stage.
        }
        Ok(Action::Progress(Progress::from_resource(row)?))
    }

    fn begin(
        &self,
        storage: &mut AttachmentStorageV1,
        name: Zeroizing<[u8; 16]>,
        total: u32,
        deadline: u64,
    ) -> Result<Action> {
        let now = self.now()?;
        if now >= deadline {
            return Ok(Action::Refused(RefusalV1::Expired));
        }
        let mut rows = self.rows.try_borrow_mut().map_err(|_| CoreSessionErrorV1)?;
        let Some(slot) = rows.iter_mut().find(|slot| slot.is_none()) else {
            return Ok(Action::Refused(RefusalV1::Limit));
        };
        let total = usize::try_from(total).map_err(|_| CoreSessionErrorV1)?;
        if !(1..=MAX_HISTORY_IMPORT_BYTES_V1).contains(&total) {
            return Err(CoreSessionErrorV1);
        }
        let resource = (|| {
            let mut memory = storage.charge_core_work_metadata(total)?;
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(total)
                .map_err(|_| StorageErrorV1::Capacity)?;
            memory.increase(
                bytes
                    .capacity()
                    .checked_sub(total)
                    .ok_or(StorageErrorV1::Unavailable)?,
            )?;
            bytes.resize(total, 0);
            Ok::<_, StorageErrorV1>(Resource {
                bytes: Zeroizing::new(bytes),
                name,
                received: 0,
                stage: Stage::Receiving,
                published: false,
                deadline,
                _memory: memory,
            })
        })();
        let resource = match resource {
            Ok(resource) => resource,
            Err(StorageErrorV1::Capacity) => return Ok(Action::Refused(RefusalV1::Limit)),
            Err(_) => return Err(CoreSessionErrorV1),
        };
        let progress = Progress::from_resource(&resource)?;
        *slot = Some(resource);
        Ok(Action::Progress(progress))
    }
}

#[cfg(test)]
pub(in crate::core_session) struct TestRow {
    pub name: [u8; 16],
    pub bytes: Vec<u8>,
    pub received: usize,
    pub ready: bool,
    pub published: bool,
    pub deadline: u64,
}

enum Action {
    Begin(u32),
    Progress(Progress),
    Refused(RefusalV1),
}
struct Progress {
    name: Zeroizing<[u8; 16]>,
    received: u32,
    total: u32,
    complete: bool,
    deadline: u64,
}
impl Progress {
    fn from_resource(resource: &Resource) -> Result<Self> {
        Ok(Self {
            name: Zeroizing::new(*resource.name),
            received: resource
                .received
                .try_into()
                .map_err(|_| CoreSessionErrorV1)?,
            total: resource
                .bytes
                .len()
                .try_into()
                .map_err(|_| CoreSessionErrorV1)?,
            complete: resource.stage != Stage::Receiving,
            deadline: resource.deadline,
        })
    }
}

// This exact request owns its immutable response. ACK/release/invalidation
// destroys it; queued restrictions keep only weak references, never payloads.
pub(in crate::core_session) struct Reply {
    table: Weak<Table>,
    progress: Progress,
    release_unpublished: bool,
    _memory: MetadataCharge,
}
impl Drop for Reply {
    fn drop(&mut self) {
        if !self.release_unpublished {
            return;
        }
        if let Some(table) = self.table.upgrade() {
            if let Ok(mut rows) = table.rows.try_borrow_mut() {
                if let Some(slot) = rows.iter_mut().find(|slot| {
                    slot.as_ref()
                        .is_some_and(|r| !r.published && r.name == self.progress.name)
                }) {
                    *slot = None;
                }
            } else {
                table.active.set(false);
            }
        }
    }
}
impl Reply {
    fn check(&self) -> Result<()> {
        let table = self.table.upgrade().ok_or(CoreSessionErrorV1)?;
        table.current(&self.progress.name)?;
        if table.now()? >= self.progress.deadline {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
}

struct Fence {
    reply: Weak<Reply>,
    _memory: MetadataCharge,
}
impl Fence {
    fn check(&self) -> Result<()> {
        self.reply.upgrade().ok_or(CoreSessionErrorV1)?.check()
    }
}

impl LinuxCoreSessionV1 {
    /// Install bounded unverified-history ingress for this exact completed unlock.
    ///
    /// Only the same core's actual catalogue handoff may name the parent scope.
    /// Uploaded data stays untrusted; this grants no comparison, pin or output of
    /// native data. Ordinary cores refuse these commands. No paths/providers or
    /// externally chosen resource names enter this API.
    /// # Errors
    /// Foreign/duplicate/retired parent, core/clock/storage loss or exhausted budget.
    pub fn install_history_candidate_ingress(
        &mut self,
        parent: &CoreConversationListHandoffV1,
    ) -> Result<()> {
        self.run(|state| {
            let shared = state.catalogue_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            if state.history_ingress.is_some()
                || state.unlock_retiring
                || !Rc::ptr_eq(shared, &parent.shared)
            {
                return Err(CoreSessionErrorV1);
            }
            shared.check_current()?;
            let memory = state
                .storage
                .charge_core_work_metadata(mem::size_of::<Table>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            let mut clock = ProtocolClock::new().map_err(|_| CoreSessionErrorV1)?;
            clock.completed().map_err(|_| CoreSessionErrorV1)?;
            let table = Rc::new(Table {
                rows: RefCell::new(std::array::from_fn(|_| None)),
                parent: Rc::downgrade(shared),
                clock: RefCell::new(clock),
                active: Cell::new(true),
                _memory: memory,
            });
            table.now()?;
            state.history_ingress = Some(table);
            Ok(())
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_history_ingress(&mut self) -> Result<()> {
        if let Some(table) = &self.history_ingress {
            table.reap()?;
        }
        Ok(())
    }
    pub(in crate::core_session) fn cancel_history_ingress(&mut self) {
        if let Some(table) = self.history_ingress.take() {
            table.retire();
        }
        for request in self.requests.iter_mut().flatten() {
            request.history_reply = None;
        }
    }
    pub(in crate::core_session) fn begin_history_import(&mut self, index: usize) -> Result<()> {
        self.check_history_ingress()?;
        self.capture_snapshot(index)?;
        if self.requests[index]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .snapshot
            .is_none()
        {
            return Ok(());
        }
        let table = Rc::clone(self.history_ingress.as_ref().ok_or(CoreSessionErrorV1)?);
        let memory = self
            .storage
            .charge_core_work_metadata(mem::size_of::<Reply>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        let release_unpublished = request.command == CommandKindV1::BeginHistoryImport;
        let deadline = request.work_deadline;
        let action = self
            .storage
            .with_bytes(
                request.original.as_ref().ok_or(CoreSessionErrorV1)?,
                |bytes| {
                    let command =
                        decode_canonical_command_v1(bytes, CommandDecodeLimitsV1::default())
                            .map_err(|_| StorageErrorV1::Unavailable)?;
                    table
                        .input(command.command())
                        .map_err(|_| StorageErrorV1::Unavailable)
                },
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let action = if let Action::Begin(total) = action {
            let name = self.issuer.issue()?;
            table.begin(&mut self.storage, name, total, deadline)?
        } else {
            action
        };
        match action {
            Action::Progress(mut progress) => {
                table.current(&progress.name)?;
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
                snapshot.deadline = snapshot.deadline.min(progress.deadline).min(deadline);
                progress.deadline = snapshot.deadline;
                request.history_reply = Some(Rc::new(Reply {
                    table: Rc::downgrade(&table),
                    progress,
                    release_unpublished,
                    _memory: memory,
                }));
            }
            Action::Refused(refusal) => {
                let request = self.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
                request.snapshot = None;
                request.refusal = Some(refusal);
                request.phase = Phase::Terminal;
            }
            Action::Begin(_) => return Err(CoreSessionErrorV1),
        }
        Ok(())
    }
    pub(in crate::core_session) fn constrain_history_output(
        &mut self,
        output: &mut Outgoing,
    ) -> Result<()> {
        if !matches!(
            output.after,
            After::Terminal(_, true) | After::Ready(_) | After::Delivery(_, _)
        ) {
            return Ok(());
        }
        let number = output.after.request().ok_or(CoreSessionErrorV1)?;
        let request = self.requests[self.index(number)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let Some(reply) = &request.history_reply else {
            return Ok(());
        };
        reply.check()?;
        let memory = self
            .storage
            .charge_core_work_metadata(mem::size_of::<Fence>() + mem::size_of::<Reply>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        let fence = Fence {
            reply: Rc::downgrade(reply),
            _memory: memory,
        };
        output.deadline = output.deadline.min(reply.progress.deadline);
        output.constraint = Some(channel::TlsOutputConstraintV1::new(move || {
            fence.check().map_err(|_| channel::TlsChannelErrorV1)
        }));
        Ok(())
    }
    pub(in crate::core_session) fn history_delivery(
        &mut self,
        index: usize,
        control: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        let reply = request.history_reply.as_ref().ok_or(CoreSessionErrorV1)?;
        reply.check()?;
        let progress = &reply.progress;
        let payload = UntrustedViewV1::HistoryImport {
            candidate: UntrustedReferenceV1::new(ReferenceKindV1::HistoryCandidate, &progress.name)
                .map_err(|_| CoreSessionErrorV1)?,
            received_bytes: progress.received,
            total_bytes: progress.total,
            complete: progress.complete,
        };
        let mut outgoing = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: &request.view,
                projection_generation: request.generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload,
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request.number, control),
        )?;
        self.constrain_history_output(&mut outgoing)?;
        Ok(outgoing)
    }
    pub(in crate::core_session) fn publish_history(&self, number: u64) -> Result<()> {
        let request = self.requests[self.index(number)?]
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let reply = request.history_reply.as_ref().ok_or(CoreSessionErrorV1)?;
        reply.check()?;
        let table = reply.table.upgrade().ok_or(CoreSessionErrorV1)?;
        let mut rows = table
            .rows
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let row = rows
            .iter_mut()
            .flatten()
            .find(|r| r.name == reply.progress.name)
            .ok_or(CoreSessionErrorV1)?;
        row.published = true;
        if request.command == CommandKindV1::FinishHistoryImport && reply.progress.complete {
            if row.stage == Stage::Receiving {
                return Err(CoreSessionErrorV1);
            }
            row.stage = Stage::Ready;
        }
        Ok(())
    }
    pub(in crate::core_session) fn history_reference(
        &self,
        kind: ReferenceKindV1,
        name: &[u8; 16],
    ) -> Result<bool> {
        if kind != ReferenceKindV1::HistoryCandidate {
            return Ok(false);
        }
        let Some(table) = &self.history_ingress else {
            return Ok(false);
        };
        let now = table.now()?;
        Ok(table
            .rows
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?
            .iter()
            .flatten()
            .any(|r| r.published && &*r.name == name && now < r.deadline))
    }
    pub(in crate::core_session) fn history_reference_count(&self) -> u16 {
        let Some(table) = &self.history_ingress else {
            return 0;
        };
        table.rows.try_borrow().map_or(u16::MAX, |rows| {
            u16::try_from(rows.iter().flatten().filter(|r| r.published).count()).unwrap_or(u16::MAX)
        })
    }
    pub(in crate::core_session) fn release_history_reference(
        &self,
        kind: ReferenceKindV1,
        name: &[u8; 16],
    ) -> Result<()> {
        if kind != ReferenceKindV1::HistoryCandidate {
            return Ok(());
        }
        let Some(table) = &self.history_ingress else {
            return Ok(());
        };
        table.now()?;
        let mut rows = table
            .rows
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if let Some(slot) = rows.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|r| r.published && &*r.name == name)
        }) {
            #[cfg(feature = "linux-process-tests")]
            std::eprintln!("native-history-row-released");
            *slot = None;
        }
        Ok(())
    }
}
