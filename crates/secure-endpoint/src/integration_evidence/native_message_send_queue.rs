//! Fixed stored-draft dispatch; original owners and charges follow actual work.
use super::{CatalogueRead, Command, NativeLifecycleErrorV1, Request, Response};
use crate::integration_evidence::{
    CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1, ClientDmCommitEvidenceV1, NativeProfileCatalogueV1,
    NativeProfileLifecycleErrorV1, NativeProfileLifecycleV1,
};
use std::{
    cell::{Cell, RefCell},
    fmt,
    future::{Future, poll_fn},
    mem,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};
use wobbegong_secure_client_session::{
    CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1, CoreMessageSendPreparationBackingV1,
    CoreMessageSendWorkV1, CoreUnlockIntentV1, LinuxClientAttachmentV1, TrustedDesktopWaylandV1,
};

#[path = "native_message_send_source.rs"]
mod source;
pub(in crate::integration_evidence) use source::{SendOrigin, SendSource};
#[path = "native_message_send_commit.rs"]
mod commit;
#[path = "native_message_delivery_source.rs"]
mod delivery_source;
#[path = "native_message_send_outcome.rs"]
mod outcome;

type Result<T> = std::result::Result<T, NativeProfileLifecycleErrorV1>;
const LOST: NativeProfileLifecycleErrorV1 = NativeProfileLifecycleErrorV1::Unavailable;
type Operation = Pin<
    Box<dyn Future<Output = std::result::Result<ClientDmCommitEvidenceV1, NativeLifecycleErrorV1>>>,
>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Ready,
    Attempted,
    Preparing,
    Prepared,
    Outcome,
}

pub(in crate::integration_evidence) struct PreparedSend {
    // Drop original data and work before either backing reservation.
    origin: SendOrigin,
    work: RefCell<CoreMessageSendWorkV1>,
    charge: CoreMessageSendDataChargeV1,
    preparation: RefCell<Option<CoreMessageSendPreparationBackingV1>>,
    cancelled: Cell<bool>,
    phase: Cell<Phase>,
    expiry: Cell<Option<u64>>,
    receipt: Cell<Option<outcome::PreparedReceipt>>,
    adapter_bytes: usize,
}

/// The actual fixed native commit of a drained immutable draft. No caller
/// result, body, event, time, routes or provider enters. The enclosing supervisor
/// must continue source/desktop checks. Drop cancels, retaining charged worker
/// data until the worker actually drops; it never establishes rollback.
/// Native commit completion is private evidence, not delivery or GUI success.
/// ```compile_fail
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileMessageSendV1;
/// fn copy(v: &NativeProfileMessageSendV1) -> NativeProfileMessageSendV1 { v.clone() }
/// ```
pub struct NativeProfileMessageSendV1 {
    operation: Option<Operation>,
    outcome: Option<ClientDmCommitEvidenceV1>,
    delivery: Option<Rc<outcome::Retained>>,
    shared: Option<Rc<PreparedSend>>,
}
impl fmt::Debug for NativeProfileMessageSendV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileMessageSendV1([redacted])")
    }
}
impl Drop for NativeProfileMessageSendV1 {
    fn drop(&mut self) {
        self.cancel();
    }
}

// Cover the concrete caller future, shared wrappers, enum queue/reply slots,
// Rc/oneshot/watch bookkeeping and boxed native future. Payload preparation has
// its own enforced ceiling; pre-existing custody/backend scopes remain separate.
pub(super) fn backing_bytes(operation: usize, native: usize) -> Option<usize> {
    mem::size_of::<PreparedSend>()
        .checked_add(mem::size_of::<NativeProfileMessageSendV1>())?
        .checked_add(mem::size_of::<Request>())?
        .checked_add(mem::size_of::<Response>())?
        .checked_add(mem::size_of::<CatalogueRead>())?
        .checked_add(4096)?
        .checked_add(operation)?
        .checked_add(native)
}
pub(super) fn operation_bytes() -> usize {
    fn size<F>(_: impl FnOnce(CatalogueRead, Rc<PreparedSend>) -> F) -> usize {
        mem::size_of::<F>()
    }
    size(CatalogueRead::execute_charged_send)
}
pub(super) fn native_operation_bytes() -> usize {
    use crate::integration_evidence::{NativeFirstDeviceSessionV1, NativeRecoveredDeviceSessionV1};
    fn size<'a, O: 'a, F: Future>(_: impl FnOnce(&'a mut O, &'a PreparedSend) -> F) -> usize {
        mem::size_of::<F>()
    }
    size(NativeFirstDeviceSessionV1::commit_prepared_send)
        .saturating_add(NativeFirstDeviceSessionV1::dm_preparation_heap_bytes())
        .max(
            size(NativeRecoveredDeviceSessionV1::commit_prepared_send)
                .saturating_add(NativeRecoveredDeviceSessionV1::dm_preparation_heap_bytes()),
        )
}
impl NativeProfileMessageSendV1 {
    pub(in crate::integration_evidence) fn new(
        origin: SendOrigin,
        mut work: CoreMessageSendWorkV1,
        charge: CoreMessageSendDataChargeV1,
    ) -> Result<Self> {
        macro_rules! checked {
            ($result:expr, $label:literal) => {
                $result.inspect_err(|_| {
                    #[cfg(test)]
                    eprintln!($label);
                })
            };
        }
        let source = checked!(origin.source(), "native-send-commit-refusal=source")?;
        checked!(
            source.check(&work, &charge),
            "native-send-commit-refusal=source-check"
        )?;
        let preparation = checked!(
            work.reserve_preparation_backing(
                source.resources,
                &charge,
                CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1,
            )
            .map_err(|_| LOST),
            "native-send-commit-refusal=preparation"
        )?;
        let bytes = operation_bytes();
        let adapter_bytes = checked!(
            backing_bytes(bytes, 0).ok_or(LOST),
            "native-send-commit-refusal=adapter"
        )?;
        if backing_bytes(bytes, native_operation_bytes()).is_none_or(|n| n > charge.backing_limit())
        {
            #[cfg(test)]
            eprintln!("native-send-commit-refusal=adapter");
            return Err(LOST);
        }
        let earlier = Instant::now();
        let deadline = checked!(
            earlier
                .checked_add(checked!(
                    work.remaining().map_err(|_| LOST),
                    "native-send-commit-refusal=deadline"
                )?)
                .ok_or(LOST),
            "native-send-commit-refusal=deadline"
        )?;
        let mut read = source.read.clone();
        read.deadline = read.deadline.min(deadline);
        let shared = Rc::new(PreparedSend {
            origin,
            work: RefCell::new(work),
            charge,
            preparation: RefCell::new(Some(preparation)),
            cancelled: Cell::new(false),
            phase: Cell::new(Phase::Ready),
            expiry: Cell::new(None),
            receipt: Cell::new(None),
            adapter_bytes,
        });
        checked!(shared.check(), "native-send-commit-refusal=shared")?;
        let operation = read.execute_charged_send(Rc::clone(&shared));
        if mem::size_of_val(&operation) != bytes {
            #[cfg(test)]
            eprintln!("native-send-commit-refusal=future");
            return Err(LOST);
        }
        Ok(Self {
            operation: Some(Box::pin(operation)),
            outcome: None,
            delivery: None,
            shared: Some(shared),
        })
    }

    fn shared(&self) -> Result<&PreparedSend> {
        self.shared.as_deref().ok_or(LOST)
    }

    fn cancel(&mut self) {
        if let Some(shared) = &self.shared {
            shared.cancelled.set(true);
        }
        self.operation = None;
        self.outcome = None;
        self.delivery = None;
        self.shared = None;
    }

    fn poll_fixed(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        let result: Result<_> = (|| {
            self.shared()?.check()?;
            let mut operation = self.operation.take().ok_or(LOST)?;
            let polled = operation.as_mut().poll(cx);
            self.shared()?.check()?;
            match polled {
                Poll::Pending => {
                    self.operation = Some(operation);
                    Ok(Poll::Pending)
                }
                Poll::Ready(value) => {
                    drop(operation);
                    let outcome = value.map_err(|_| LOST)?;
                    self.shared()?.check_outcome(&outcome)?;
                    self.outcome = Some(outcome);
                    Ok(Poll::Ready(Ok(())))
                }
            }
        })();
        if let Ok(value) = result {
            value
        } else {
            self.cancel();
            Poll::Ready(Err(LOST))
        }
    }
}
impl PreparedSend {
    #[cfg(test)]
    pub(in crate::integration_evidence) fn test_peer(
        &self,
    ) -> Result<wobbegong_secure_identity::IdentityRoot> {
        self.check()?;
        Ok(self.origin.source()?.draft.conversation().peer_identity())
    }

    #[cfg(test)]
    pub(in crate::integration_evidence) fn test_context(&self) -> Result<([u8; 32], u64, usize)> {
        self.check()?;
        let source = self.origin.source()?;
        self.work
            .borrow()
            .with_context(source.resources, &self.charge, |event, now| {
                Ok((
                    *event,
                    now,
                    self.preparation
                        .borrow()
                        .as_ref()
                        .ok_or(wobbegong_secure_client_session::CoreSessionErrorV1)?
                        .backing_limit(),
                ))
            })
            .map_err(|_| LOST)
    }

    pub(in crate::integration_evidence) fn check(&self) -> Result<()> {
        let result = (|| {
            if self.cancelled.get() {
                return Err(LOST);
            }
            let source = self.origin.source()?;
            let work = self.work.try_borrow().map_err(|_| LOST)?;
            source.check(&work, &self.charge)?;
            let preparation = self.preparation.try_borrow().map_err(|_| LOST)?;
            if self.phase.get() == Phase::Outcome {
                if preparation.is_some() {
                    return Err(LOST);
                }
            } else {
                let preparation = preparation.as_ref().ok_or(LOST)?;
                work.check_preparation_backing(source.resources, &self.charge, preparation)
                    .map_err(|_| LOST)?;
                if preparation.backing_limit() != CLIENT_STORED_DRAFT_PREPARATION_BYTES_V1 {
                    return Err(LOST);
                }
            }
            work.with_context(source.resources, &self.charge, |_, _| Ok(()))
                .map_err(|_| LOST)?;
            self.origin.source()?.check(&work, &self.charge)
        })();
        if result.is_err() {
            self.cancelled.set(true);
        }
        result
    }

    fn begin_attempt(&self) -> Result<()> {
        self.check()?;
        if self.phase.replace(Phase::Attempted) != Phase::Ready {
            self.cancelled.set(true);
            return Err(LOST);
        }
        self.work
            .try_borrow_mut()
            .map_err(|_| LOST)?
            .begin_dispatch_attempt(self.origin.source()?.resources, &self.charge)
            .map_err(|_| LOST)?;
        self.check()
    }

    pub(in crate::integration_evidence) fn check_operation_backing(
        &self,
        bytes: usize,
    ) -> Result<()> {
        self.check()?;
        if self.phase.get() != Phase::Attempted {
            self.cancelled.set(true);
            return Err(LOST);
        }
        if self
            .adapter_bytes
            .checked_add(bytes)
            .is_none_or(|n| n > self.charge.backing_limit())
        {
            self.cancelled.set(true);
            return Err(LOST);
        }
        Ok(())
    }
}
impl CatalogueRead {
    async fn execute_charged_send(
        self,
        shared: Rc<PreparedSend>,
    ) -> std::result::Result<ClientDmCommitEvidenceV1, NativeLifecycleErrorV1> {
        let interrupted = |_| NativeLifecycleErrorV1::Interrupted;
        shared.check().map_err(interrupted)?;
        self.check_response()?;
        shared.begin_attempt().map_err(interrupted)?;
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Stopped)?;
        let (reply, receive) = super::reply_channel(&requests, &self.reply_budget)?;
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: Command::CommitStoredDraft(Rc::clone(&shared)),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = std::pin::pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            shared.check().map_err(interrupted)?;
            self.check_response()?;
            let response = receive.as_mut().poll(cx);
            self.check_response()?;
            shared.check().map_err(interrupted)?;
            response.map(|value| {
                value
                    .map_err(|_| NativeLifecycleErrorV1::Interrupted)
                    .and_then(|v| v.map_err(|_| NativeLifecycleErrorV1::Stopped))
                    .and_then(|v| v)
            })
        })
        .await?;
        shared.check_effect().map_err(interrupted)?;
        match response {
            Response::CommittedClientDm(outcome) => Ok(outcome),
            _ => Err(NativeLifecycleErrorV1::Interrupted),
        }
    }
}
