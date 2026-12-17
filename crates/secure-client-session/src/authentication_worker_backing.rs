//! Charged worker lifetime, never authentication or cross-thread core access.
use super::{Arc, AtomicBool, MetadataCharge, Ordering, PoolReservation, StorageErrorV1, fmt};

struct Lifetime {
    live: AtomicBool,
    // Last: exclude new pools until actual worker-owned data has been destroyed.
    _pool: Arc<PoolReservation>,
}

/// One non-cloneable, Send memory lease for a fixed authentication worker.
///
/// Retain as the last field of the actual worker task, through client/request
/// destruction and unwind. This contains no core/native/account authority and
/// cannot inspect or modify main-thread storage counters. It is not a debit,
/// credential receipt, cancellation signal or proof of joining a thread.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreAuthenticationWorkerLeaseV1;
/// fn duplicate(v: CoreAuthenticationWorkerLeaseV1) { let _ = v.clone(); }
/// ```
pub struct CoreAuthenticationWorkerLeaseV1 {
    lifetime: Arc<Lifetime>,
}
impl Drop for CoreAuthenticationWorkerLeaseV1 {
    fn drop(&mut self) {
        self.lifetime.live.store(false, Ordering::Release);
    }
}
impl fmt::Debug for CoreAuthenticationWorkerLeaseV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreAuthenticationWorkerLeaseV1([redacted])")
    }
}

pub(crate) struct WorkerCharge {
    lifetime: Arc<Lifetime>,
    issued: bool,
    // Last: all local wrapper data and lifetime references precede its release.
    memory: MetadataCharge,
}
impl WorkerCharge {
    pub(crate) fn new(memory: MetadataCharge) -> Self {
        Self {
            lifetime: Arc::new(Lifetime {
                live: AtomicBool::new(false),
                _pool: Arc::clone(&memory.0.global.reservation),
            }),
            issued: false,
            memory,
        }
    }
    pub(crate) fn take_lease(&mut self) -> Result<CoreAuthenticationWorkerLeaseV1, StorageErrorV1> {
        self.memory.0.global.check()?;
        if self.issued {
            return Err(StorageErrorV1::Unavailable);
        }
        self.issued = true;
        self.lifetime.live.store(true, Ordering::Release);
        Ok(CoreAuthenticationWorkerLeaseV1 {
            lifetime: Arc::clone(&self.lifetime),
        })
    }
}
impl Drop for WorkerCharge {
    fn drop(&mut self) {
        if self.lifetime.live.load(Ordering::Acquire) {
            // Main-thread abandonment cannot refund a still-running worker.
            // Close the entire original pool before discarding its Rc charge.
            // Preserve counters as reserved for the rest of this CLOSED pool's
            // lifetime. No counters cross threads; no recovery reopens the pool.
            // The worker's independent pool reservation prevents a fresh pool
            // even if all original storage/charge owners are subsequently gone.
            self.memory.0.global.close();
            self.memory.0.amount = 0;
        }
    }
}

#[cfg(test)]
#[path = "authentication_worker_backing_tests.rs"]
mod tests;
