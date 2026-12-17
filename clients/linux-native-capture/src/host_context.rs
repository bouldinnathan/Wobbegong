//! Private, thread-affine context driven by a non-GLib host event loop.
use std::{cell::Cell, marker::PhantomData, rc::Rc};

/// A host must enter this context for transport creation, polling and destruction,
/// and keep pumping it until the transport's cleanup witness is terminal.
/// This does not infer terminal cleanup from an empty dispatch queue.
pub struct HostContext {
    context: glib::MainContext,
    entered: Cell<bool>,
    // GLib contexts can migrate between threads; our local futures must not.
    _thread_affinity: PhantomData<Rc<()>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContextError {
    Reentrant,
    Unavailable,
}

struct Entry<'a>(&'a Cell<bool>);
impl Drop for Entry<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

impl Default for HostContext {
    fn default() -> Self {
        Self::new()
    }
}

impl HostContext {
    #[must_use]
    pub fn new() -> Self {
        Self {
            context: glib::MainContext::new(),
            entered: Cell::new(false),
            _thread_affinity: PhantomData,
        }
    }

    /// Runs host work with this private context as the thread default.
    /// Callers must not move or independently drive the supplied context.
    ///
    /// # Errors
    /// Refuses recursive entry or a context currently acquired elsewhere.
    pub fn enter<R>(&self, work: impl FnOnce(&glib::MainContext) -> R) -> Result<R, ContextError> {
        if self.entered.replace(true) {
            return Err(ContextError::Reentrant);
        }
        let _entry = Entry(&self.entered);
        self.context
            .with_thread_default(|| work(&self.context))
            .map_err(|_| ContextError::Unavailable)
    }

    /// Runs at most eight nonblocking dispatch rounds for one host tick.
    /// A `GLib` round may dispatch multiple ready sources; this is not a CPU-time
    /// or callback-count guarantee. Transport sources retain their own bounds.
    ///
    /// # Errors
    /// Refuses recursive entry or unavailable context ownership.
    pub fn poll(&self) -> Result<usize, ContextError> {
        self.enter(|context| {
            let mut rounds = 0;
            while rounds < 8 && context.iteration(false) {
                rounds += 1;
            }
            rounds
        })
    }

    /// Aborts and drops a local task while its original context is installed.
    /// Aborting alone can leave the future retained by its join handle.
    ///
    /// # Errors
    /// On entry refusal the caller retains the handle for a later cleanup tick.
    pub fn cancel<R>(&self, job: &mut Option<glib::JoinHandle<R>>) -> Result<(), ContextError> {
        self.enter(|_| {
            if let Some(job) = job.take() {
                job.abort();
                drop(job);
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    #[test]
    fn continuously_ready_private_source_yields_after_eight_rounds() {
        let host = HostContext::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let source = glib::idle_source_new(None, glib::Priority::DEFAULT_IDLE, move || {
            observed.fetch_add(1, Ordering::SeqCst);
            glib::ControlFlow::Continue
        });
        host.enter(|context| source.attach(Some(context))).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(host.poll(), Ok(8));
        assert_eq!(calls.load(Ordering::SeqCst), 8);
        host.enter(|_| source.destroy()).unwrap();
        assert_eq!(host.poll(), Ok(0));
    }

    #[test]
    fn host_poll_does_not_dispatch_an_unrelated_context() {
        let unrelated = glib::MainContext::new();
        let host = HostContext::new();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let source = glib::idle_source_new(None, glib::Priority::DEFAULT_IDLE, move || {
            observed.fetch_add(1, Ordering::SeqCst);
            glib::ControlFlow::Break
        });
        source.attach(Some(&unrelated));
        unrelated
            .with_thread_default(|| {
                assert_eq!(host.poll(), Ok(0));
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                assert!(unrelated.iteration(false));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
            })
            .unwrap();
    }

    #[test]
    fn nested_entry_refuses_and_panic_restores_previous_thread_default() {
        let outer = glib::MainContext::new();
        let host = HostContext::new();
        outer
            .with_thread_default(|| {
                host.enter(|context| {
                    assert_eq!(glib::MainContext::thread_default().as_ref(), Some(context));
                    assert_eq!(host.poll(), Err(ContextError::Reentrant));
                    assert_eq!(host.enter(|_| ()), Err(ContextError::Reentrant));
                })
                .unwrap();
                assert_eq!(glib::MainContext::thread_default(), Some(outer.clone()));
                let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let _ = host.enter::<()>(|_| panic!("synthetic host callback"));
                }));
                assert!(panic.is_err());
                assert_eq!(glib::MainContext::thread_default(), Some(outer.clone()));
                assert_eq!(host.poll(), Ok(0));
            })
            .unwrap();
    }

    #[test]
    fn cancellation_drops_local_future_under_original_private_context() {
        struct Witness(glib::MainContext, Rc<Cell<Option<bool>>>);
        impl Drop for Witness {
            fn drop(&mut self) {
                self.1.set(Some(
                    glib::MainContext::thread_default() == Some(self.0.clone()),
                ));
            }
        }
        let host = HostContext::new();
        let dropped = Rc::new(Cell::new(None));
        let mut job = Some(
            host.enter(|context| {
                let witness = Witness(context.clone(), dropped.clone());
                context.spawn_local(async move {
                    let _witness = witness;
                    std::future::pending::<()>().await;
                })
            })
            .unwrap(),
        );
        host.poll().unwrap();
        assert_eq!(dropped.get(), None);
        host.enter(|_| {
            assert_eq!(host.cancel(&mut job), Err(ContextError::Reentrant));
            assert!(job.is_some());
            job.as_ref().unwrap().abort();
        })
        .unwrap();
        host.poll().unwrap();
        assert_eq!(dropped.get(), None, "abort alone retains the future");
        host.cancel(&mut job).unwrap();
        assert!(job.is_none());
        assert_eq!(dropped.get(), Some(true));
    }
}
