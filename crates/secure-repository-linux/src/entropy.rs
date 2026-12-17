//! Private OS entropy boundary. No caller, feature or environment override.

use crate::{ErrorKind, ErrorStage, LinuxStorageError};

pub(super) fn fill(bytes: &mut [u8], stage: ErrorStage) -> Result<(), LinuxStorageError> {
    #[cfg(test)]
    if let Some(result) = fault::fill(bytes, stage) {
        return result;
    }
    getrandom::fill(bytes).map_err(|_| LinuxStorageError::new(ErrorKind::EntropyUnavailable, stage))
}

// This entire seam exists only in this crate's unit-test executable. Downstream
// integration tests and every library build retain only the OS provider above.
#[cfg(test)]
pub(crate) mod fault {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::marker::PhantomData;
    use std::rc::Rc;

    use super::{ErrorKind, ErrorStage, LinuxStorageError};

    pub(crate) enum Step {
        Value(u8),
        FailAfterWrite(u8),
    }

    std::thread_local! {
        static SCRIPT: RefCell<Option<VecDeque<Step>>> = const { RefCell::new(None) };
    }

    // Not Send/Sync: an override cannot be installed on one thread and cleared
    // on another. Async users must use a current-thread test runtime.
    pub(crate) struct Guard {
        thread: std::thread::ThreadId,
        _not_send: PhantomData<Rc<()>>,
    }

    impl Guard {
        pub(crate) fn install(steps: impl IntoIterator<Item = Step>) -> Self {
            SCRIPT.with(|slot| {
                let mut slot = slot.borrow_mut();
                assert!(slot.is_none(), "nested entropy fault script");
                *slot = Some(steps.into_iter().collect());
            });
            Self {
                thread: std::thread::current().id(),
                _not_send: PhantomData,
            }
        }

        pub(crate) fn assert_consumed(&self) {
            assert_eq!(self.thread, std::thread::current().id());
            SCRIPT.with(|slot| {
                assert!(
                    slot.borrow().as_ref().unwrap().is_empty(),
                    "unused entropy fault step"
                );
            });
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            SCRIPT.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    pub(super) fn fill(
        bytes: &mut [u8],
        stage: ErrorStage,
    ) -> Option<Result<(), LinuxStorageError>> {
        SCRIPT.with(|slot| {
            let mut slot = slot.borrow_mut();
            let steps = slot.as_mut()?;
            let step = steps.pop_front().expect("unexpected extra entropy draw");
            Some(match step {
                Step::Value(value) => {
                    bytes.fill(value);
                    Ok(())
                }
                Step::FailAfterWrite(value) => {
                    // An OS provider need not leave the destination pristine
                    // when it returns an error. Never consume these bytes.
                    let partial = bytes.len().div_ceil(2);
                    bytes[..partial].fill(value);
                    Err(LinuxStorageError::new(ErrorKind::EntropyUnavailable, stage))
                }
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::fault::{Guard, Step};
    use crate::{ErrorKind, ErrorStage, SecretStoreHandle};

    #[test]
    fn failed_handle_entropy_never_returns_partially_written_bytes() {
        let guard = Guard::install([Step::FailAfterWrite(91)]);
        let error = SecretStoreHandle::generate().unwrap_err();
        assert_eq!(error.kind, ErrorKind::EntropyUnavailable);
        assert_eq!(error.stage(), ErrorStage::Configure);
        assert!(!error.retryable());
        guard.assert_consumed();
    }

    #[test]
    fn handle_generation_preserves_nonzero_import_contract() {
        let guard = Guard::install([Step::Value(0), Step::Value(31)]);
        assert_eq!(
            SecretStoreHandle::generate().unwrap_err().kind,
            ErrorKind::InvalidConfiguration
        );
        assert_eq!(
            SecretStoreHandle::generate().unwrap(),
            SecretStoreHandle::from_opaque_bytes([31; 32]).unwrap()
        );
        guard.assert_consumed();
    }

    #[test]
    fn fault_scope_cleans_up_on_unwind_and_never_falls_back_when_exhausted() {
        let failed = std::panic::catch_unwind(|| {
            let _guard = Guard::install([]);
            let _ = SecretStoreHandle::generate();
        });
        assert!(failed.is_err());
        let guard = Guard::install([Step::Value(41)]);
        assert!(SecretStoreHandle::generate().is_ok());
        guard.assert_consumed();
    }

    #[test]
    fn fault_scripts_are_thread_local() {
        let guard = Guard::install([Step::FailAfterWrite(51)]);
        std::thread::spawn(|| {
            let child_guard = Guard::install([Step::Value(61)]);
            assert!(SecretStoreHandle::generate().is_ok());
            child_guard.assert_consumed();
        })
        .join()
        .unwrap();
        assert_eq!(
            SecretStoreHandle::generate().unwrap_err().kind,
            ErrorKind::EntropyUnavailable
        );
        guard.assert_consumed();
    }
}
