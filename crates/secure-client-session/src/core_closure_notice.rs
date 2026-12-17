//! Fixed historical feedback; never a cached operation or native permission.
#[cfg(feature = "linux-client-attachment-evidence")]
use std::boxed::Box;

/// Historical outcome of the most recent send observed by this core.
///
/// This does not describe attempts the renderer sent but the core never saw,
/// current delivery, peer consumption, native cleanup or permission to retry.
/// No request identifier, content, reference or lifetime handle is retained.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoreClosureNoticeV1 {
    /// No specific historical outcome is available.
    #[default]
    Unavailable,
    /// A core-observed send lacks a confirmed local outcome.
    SendUncertain,
    /// The recorded send was refused without applying it; earlier sends may differ.
    SendRefused,
    /// The recorded send's local-queue outcome was published, not delivered remotely.
    SendQueued,
    /// An unsupported operation was observed, without any recorded send outcome.
    Unsupported,
}

#[derive(Default)]
pub(super) struct Recorder {
    number: u64,
    candidate: CoreClosureNoticeV1,
    dirty: bool,
}

impl Recorder {
    pub(super) fn begin_command(&mut self, number: u64, command: contract::command::CommandKindV1) {
        if command == contract::command::CommandKindV1::SendDm {
            self.begin_send(number);
        }
    }
    pub(super) fn begin_send(&mut self, number: u64) {
        self.number = number;
        self.candidate = CoreClosureNoticeV1::SendUncertain;
        self.dirty = true;
    }

    pub(super) fn refused(&mut self, number: u64) {
        self.record(number, CoreClosureNoticeV1::SendRefused);
    }

    #[cfg(feature = "linux-core-unlock-intent-evidence")]
    pub(super) fn queued(&mut self, number: u64) {
        self.record(number, CoreClosureNoticeV1::SendQueued);
    }

    fn record(&mut self, number: u64, value: CoreClosureNoticeV1) {
        if number != 0 && number == self.number {
            self.candidate = value;
            self.dirty = true;
        }
    }

    pub(super) fn unsupported(&mut self) {
        if self.number == 0 {
            self.candidate = CoreClosureNoticeV1::Unsupported;
            self.dirty = true;
        }
    }

    pub(super) fn checkpoint(&mut self) {
        self.dirty = false;
    }

    pub(super) fn on_close(&self) -> CoreClosureNoticeV1 {
        if self.dirty {
            if self.number == 0 {
                CoreClosureNoticeV1::Unavailable
            } else {
                CoreClosureNoticeV1::SendUncertain
            }
        } else {
            self.candidate
        }
    }
}

#[cfg(feature = "linux-client-attachment-evidence")]
struct MovedCore<'a> {
    core: Option<Box<super::LinuxCoreSessionV1>>,
    notice: &'a mut CoreClosureNoticeV1,
}

#[cfg(feature = "linux-client-attachment-evidence")]
impl Drop for MovedCore<'_> {
    fn drop(&mut self) {
        if let Some(core) = self.core.as_mut() {
            core.close();
            *self.notice = core.closure_notice().unwrap_or_default();
        }
    }
}

#[cfg(feature = "linux-client-attachment-evidence")]
fn with_moved_core<R>(
    core: Box<super::LinuxCoreSessionV1>,
    notice: &mut CoreClosureNoticeV1,
    work: impl FnOnce(&mut super::LinuxCoreSessionV1) -> super::Result<R>,
) -> super::Result<(Box<super::LinuxCoreSessionV1>, R)> {
    let mut owner = MovedCore {
        core: Some(core),
        notice,
    };
    let result = work(owner.core.as_mut().ok_or(super::CoreSessionErrorV1)?)?;
    let core = owner.core.take().ok_or(super::CoreSessionErrorV1)?;
    Ok((core, result))
}

#[cfg(feature = "linux-client-attachment-evidence")]
pub(crate) fn poll_attachment_core(
    core: Box<super::LinuxCoreSessionV1>,
    notice: &mut CoreClosureNoticeV1,
) -> super::Result<Box<super::LinuxCoreSessionV1>> {
    with_moved_core(core, notice, super::LinuxCoreSessionV1::poll_once).map(|(core, _)| core)
}

#[cfg(test)]
mod tests {
    use super::super::{
        CoreSessionErrorV1,
        tests::{fixture, next_event, queue},
    };
    use super::*;

    #[test]
    fn positive_history_requires_closing_checkpoint() {
        for outcome in [
            CoreClosureNoticeV1::SendRefused,
            CoreClosureNoticeV1::SendQueued,
        ] {
            let mut value = Recorder::default();
            value.begin_send(7);
            value.checkpoint();
            value.record(7, outcome);
            assert_eq!(value.on_close(), CoreClosureNoticeV1::SendUncertain);
            value.checkpoint();
            assert_eq!(value.on_close(), outcome);
            assert_eq!(value.on_close(), outcome);
        }
    }

    #[test]
    fn newer_send_cannot_inherit_or_be_overwritten_by_an_old_outcome() {
        let mut value = Recorder::default();
        value.begin_send(7);
        value.record(7, CoreClosureNoticeV1::SendQueued);
        value.checkpoint();
        value.begin_send(8);
        assert_eq!(value.on_close(), CoreClosureNoticeV1::SendUncertain);
        value.record(7, CoreClosureNoticeV1::SendRefused);
        value.record(9, CoreClosureNoticeV1::SendQueued);
        value.checkpoint();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::SendUncertain);
        value.refused(8);
        value.checkpoint();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::SendRefused);
    }

    #[test]
    fn unsupported_does_not_erase_send_uncertainty_and_zero_is_not_a_send_result() {
        let mut value = Recorder::default();
        value.unsupported();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::Unavailable);
        value.checkpoint();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::Unsupported);
        value.begin_send(7);
        value.unsupported();
        value.checkpoint();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::SendUncertain);
        let mut value = Recorder::default();
        value.refused(0);
        value.checkpoint();
        assert_eq!(value.on_close(), CoreClosureNoticeV1::Unavailable);
    }

    #[test]
    fn actual_core_closing_storage_loss_cannot_publish_positive_history() {
        let (mut pool, mut core, _client) = fixture();
        assert_eq!(core.closure_notice(), None);
        let result = core.run(|state| {
            state.closure_notice.begin_send(7);
            state.closure_notice.refused(7);
            pool.close();
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(
            core.closure_notice(),
            Some(CoreClosureNoticeV1::SendUncertain)
        );
        core.close();
        assert_eq!(
            core.closure_notice(),
            Some(CoreClosureNoticeV1::SendUncertain)
        );
    }

    #[test]
    fn actual_core_error_and_unwind_keep_uncheckpointed_outcome_uncertain() {
        for unwind in [false, true] {
            let (_pool, mut core, _client) = fixture();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                core.run(|state| {
                    state.closure_notice.begin_send(7);
                    state.closure_notice.refused(7);
                    assert!(!unwind, "fixed closure fixture unwind");
                    Err::<(), _>(CoreSessionErrorV1)
                })
            }));
            if unwind {
                assert!(result.is_err());
            } else {
                assert!(result.unwrap().is_err());
            }
            assert_eq!(
                core.closure_notice(),
                Some(CoreClosureNoticeV1::SendUncertain)
            );
        }
    }

    #[test]
    fn encrypted_pipe_send_rejection_survives_core_disposal_without_identifiers() {
        use contract::{
            command::{
                ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1, UntrustedRequestV1,
            },
            response::RefusalV1,
        };
        let (pool, mut core, mut client) = fixture();
        let draft = [7; 16];
        let request = UntrustedRequestV1::new(
            &super::super::tests::ATTACHMENT,
            1,
            UntrustedCommandV1::SendDm {
                draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &draft).unwrap(),
            },
        )
        .unwrap();
        queue(&mut core, &mut client, &request);
        assert!(matches!(
            next_event(&mut core, &mut client),
            crate::PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Unavailable,
                ..
            }
        ));
        assert_eq!(core.closure_notice(), None);
        core.close();
        let notice = core.closure_notice();
        drop(core);
        assert_eq!(notice, Some(CoreClosureNoticeV1::SendRefused));
        client.close();
        assert_eq!(pool.test_usage(), (0, 0));
        assert_eq!(pool.test_class_usage(), (0, 0, 0));
    }

    #[test]
    fn encrypted_search_is_unsupported_without_erasing_prior_send_history() {
        use contract::{
            command::{
                CommandKindV1, ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1,
                UntrustedRequestV1,
            },
            response::RefusalV1,
        };
        for prior_send in [false, true] {
            let (pool, mut core, mut client) = fixture();
            let reference = [7; 16];
            if prior_send {
                let send = UntrustedRequestV1::new(
                    &super::super::tests::ATTACHMENT,
                    1,
                    UntrustedCommandV1::SendDm {
                        draft: UntrustedReferenceV1::new(ReferenceKindV1::Draft, &reference)
                            .unwrap(),
                    },
                )
                .unwrap();
                queue(&mut core, &mut client, &send);
                assert!(matches!(
                    next_event(&mut core, &mut client),
                    crate::PeerRequestEventV1::Rejected {
                        request_number: 1,
                        command: CommandKindV1::SendDm,
                        refusal: RefusalV1::Unavailable,
                    }
                ));
            }
            let number = if prior_send { 2 } else { 1 };
            let search = UntrustedRequestV1::new(
                &super::super::tests::ATTACHMENT,
                number,
                UntrustedCommandV1::Search {
                    conversation: UntrustedReferenceV1::new(
                        ReferenceKindV1::Conversation,
                        &reference,
                    )
                    .unwrap(),
                    query: "public fixture",
                    count: 1,
                    cursor: None,
                },
            )
            .unwrap();
            queue(&mut core, &mut client, &search);
            assert!(
                matches!(next_event(&mut core, &mut client), crate::PeerRequestEventV1::Rejected {
                request_number, command: CommandKindV1::Search, refusal: RefusalV1::Unsupported,
            } if request_number == number)
            );
            assert_eq!(core.closure_notice(), None);
            for _ in 0..2 {
                core.close();
                assert_eq!(
                    core.closure_notice(),
                    Some(if prior_send {
                        CoreClosureNoticeV1::SendRefused
                    } else {
                        CoreClosureNoticeV1::Unsupported
                    })
                );
            }
            client.close();
            assert_eq!(pool.test_usage(), (0, 0));
            assert_eq!(pool.test_class_usage(), (0, 0, 0));
        }
    }

    #[test]
    #[cfg(feature = "linux-client-attachment-evidence")]
    fn moved_core_poll_failure_retains_checkpointed_history_and_releases_storage() {
        let (mut pool, mut core, mut client) = fixture();
        core.run(|state| {
            state.closure_notice.begin_send(7);
            state.closure_notice.refused(7);
            Ok(())
        })
        .unwrap();
        let mut notice = CoreClosureNoticeV1::Unavailable;
        pool.close();
        assert!(poll_attachment_core(Box::new(core), &mut notice).is_err());
        assert_eq!(notice, CoreClosureNoticeV1::SendRefused);
        client.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    #[cfg(feature = "linux-client-attachment-evidence")]
    fn moved_core_unwind_retains_uncertainty_without_leaking_core_charges() {
        let (pool, core, mut client) = fixture();
        let mut notice = CoreClosureNoticeV1::Unavailable;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            with_moved_core(Box::new(core), &mut notice, |core| {
                core.run::<()>(|state| {
                    state.closure_notice.begin_send(7);
                    state.closure_notice.refused(7);
                    panic!("fixed moved-core unwind");
                })
            })
        }));
        assert!(result.is_err());
        assert_eq!(notice, CoreClosureNoticeV1::SendUncertain);
        client.close();
        assert_eq!(pool.test_usage(), (0, 0));
    }

    #[test]
    #[cfg(feature = "linux-client-attachment-evidence")]
    fn moved_core_success_returns_original_live_owner_without_publishing_notice() {
        let (_pool, core, _client) = fixture();
        let core = Box::new(core);
        let original = std::ptr::from_ref(&*core);
        let mut notice = CoreClosureNoticeV1::Unavailable;
        let mut core = poll_attachment_core(core, &mut notice).unwrap();
        assert_eq!(std::ptr::from_ref(&*core), original);
        assert!(!core.is_closed());
        assert_eq!(core.closure_notice(), None);
        assert_eq!(notice, CoreClosureNoticeV1::Unavailable);
        core.close();
    }
}
