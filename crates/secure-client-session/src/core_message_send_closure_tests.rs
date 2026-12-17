//! Historical outcome retention at the actual encrypted publication boundary.
use super::*;
use crate::CoreClosureNoticeV1;

#[test]
fn newer_encrypted_send_refusal_replaces_queued_history_after_old_guard_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let o = Outcome::new(&mut f);
    let failed = Rc::new(Cell::new(false));
    o.stage(&mut f, ApplicationDispositionV1::Applied, &failed);
    ready(&mut f);
    delivered(&mut f, &o.name(), ApplicationDispositionV1::Applied);

    // A separate invalid draft reaches the real encrypted command intake. The
    // earlier published outcome must not describe this later refused attempt.
    queue_send(&mut f, 7, &[0xa7; 16]);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            request_number: 7,
            command: CommandKindV1::SendDm,
            ..
        }
    ));
    assert_eq!(f.core.closure_notice(), None);
    failed.set(true);
    assert!(f.core.poll_once().is_err());
    for _ in 0..2 {
        assert_eq!(
            f.core.closure_notice(),
            Some(CoreClosureNoticeV1::SendRefused)
        );
        f.core.close();
    }
    drop(o);
    f.finish();
}

#[test]
fn queued_history_requires_delivered_outcome_and_survives_later_guard_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for application in [
        ApplicationDispositionV1::Applied,
        ApplicationDispositionV1::AlreadyApplied,
    ] {
        for phase in 0..4 {
            let (_files, registry) = registry(&[0]);
            let mut f = Fixture::new(&registry, true, 0);
            let o = Outcome::new(&mut f);
            let failed = Rc::new(Cell::new(false));
            o.stage(&mut f, application, &failed);
            if phase > 0 {
                assert!(matches!(
                    next_event(&mut f.core, &mut f.client),
                    PeerRequestEventV1::Terminal {
                        command: CommandKindV1::SendDm,
                        completion: CompletionV1::Succeeded,
                        ..
                    }
                ));
            }
            if phase > 1 {
                assert!(matches!(
                    next_event(&mut f.core, &mut f.client),
                    PeerRequestEventV1::View(PeerViewEventV1::Ready {
                        kind: ViewKindV1::Operation,
                        ..
                    })
                ));
            }
            if phase > 2 {
                delivered(&mut f, &o.name(), application);
            }
            assert_eq!(f.core.closure_notice(), None);
            failed.set(true);
            assert!(f.core.poll_once().is_err());
            let expected = if phase == 3 {
                CoreClosureNoticeV1::SendQueued
            } else {
                CoreClosureNoticeV1::SendUncertain
            };
            assert_eq!(f.core.closure_notice(), Some(expected));
            f.core.close();
            assert_eq!(f.core.closure_notice(), Some(expected));
            drop(o);
            f.finish();
        }
    }
}
