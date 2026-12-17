// Actual encrypted intake; registry topology and endpoint output are fixtures.
use super::*;
#[path = "core_draft_delivery_tests.rs"]
mod delivery;
use crate::{CoreMessageDraftHandoffV1, CoreMessageDraftWorkV1};

fn queue_draft(f: &mut Fixture, n: u64, name: &[u8; 16]) {
    let value = UntrustedRequestV1::new(
        &ATTACHMENT,
        n,
        UntrustedCommandV1::PrepareDraft {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap(),
            body: "literal é e\u{301}\0 <b>draft</b>",
        },
    )
    .unwrap();
    queue(&mut f.core, &mut f.client, &value);
}
fn accepted_draft(f: &mut Fixture, n: u64) {
    let name = f.names[0];
    queue_draft(f, n, &name);
    bounded(|| {
        f.core.poll_once().unwrap();
        f.core
            .state
            .as_ref()
            .unwrap()
            .requests
            .iter()
            .flatten()
            .any(|r| r.number == n && r.phase == Phase::Capture)
    });
    bounded(|| {
        f.core.state.as_mut().unwrap().protocol.poll_once().unwrap();
        let Some(event) = f.client.with_next_event(|e| e).unwrap() else {
            return false;
        };
        assert!(
            matches!(event,PeerRequestEventV1::Accepted { request_number,command:CommandKindV1::PrepareDraft } if request_number==n)
        );
        true
    });
}
fn take_draft(f: &mut Fixture, h: &mut CoreMessageDraftHandoffV1) -> CoreMessageDraftWorkV1 {
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = h.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}
fn refused_draft(f: &mut Fixture, n: u64) {
    assert!(
        matches!(next_event(&mut f.core,&mut f.client),PeerRequestEventV1::Terminal {
        request_number,command:CommandKindV1::PrepareDraft,completion:CompletionV1::Refused,
        effect:EffectDispositionV1::NotApplicable,refusal:Some(RefusalV1::Unavailable) } if request_number==n)
    );
    acknowledge(&mut f.core, &mut f.client, n);
}

#[test]
fn draft_intake_is_explicit_once_only_literal_charged_and_parent_bound() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    queue_draft(&mut f, 5, &[0x51; 16]);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Unavailable,
            ..
        }
    ));
    let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    assert!(h.take_request().unwrap().is_none());
    accepted_draft(&mut f, 6);
    let before = f.pool.test_usage().0;
    let mut work = take_draft(&mut f, &mut h);
    assert!(f.pool.test_usage().0 >= before + work.backing_limit());
    assert!(h.take_request().unwrap().is_none());
    work.check_completed_unlock(&f.intent).unwrap();
    work.check_catalogue(&f.page).unwrap();
    assert!(work.belongs_to_catalogue(&f.page).unwrap());
    work.with_inputs(|name, body| {
        assert_eq!(name.opaque(), &f.names[0]);
        assert_eq!(body, "literal é e\u{301}\0 <b>draft</b>");
    })
    .unwrap();
    let parent_remaining = f.page.remaining().unwrap();
    assert!(work.remaining().unwrap() <= parent_remaining);
    let state = f.core.state.as_ref().unwrap();
    let r = state.requests[state.index(6).unwrap()].as_ref().unwrap();
    assert_eq!(r.work_deadline, f.deadline);
    assert!(r.snapshot.is_none());
    let charge = work.reserve_native_data().unwrap();
    assert_eq!(charge.backing_limit(), work.backing_limit());
    assert!(work.reserve_native_data().is_err());
    let name = f.names[0];
    queue_draft(&mut f, 7, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Busy,
            ..
        }
    ));
    work.refuse_unavailable().unwrap();
    refused_draft(&mut f, 6);
    drop(charge);
    accepted_draft(&mut f, 8);
    take_draft(&mut f, &mut h).refuse_unavailable().unwrap();
    refused_draft(&mut f, 8);
    f.core.close();
    assert!(!h.is_current().unwrap());
    drop(h);
    f.finish();
}

#[test]
fn draft_requires_publication_and_rejects_foreign_or_duplicate_installation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    for duplicate in [false, true] {
        let mut f = Fixture::new(&registry, false, 0);
        let mut other = Fixture::new(&registry, true, 1);
        let h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        let name = f.names[0];
        queue_draft(&mut f, 5, &name);
        assert!(matches!(
            next_event(&mut f.core, &mut f.client),
            PeerRequestEventV1::Rejected {
                refusal: RefusalV1::Stale,
                ..
            }
        ));
        let catalogue = if duplicate {
            &f.catalogue
        } else {
            &other.catalogue
        };
        assert!(f.core.install_message_draft_handoff(catalogue).is_err());
        assert!(f.core.is_closed());
        drop(h);
        f.finish();
        other.core.close();
        other.finish();
    }
}

#[test]
fn draft_release_panic_and_expiry_revoke_original_work_without_replacement() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    for fault in 0..3 {
        let mut f = Fixture::new(&registry, true, 0);
        let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        accepted_draft(&mut f, 5);
        if fault == 2 {
            let state = f.core.state.as_mut().unwrap();
            let index = state.index(5).unwrap();
            state.requests[index].as_mut().unwrap().work_deadline =
                state.check().unwrap() + 300_000_000;
        }
        let work = take_draft(&mut f, &mut h);
        match fault {
            0 => {
                f.core
                    .state
                    .as_mut()
                    .unwrap()
                    .release_catalogue_reference(ReferenceKindV1::Conversation, &f.names[0])
                    .unwrap();
            }
            1 => {
                assert!(
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || work.with_inputs(|_, _| panic!("controlled unwind"))
                    ))
                    .is_err()
                );
            }
            _ => std::thread::sleep(Duration::from_millis(350)),
        }
        assert!(work.check_current().is_err());
        assert!(h.take_request().unwrap().is_none());
        f.core.close();
        drop(work);
        drop(h);
        f.finish();
    }
}

#[test]
fn draft_data_charge_survives_refusal_and_closed_scope_until_actual_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, true, 0);
    let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    accepted_draft(&mut f, 5);
    let mut work = take_draft(&mut f, &mut h);
    let data = work.reserve_native_data().unwrap();
    let limit = data.backing_limit();
    work.refuse_unavailable().unwrap();
    refused_draft(&mut f, 5);
    f.core.close();
    drop(h);
    assert!(f.pool.test_usage().0 >= limit);
    drop(data);
    f.finish();
}

#[test]
fn draft_dropped_unfinished_work_or_intake_closes_core() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    for work_drop in [false, true] {
        let mut f = Fixture::new(&registry, true, 0);
        let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
        if work_drop {
            accepted_draft(&mut f, 5);
            drop(take_draft(&mut f, &mut h));
        }
        drop(h);
        assert!(f.core.poll_once().is_err());
        assert!(f.core.is_closed());
        f.finish();
    }
}
