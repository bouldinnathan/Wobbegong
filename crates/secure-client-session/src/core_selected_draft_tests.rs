//! Exact selected conversation ancestry with synthetic endpoint output guards.
use super::*;
#[path = "core_selected_draft_delivery_tests.rs"]
mod delivery;
use crate::CoreMessageDraftHandoffV1;

fn queue_draft(f: &mut Fixture, n: u64, name: &[u8; 16]) {
    let value = UntrustedRequestV1::new(
        &ATTACHMENT,
        n,
        UntrustedCommandV1::PrepareDraft {
            conversation: UntrustedReferenceV1::new(ReferenceKindV1::Conversation, name).unwrap(),
            body: "selected literal é\0",
        },
    )
    .unwrap();
    queue(&mut f.core, &mut f.client, &value);
}
fn take_draft(f: &mut Fixture, h: &mut CoreMessageDraftHandoffV1) -> crate::CoreMessageDraftWorkV1 {
    let mut work = None;
    bounded(|| {
        f.core.poll_once().unwrap();
        work = h.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

#[test]
fn selected_draft_requires_publication_exact_resources_and_original_unlock() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0, 1]);
    let mut f = Fixture::new(&registry, 0);
    let s = Selected::new(&mut f);
    let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    let (name, _) = s.names();
    s.stage(&mut f, &flags());
    ready(&mut f, s.number);
    queue_draft(&mut f, s.number + 1, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Rejected {
            refusal: RefusalV1::Stale,
            ..
        }
    ));
    delivered(&mut f, &s);
    queue_draft(&mut f, s.number + 2, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            command: CommandKindV1::PrepareDraft,
            ..
        }
    ));
    let work = take_draft(&mut f, &mut h);
    work.check_selected_conversation(&s.resources).unwrap();
    assert!(work.belongs_to_selected_conversation(&s.resources).unwrap());
    work.check_completed_unlock(&f.intent).unwrap();
    work.with_inputs(|reference, body| {
        assert_eq!(reference.opaque(), &name);
        assert_eq!(body, "selected literal é\0");
    })
    .unwrap();
    let mut other = Fixture::new(&registry, 1);
    let other_s = Selected::new(&mut other);
    other_s.stage(&mut other, &flags());
    ready(&mut other, other_s.number);
    delivered(&mut other, &other_s);
    assert!(
        !work
            .belongs_to_selected_conversation(&other_s.resources)
            .unwrap()
    );
    assert!(
        work.check_selected_conversation(&other_s.resources)
            .is_err()
    );
    assert!(work.check_completed_unlock(&other.intent).is_err());
    let parent_remaining = s.resources.remaining().unwrap();
    assert!(work.remaining().unwrap() <= parent_remaining);
    f.core.close();
    drop(work);
    drop(h);
    drop(s);
    f.finish();
    other.core.close();
    drop(other_s);
    other.finish();
}

#[test]
fn selected_draft_release_during_callback_discards_result_and_cannot_revive() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let (_files, registry) = registry(&[0]);
    let mut f = Fixture::new(&registry, 0);
    let s = Selected::new(&mut f);
    let mut h = f.core.install_message_draft_handoff(&f.catalogue).unwrap();
    s.stage(&mut f, &flags());
    ready(&mut f, s.number);
    delivered(&mut f, &s);
    let (name, _) = s.names();
    queue_draft(&mut f, s.number + 1, &name);
    assert!(matches!(
        next_event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Accepted {
            command: CommandKindV1::PrepareDraft,
            ..
        }
    ));
    let work = take_draft(&mut f, &mut h);
    assert!(
        work.with_inputs(|_, _| {
            f.core
                .state
                .as_mut()
                .unwrap()
                .release_conversation_reference(ReferenceKindV1::Conversation, &name)
                .unwrap();
        })
        .is_err()
    );
    assert!(work.check_current().is_err());
    f.core.close();
    drop(work);
    drop(h);
    drop(s);
    f.finish();
}
