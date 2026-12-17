//! Selected-profile adapter controls; no client attachment or output admission.
//!
//! These checks cover only the private transition from exact core issue work to
//! the retained selected-native operation. Full actual-child/desktop delivery
//! remains separately disabled and must retain its own supervision.
use super::super::super::NativeProfileInvitationIssueV1;
use super::*;
use wobbegong_secure_client_contract::command::{
    CommandKindV1, ContactInvitationDirectionV1, UntrustedCommandV1,
};
use wobbegong_secure_client_session::{
    CoreContactInvitationHandoffV1, CoreContactInvitationWorkV1,
};

fn invitation_work(
    fixture: &mut Fixture,
    handoff: &mut CoreContactInvitationHandoffV1,
    number: u64,
    direction: ContactInvitationDirectionV1,
) -> CoreContactInvitationWorkV1 {
    queue(
        &mut fixture.core,
        &mut fixture.client,
        number,
        UntrustedCommandV1::IssueContactInvitation { direction },
    );
    accepted(
        &mut fixture.core,
        &mut fixture.client,
        number,
        CommandKindV1::IssueContactInvitation,
    );
    let mut work = None;
    bounded(|| {
        fixture.core.poll_once().unwrap();
        work = handoff.take_request().unwrap();
        work.is_some()
    });
    work.unwrap()
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn selected_native_invitation_keeps_exact_direction_and_refuses_source_loss() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for (direction, lose_source) in [
        (ContactInvitationDirectionV1::Offer, false),
        (ContactInvitationDirectionV1::Response, true),
    ] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut fixture = Fixture::new(&local, &registry);
        let mut handoff = fixture
            .core
            .install_contact_invitation_handoff(&fixture.handoff)
            .unwrap();
        let work = invitation_work(&mut fixture, &mut handoff, 4, direction);
        assert_eq!(work.direction(), Ok(direction));
        let issue = NativeProfileInvitationIssueV1::prepare(&fixture.native, &fixture.intent, work)
            .unwrap();
        issue
            .check_native(&fixture.native, &fixture.intent)
            .unwrap();
        if lose_source {
            fixture.replies.advance_epoch();
            assert!(
                issue
                    .check_native(&fixture.native, &fixture.intent)
                    .is_err()
            );
            // A replacement source cannot revive the already issued request.
            assert!(
                issue
                    .check_native(&fixture.native, &fixture.intent)
                    .is_err()
            );
        } else {
            assert!(issue.check_native(&fixture.native, &fixture.intent).is_ok());
        }
        drop(issue);
        fixture.core.close();
        drop(handoff);
        fixture.finish(&local).await;
    }
}
