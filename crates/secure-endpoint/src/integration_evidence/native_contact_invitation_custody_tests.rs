//! Opt-in actual private custody; no human comparison or displayed GUI acceptance.
use super::*;
use crate::integration_evidence::{ClientContactCandidateV1, decode_canonical_contact_invite_v1};
use wobbegong_secure_identity::InviteDirectionV1;

const MARKER: &str = "native-invitation-file.ready";

async fn stored_bytes(party: &Party) -> Vec<u8> {
    let repository = checked(LinuxEncryptedRepository::open(party.config.clone()).await);
    let bytes = snapshot(&repository);
    drop(repository);
    incoming_released(party.id).await;
    bytes
}

fn inspect(bytes: &[u8], party: &Party, direction: InviteDirectionV1) {
    assert_eq!(&bytes[..12], b"WBG-INVITE\0\x01");
    let invite_len =
        usize::try_from(u32::from_be_bytes(bytes[12..16].try_into().unwrap())).unwrap();
    let history_len =
        usize::try_from(u32::from_be_bytes(bytes[16..20].try_into().unwrap())).unwrap();
    assert_eq!(bytes.len(), 20 + invite_len + history_len);
    let invite = &bytes[20..20 + invite_len];
    let history = &bytes[20 + invite_len..];
    assert!(
        history == party.history.as_bytes(),
        "native public history changed"
    );
    let candidate = checked(ClientContactCandidateV1::from_canonical(invite, history));
    assert!(
        candidate.identity_root() == party.contact.identity_root(),
        "native invitation changed account identity"
    );
    let signed = checked(decode_canonical_contact_invite_v1(invite, 512)).to_invite();
    checked(signed.check_signature());
    let now =
        checked(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)).as_secs() / 300;
    checked(candidate.check_context(direction, now));
    assert!(
        candidate
            .check_context(direction, signed.expiry_bucket())
            .is_err()
    );
    let other = if direction == InviteDirectionV1::Offer {
        InviteDirectionV1::Response
    } else {
        InviteDirectionV1::Offer
    };
    assert!(candidate.check_context(other, now).is_err());
}

async fn run(root: &Path) {
    let party = Party::first(root, 540).await;
    let before = stored_bytes(&party).await;
    let local = LocalSet::new();
    local.run_until(async {
        let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)));
        observer.observe(NativeLifecycleObservationV1::Active);
        tokio::task::yield_now().await;
        checked(controller.unlock(party.config.clone()).await);
        let mut previous = None;
        let mut retained = None;
        for direction in [InviteDirectionV1::Offer, InviteDirectionV1::Response] {
            let mut file = checked(controller.prepare_contact_invitation_file_v1(direction).await);
            let bytes = checked(file.with_bytes(|bytes| {
                inspect(bytes, &party, direction);
                bytes.to_vec()
            }));
            if let Some(old) = previous { assert!(bytes != old, "fresh issuance repeated exact file"); }
            previous = Some(bytes);
            retained = Some(file);
        }
        let (guard, mut reached) = recovery_faults::arm(Point::ContactInvitePrepared);
        let mut interrupted = Box::pin(controller.issue_fresh_contact_invitation_file_v1(InviteDirectionV1::Offer));
        tokio::select! {
            result = &mut reached => checked(result),
            _ = &mut interrupted => panic!("native invitation missed cancellation cut"),
            () = tokio::time::sleep(Duration::from_secs(10)) => panic!("native invitation cut timed out"),
        }
        observer.observe(NativeLifecycleObservationV1::SessionLocked);
        let file = retained.as_mut().unwrap();
        assert!(file.check().is_err());
        assert!(file.with_bytes(|_| panic!("locked invitation remained readable")).is_err());
        assert!(matches!(checked(timeout(Duration::from_secs(5), interrupted).await), Err(NativeLifecycleErrorV1::Interrupted)));
        drop(guard);
        controller.shutdown().await;
    }).await;
    local.await;
    incoming_released(party.id).await;
    assert!(
        stored_bytes(&party).await == before,
        "invitation issuance changed persistent state"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_invitation_file_real_custody_and_lock_cancellation() {
    let Some(root) = test_root(MARKER) else {
        return;
    };
    checked(timeout(CASE_BOUND, Box::pin(run(&root))).await);
    complete(&root, MARKER, b"native-invitation-file-v1:1\n");
}
