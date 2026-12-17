// Disposable native content, seeded through custodied public operations only.
use super::*;
use crate::integration_evidence::{
    ClientConversationListRequestV1, ContactInviteRequestV1, MessagePageRequestV1,
    NativeFirstDeviceSessionV1, OwnedContactPinRequestV1, OwnedDmRequestV1,
    OwnedPrekeyIssueRequestV1,
};
use crate::{EventId, ExpiryBucket, Lane, OpaqueRouteHandle, RecipientRoute, RouteDirection};
use wobbegong_secure_identity::{InviteDirectionV1, verify_expiring_contact_v1};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, SecretStoreHandle};

const BODIES: [&str; 2] = [
    "public supervised content first",
    "public supervised content second",
];

pub(super) fn is_case(case: &str) -> bool {
    matches!(
        case,
        "native-unlock-content"
            | "native-unlock-content-journal"
            | "native-unlock-content-catalogue"
            | "native-unlock-content-lock"
            | "native-unlock-content-source"
            | "native-unlock-content-invitation-offer"
            | "native-unlock-content-invitation-response"
            | "native-unlock-content-invitation-cancel"
            | "native-unlock-content-invitation-source"
            | "native-unlock-gtk-content"
            | "native-unlock-gtk-content-lock"
            | "native-unlock-gtk-content-source"
            | "native-unlock-gtk-content-display"
            | "native-unlock-gtk-content-display-stepped"
            | "native-unlock-gtk-content-catalogue"
            | "native-unlock-gtk-content-messages"
            | "native-unlock-gtk-content-expiry"
            | "native-unlock-gtk-content-manual-lock"
            | "native-unlock-gtk-content-literal"
            | "native-unlock-gtk-content-expiry-paint"
    )
}

pub(super) fn invitation_interruption(case: &str) -> bool {
    matches!(
        case,
        "native-unlock-content-invitation-cancel" | "native-unlock-content-invitation-source"
    )
}

fn invitation_case(case: &str) -> bool {
    invitation_interruption(case)
        || matches!(
            case,
            "native-unlock-content-invitation-offer" | "native-unlock-content-invitation-response"
        )
}

fn conversation_count(case: &str) -> usize {
    if case == "native-unlock-gtk-content-catalogue" {
        5
    } else {
        2
    }
}

fn bodies(case: &str) -> Vec<String> {
    if case == "native-unlock-gtk-content-literal" {
        vec![
            "<b>public & literal</b>\\path\n\t\u{202e}\0".into(),
            "界".repeat(2730) + "XY",
        ]
    } else if case == "native-unlock-gtk-content-messages" {
        [
            BODIES[0],
            BODIES[1],
            "public supervised content third",
            "public supervised content fourth",
            "public supervised content fifth",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    } else {
        BODIES.into_iter().map(str::to_owned).collect()
    }
}

pub(super) async fn seed(files: &Files, local: &mut NativeFirstDeviceSessionV1, case: &str) {
    seed_inner(files, local, case, None).await;
}

pub(super) async fn seed_for_send(
    files: &Files,
    local: &mut NativeFirstDeviceSessionV1,
    case: &str,
    current: ExpiryBucket,
    expiry: ExpiryBucket,
) {
    seed_inner(files, local, case, Some((current, expiry))).await;
}

async fn seed_inner(
    files: &Files,
    local: &mut NativeFirstDeviceSessionV1,
    case: &str,
    send_expiry: Option<(ExpiryBucket, ExpiryBucket)>,
) {
    assert!(is_case(case));
    if invitation_case(case) {
        // Public assertion data from the actual disposable selected owner.
        // The product never reads this file or receives it as authorization.
        let root = local.manifest().await.unwrap().identity_root().to_bytes();
        std::fs::write("/native-invitation-root", root).unwrap();
    }
    let bodies = bodies(case);
    for (index, name) in [
        "content-one.db",
        "content-two.db",
        "content-three.db",
        "content-four.db",
        "content-five.db",
    ]
    .into_iter()
    .take(conversation_count(case))
    .enumerate()
    {
        Box::pin(seed_peer(
            files,
            local,
            case,
            index,
            name,
            &bodies,
            send_expiry,
        ))
        .await;
    }
}

async fn seed_peer(
    files: &Files,
    local: &mut NativeFirstDeviceSessionV1,
    case: &str,
    index: usize,
    name: &str,
    bodies: &[String],
    send_expiry: Option<(ExpiryBucket, ExpiryBucket)>,
) {
    let marker = 0x71 + u8::try_from(index).unwrap();
    let config = NativeRepositoryConfig::new(
        files.path(name),
        SecretStoreHandle::from_opaque_bytes([marker; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let mut peer = NativeFirstDeviceSessionV1::locked();
    let identity = peer.create(config).await.unwrap();
    let history = peer.identity_history().await.unwrap();
    let (invite_current, invite_expiry) = send_expiry.unwrap_or((
        ExpiryBucket::new(500).unwrap(),
        ExpiryBucket::new(900).unwrap(),
    ));
    let invite = peer
        .issue_contact_invite_v1(
            &ContactInviteRequestV1::new(invite_current, invite_expiry, InviteDirectionV1::Offer)
                .unwrap(),
        )
        .await
        .unwrap();
    let root = identity.identity_root();
    let contact = verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        InviteDirectionV1::Offer,
        invite_current.get(),
    )
    .unwrap();
    let distinct = root != local.manifest().await.unwrap().identity_root();
    assert!(distinct, "disposable peer must have a distinct identity");
    let keys = peer
        .issue_prekeys_v1(
            &OwnedPrekeyIssueRequestV1::new(1, 1, 1, invite_expiry, invite_current).unwrap(),
        )
        .await
        .unwrap();
    assert!(keys.contract_commit().is_some() && keys.bundles().len() == 1);
    assert_eq!(keys.bundles()[0].expiry, invite_expiry);
    let routes = [RecipientRoute::from_parts(
        identity.local_device(),
        history
            .current_manifest()
            .manifest()
            .device(identity.local_device())
            .unwrap()
            .credential()
            .keys()
            .route_prekey_x25519(),
        1,
        RouteDirection::Outbound,
        OpaqueRouteHandle::from_bytes([marker; 32]),
        Lane::Standard,
        send_expiry.map_or_else(|| ExpiryBucket::new(900).unwrap(), |(_, expiry)| expiry),
    )
    .unwrap()];
    let pin = local
        .pin_contact_history_v2(&OwnedContactPinRequestV1::new(contact, &history, None).unwrap())
        .await
        .unwrap();
    assert!(pin.contract_commit().is_some());
    let conversation = local.resolve_client_conversation_v1(contact).await.unwrap();
    for (ordinal, body) in bodies.iter().enumerate() {
        let mut event = [marker + u8::try_from(ordinal * 4).unwrap(); 32];
        if matches!(
            case,
            "native-unlock-gtk-content-catalogue" | "native-unlock-gtk-content-messages"
        ) {
            // Keep the old fixture IDs byte-identical; expanded fixtures
            // encode both axes without collisions between conversations.
            event = [marker; 32];
            event[31] = u8::try_from(ordinal).unwrap();
        }
        let request = OwnedDmRequestV1::new(
            conversation.conversation_id(),
            EventId::from_bytes(event),
            1,
            body,
            contact,
            ExpiryBucket::new(800).unwrap(),
            &routes,
            if ordinal == 0 { keys.bundles() } else { &[] },
            800,
        )
        .unwrap();
        let commit = local.prepare_and_commit_dm_v1(&request).await.unwrap();
        assert!(commit.submissions().len() == 1 && !commit.may_report_local_durable());
    }
    peer.lock();
    drop(peer);
    await_peer_release(marker).await;
}

async fn await_peer_release(marker: u8) {
    let connection = zbus::Connection::session().await.unwrap();
    let proxy = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    let name = format!(
        "org.wobbegong.Repository.h{}",
        format!("{marker:02x}").repeat(32)
    );
    timeout(Duration::from_secs(3), async {
        while proxy
            .name_has_owner(name.as_str().try_into().unwrap())
            .await
            .unwrap()
        {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

pub(super) async fn verify_reopened(owner: &mut NativeFirstDeviceSessionV1, case: &str) {
    let bodies = bodies(case);
    let mut catalogue = owner
        .list_client_conversations_v1(&ClientConversationListRequestV1::new(32, None).unwrap())
        .await
        .unwrap();
    assert!(
        catalogue.conversations().len() == conversation_count(case)
            && catalogue.take_next_cursor().is_none()
    );
    for conversation in catalogue.conversations() {
        let mut page = owner
            .read_message_page_v1(
                &MessagePageRequestV1::for_conversation(conversation, 64, None).unwrap(),
            )
            .await
            .unwrap();
        assert!(page.messages().len() == bodies.len() && page.take_next_cursor().is_none());
        let mut seen = vec![false; bodies.len()];
        for item in page.messages() {
            let index = bodies.iter().position(|body| *body == item.body()).unwrap();
            assert!(!std::mem::replace(&mut seen[index], true));
        }
        assert!(seen.into_iter().all(|value| value));
    }
}

pub(super) fn completes_read(case: &str) -> bool {
    matches!(
        case,
        "native-unlock-content"
            | "native-unlock-content-invitation-offer"
            | "native-unlock-content-invitation-response"
            | "native-unlock-content-journal"
            | "native-unlock-content-catalogue"
            | "native-unlock-gtk-content"
            | "native-unlock-gtk-content-catalogue"
            | "native-unlock-gtk-content-messages"
            | "native-unlock-gtk-content-expiry"
            | "native-unlock-gtk-content-literal"
            | "native-unlock-gtk-content-expiry-paint"
    )
}

fn completed(case: &str) -> bool {
    let expected: &[u8] = if completes_read(case) {
        b"content-complete\n"
    } else {
        b"content-held\n"
    };
    std::fs::read("/native-peer-step").unwrap() == expected
}

pub(super) async fn wait_completed(case: &str) {
    timeout(Duration::from_secs(30), async {
        while !completed(case) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("joined-content-timeout");
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum InvitationRetirement {
    RefusalObserved,
    ClosedWithoutViewObserved,
    ForcedBeforePeerObservation,
}

impl InvitationRetirement {
    fn conclusive(self) -> bool {
        matches!(
            self,
            Self::RefusalObserved | Self::ClosedWithoutViewObserved
        )
    }
}

fn invitation_retirement(
    marker: &[u8],
    status: std::process::ExitStatus,
) -> Option<InvitationRetirement> {
    let terminal = status.code() == Some(71) || status.signal() == Some(9);
    match marker {
        b"invitation-refused\n" if terminal => Some(InvitationRetirement::RefusalObserved),
        b"invitation-retired\n" if terminal => {
            Some(InvitationRetirement::ClosedWithoutViewObserved)
        }
        b"invitation-pending\n" if status.signal() == Some(9) => {
            Some(InvitationRetirement::ForcedBeforePeerObservation)
        }
        _ => None,
    }
}

#[test]
fn prepared_invitation_retirement_keeps_unobserved_output_unknown() {
    let killed = std::process::ExitStatus::from_raw(9);
    let refused = std::process::ExitStatus::from_raw(71 << 8);
    assert_eq!(
        invitation_retirement(b"invitation-pending\n", killed),
        Some(InvitationRetirement::ForcedBeforePeerObservation)
    );
    assert_eq!(
        invitation_retirement(b"invitation-refused\n", refused),
        Some(InvitationRetirement::RefusalObserved)
    );
    assert_eq!(
        invitation_retirement(b"invitation-retired\n", refused),
        Some(InvitationRetirement::ClosedWithoutViewObserved)
    );
    assert_eq!(
        invitation_retirement(b"invitation-pending\n", refused),
        None
    );
    assert_eq!(
        invitation_retirement(b"invitation-unexpected-output\n", killed),
        None
    );
    assert_eq!(invitation_retirement(b"content-complete\n", refused), None);
    assert!(InvitationRetirement::RefusalObserved.conclusive());
    assert!(InvitationRetirement::ClosedWithoutViewObserved.conclusive());
    assert!(!InvitationRetirement::ForcedBeforePeerObservation.conclusive());
}

pub(super) fn assert_retirement(case: &str, status: std::process::ExitStatus) -> bool {
    let marker = std::fs::read("/native-peer-step").unwrap();
    if invitation_interruption(case) {
        // Prepared+Accepted+custody and actual loss are witnessed by the parent.
        // Forced teardown is output-unknown; it is not a protocol no-output pass.
        let outcome = invitation_retirement(&marker, status)
            .expect("prepared invitation did not produce the required retirement witness");
        let conclusive = outcome.conclusive();
        let label: &[u8] = match outcome {
            InvitationRetirement::RefusalObserved => b"invitation-negative peer-refusal-observed\n",
            InvitationRetirement::ClosedWithoutViewObserved => {
                b"invitation-negative peer-closed-no-view-observed\n"
            }
            InvitationRetirement::ForcedBeforePeerObservation => {
                b"invitation-negative forced-before-peer-observation-output-unknown\n"
            }
        };
        std::io::Write::write_all(
            &mut std::fs::OpenOptions::new()
                .append(true)
                .open("/native-peer-timing")
                .unwrap(),
            label,
        )
        .unwrap();
        return conclusive;
    }
    if case == "native-unlock-gtk-content-manual-lock" {
        assert!(
            marker == b"locked-acknowledged\n",
            "actual Lock completion required"
        );
        return true;
    }
    if matches!(
        case,
        "native-unlock-gtk-content-display" | "native-unlock-gtk-content-display-stepped"
    ) {
        let loss = std::fs::read("/native-display-loss").unwrap();
        assert!(
            loss == b"display-closed\n",
            "actual display-loss witness required"
        );
        if case.ends_with("-stepped") {
            assert!(
                marker == b"content-retired\n",
                "stepped case requires checked GTK clearing"
            );
        }
    }
    if completes_read(case) {
        let completed = marker == b"content-complete\n";
        assert!(completed, "fixed content completion required");
    } else {
        assert!(
            (marker == b"content-retired\n"
                && (status.code() == Some(71) || status.signal() == Some(9)))
                || (marker == b"content-held\n" && status.signal() == Some(9)),
            "content loss requires witnessed retirement or exact-child kill"
        );
    }
    true
}
