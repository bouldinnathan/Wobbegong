// Fixed protocol-only acceptance script. No keys, native store, human or GTK grant.
use std::{
    io::Read,
    time::{Duration, Instant},
};
use wobbegong_secure_client_contract::{
    command::{
        CommandKindV1, ContactInvitationDirectionV1, MAX_CONTACT_INVITATION_CHUNK_BYTES_V1,
        MAX_CONTACT_INVITATION_FILE_BYTES_V1, ReferenceKindV1, UntrustedCommandV1,
        UntrustedReferenceV1,
    },
    response::{
        AuthorV1, CompletionV1, ControlDispositionV1, EffectDispositionV1, LifecycleStateV1,
        RefusalV1, UntrustedViewV1, ViewKindV1,
    },
};
use wobbegong_secure_client_session::{
    GuiCommandQueuedV1, LinuxGuiPeerV1, PeerRequestEventV1, PeerViewEventV1, ProtocolQueueResultV1,
    TerminalRetirementV1, ViewControlResultV1,
};
use wobbegong_secure_endpoint::integration_evidence::{
    ClientContactCandidateV1, decode_canonical_contact_invite_v1,
};
use wobbegong_secure_identity::InviteDirectionV1;
use zeroize::Zeroizing;

const SCRIPT_LIMIT: Duration = Duration::from_secs(45);

struct Name {
    kind: ReferenceKindV1,
    bytes: Zeroizing<[u8; 16]>,
}
impl Name {
    fn capture(value: &UntrustedReferenceV1<'_>) -> Self {
        Self {
            kind: value.kind(),
            bytes: Zeroizing::new(*value.opaque()),
        }
    }
    fn reference(&self) -> Result<UntrustedReferenceV1<'_>, ()> {
        UntrustedReferenceV1::new(self.kind, &self.bytes).map_err(|_| ())
    }
}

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
    )
}

fn wait_release(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<(), ()> {
    while std::fs::read("/prompt-release").map_err(|_| ())? != b"read-content\n" {
        if began.elapsed() >= SCRIPT_LIMIT {
            return Err(());
        }
        peer.poll_once().map_err(|_| ())?;
        if peer.with_next_event(|_| ()).map_err(|_| ())?.is_some() {
            return Err(());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

fn next_event(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<PeerRequestEventV1, ()> {
    loop {
        if began.elapsed() >= SCRIPT_LIMIT {
            return Err(());
        }
        peer.poll_once().map_err(|_| ())?;
        if let Some(event) = peer.with_next_event(|event| event).map_err(|_| ())? {
            return Ok(event);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn next_content(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<PeerRequestEventV1, ()> {
    // The core may invalidate prior views before delivering a new snapshot.
    // Only a nonterminal Unlocked observation is compatible with this script;
    // lock/source-loss events cannot be mistaken for successful content output.
    for _ in 0..8 {
        match next_event(peer, began)? {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                state: LifecycleStateV1::Unlocked,
                terminal: false,
                ..
            }) => (),
            event => return Ok(event),
        }
    }
    Err(())
}

fn ack_content(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<(), ()> {
    if peer.acknowledge_terminal(number).map_err(|_| ())? != TerminalRetirementV1::Queued {
        return Err(());
    }
    if !matches!(
        next_content(peer, began)?,
        PeerRequestEventV1::RetirementReceipt {
            disposition: ControlDispositionV1::Applied,
            ..
        }
    ) {
        return Err(());
    }
    Ok(())
}

fn invitation_request(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    command: UntrustedCommandV1<'_>,
) -> Result<(u64, CommandKindV1), ()> {
    let kind = command.kind();
    let GuiCommandQueuedV1::Queued { request_number } =
        peer.queue_command(command).map_err(|_| ())?
    else {
        return Err(());
    };
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::Accepted {
        request_number: actual, command } if actual == request_number && command == kind)
    {
        return Err(());
    }
    Ok((request_number, kind))
}

fn invitation_view(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    number: u64,
    kind: CommandKindV1,
) -> Result<(), ()> {
    // Control and data channels need not deliver Terminal and Ready in one order.
    let (mut terminal, mut ready) = (false, false);
    for _ in 0..2 {
        match next_content(peer, began)? {
            PeerRequestEventV1::Terminal {
                request_number,
                command,
                completion: CompletionV1::Succeeded,
                effect: EffectDispositionV1::NotApplicable,
                refusal: None,
            } if request_number == number && command == kind && !terminal => terminal = true,
            PeerRequestEventV1::View(PeerViewEventV1::Ready {
                request_number,
                kind: ViewKindV1::ContactInvitation,
            }) if request_number == number && !ready => ready = true,
            _ => return Err(()),
        }
    }
    if !terminal
        || !ready
        || peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued
        || !matches!(next_content(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Available {
            request_number, kind: ViewKindV1::ContactInvitation }) if request_number == number)
    {
        return Err(());
    }
    Ok(())
}

struct InvitationChunk {
    reference: Name,
    total: usize,
    complete: bool,
    bytes: Zeroizing<Vec<u8>>,
}

fn invitation_chunk(
    peer: &mut LinuxGuiPeerV1,
    number: u64,
    offset: usize,
) -> Result<InvitationChunk, ()> {
    peer.with_peer_view(number, |view| {
        let UntrustedViewV1::ContactInvitation {
            invitation,
            offset: actual,
            total_bytes,
            bytes,
            complete,
        } = view
        else {
            return Err(());
        };
        let total = usize::try_from(*total_bytes).map_err(|_| ())?;
        let end = offset.checked_add(bytes.len()).ok_or(())?;
        if invitation.kind() != ReferenceKindV1::ContactInvitation
            || usize::try_from(*actual).map_err(|_| ())? != offset
            || total == 0
            || total > MAX_CONTACT_INVITATION_FILE_BYTES_V1
            || bytes.is_empty()
            || bytes.len() > MAX_CONTACT_INVITATION_CHUNK_BYTES_V1
            || end > total
            || *complete != (end == total)
        {
            return Err(());
        }
        Ok(InvitationChunk {
            reference: Name::capture(invitation),
            total,
            complete: *complete,
            bytes: Zeroizing::new(bytes.to_vec()),
        })
    })
    .map_err(|_| ())?
    .ok_or(())?
}

fn inspect_invitation(bytes: &[u8], direction: ContactInvitationDirectionV1) -> Result<(), ()> {
    if bytes.len() < 20 || &bytes[..12] != b"WBG-INVITE\0\x01" {
        return Err(());
    }
    let invite_len = usize::try_from(u32::from_be_bytes(
        bytes[12..16].try_into().map_err(|_| ())?,
    ))
    .map_err(|_| ())?;
    let history_len = usize::try_from(u32::from_be_bytes(
        bytes[16..20].try_into().map_err(|_| ())?,
    ))
    .map_err(|_| ())?;
    let split = 20usize.checked_add(invite_len).ok_or(())?;
    if invite_len == 0 || history_len == 0 || split.checked_add(history_len) != Some(bytes.len()) {
        return Err(());
    }
    let candidate = ClientContactCandidateV1::from_canonical(&bytes[20..split], &bytes[split..])
        .map_err(|_| ())?;
    let signed = decode_canonical_contact_invite_v1(&bytes[20..split], 512)
        .map_err(|_| ())?
        .to_invite();
    signed.check_signature().map_err(|_| ())?;
    let mut expected = Vec::new();
    std::fs::File::open("/native-invitation-root")
        .map_err(|_| ())?
        .take(33)
        .read_to_end(&mut expected)
        .map_err(|_| ())?;
    if expected.len() != 32 || candidate.identity_root().to_bytes().as_slice() != expected {
        return Err(());
    }
    let native_direction = match direction {
        ContactInvitationDirectionV1::Offer => InviteDirectionV1::Offer,
        ContactInvitationDirectionV1::Response => InviteDirectionV1::Response,
    };
    let opposite = match native_direction {
        InviteDirectionV1::Offer => InviteDirectionV1::Response,
        InviteDirectionV1::Response => InviteDirectionV1::Offer,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs()
        / 300;
    candidate
        .check_context(native_direction, now)
        .map_err(|_| ())?;
    if candidate.check_context(opposite, now).is_ok()
        || candidate
            .check_context(native_direction, signed.expiry_bucket())
            .is_ok()
    {
        return Err(());
    }
    Ok(())
}

fn stale_invitation(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    command: UntrustedCommandV1<'_>,
) -> Result<(), ()> {
    let kind = command.kind();
    let GuiCommandQueuedV1::Queued { request_number } =
        peer.queue_command(command).map_err(|_| ())?
    else {
        return Err(());
    };
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::Rejected {
        request_number: actual, command, refusal: RefusalV1::Stale } if actual == request_number && command == kind)
    {
        return Err(());
    }
    Ok(())
}

fn invitation_unexpected() -> Result<(), ()> {
    std::fs::write("/native-peer-step", b"invitation-unexpected-output\n").map_err(|_| ())?;
    Err(())
}

fn invitation_closed(peer: &mut LinuxGuiPeerV1, number: u64, refused: bool) -> Result<(), ()> {
    let mut exposed = false;
    let available = peer.with_peer_view(number, |_| {
        exposed = true;
    });
    if exposed || available.is_ok() {
        return invitation_unexpected();
    }
    // The only conclusive-marker publication point is after checked closure.
    let marker: &[u8] = if refused {
        b"invitation-refused\n"
    } else {
        b"invitation-retired\n"
    };
    std::fs::write("/native-peer-step", marker).map_err(|_| ())?;
    Err(())
}

fn invitation_event(event: PeerRequestEventV1, number: u64, refused: &mut bool) -> Result<(), ()> {
    match event {
        PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => Ok(()),
        PeerRequestEventV1::Terminal {
            request_number,
            command: CommandKindV1::IssueContactInvitation,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::NotApplicable,
            refusal: Some(_),
        } if request_number == number && !*refused => {
            *refused = true;
            Ok(())
        }
        _ => Err(()),
    }
}

#[cfg(test)]
#[test]
fn invitation_refusal_then_staged_view_cannot_finish_quiet_sweep() {
    for view in [
        PeerViewEventV1::Ready {
            request_number: 6,
            kind: ViewKindV1::ContactInvitation,
        },
        PeerViewEventV1::Available {
            request_number: 6,
            kind: ViewKindV1::ContactInvitation,
        },
    ] {
        let mut refused = false;
        let events = [
            PeerRequestEventV1::Terminal {
                request_number: 6,
                command: CommandKindV1::IssueContactInvitation,
                completion: CompletionV1::Refused,
                effect: EffectDispositionV1::NotApplicable,
                refusal: Some(RefusalV1::Unavailable),
            },
            PeerRequestEventV1::View(view),
        ];
        let sweep = events
            .into_iter()
            .try_for_each(|event| invitation_event(event, 6, &mut refused));
        assert!(refused);
        assert!(sweep.is_err());
    }
}

fn invitation_public_quiet(
    peer: &mut LinuxGuiPeerV1,
    number: u64,
    refused: &mut bool,
) -> Result<(), ()> {
    // Drain current public events and views before another poll. This does not
    // assert that the underlying encrypted transport queue is empty.
    for _ in 0..64 {
        match peer.with_next_event(|event| event) {
            Ok(Some(event)) => {
                invitation_event(event, number, refused).or_else(|()| invitation_unexpected())?;
                continue;
            }
            Ok(None) => (),
            Err(_) => return invitation_closed(peer, number, *refused),
        }
        let mut exposed = false;
        let view = peer.with_peer_view(number, |_| {
            exposed = true;
        });
        if exposed || matches!(view, Ok(Some(()))) {
            return invitation_unexpected();
        }
        if view.is_err() {
            return invitation_closed(peer, number, *refused);
        }
        // The checked view fence may stage another event. Drain that too.
        match peer.with_next_event(|event| event) {
            Ok(Some(event)) => {
                invitation_event(event, number, refused).or_else(|()| invitation_unexpected())?;
            }
            Ok(None) => return Ok(()),
            Err(_) => return invitation_closed(peer, number, *refused),
        }
    }
    invitation_unexpected()
}

fn invitation_loss(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<(), ()> {
    std::fs::write("/native-peer-step", b"invitation-pending\n").map_err(|_| ())?;
    let mut refused = false;
    loop {
        if began.elapsed() >= SCRIPT_LIMIT {
            return Err(());
        }
        invitation_public_quiet(peer, number, &mut refused)?;
        if peer.poll_once().is_err() {
            return invitation_closed(peer, number, refused);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn invitation_file(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    mut number: u64,
    mut kind: CommandKindV1,
) -> Result<(Name, Zeroizing<Vec<u8>>), ()> {
    let mut result = Zeroizing::new(Vec::new());
    let mut reference: Option<Name> = None;
    let mut total = None;
    loop {
        invitation_view(peer, began, number, kind)?;
        let chunk = invitation_chunk(peer, number, result.len())?;
        if total.is_some_and(|value| value != chunk.total)
            || reference
                .as_ref()
                .is_some_and(|value| value.bytes != chunk.reference.bytes)
        {
            return Err(());
        }
        total = Some(chunk.total);
        result
            .try_reserve_exact(chunk.bytes.len())
            .map_err(|_| ())?;
        result.extend_from_slice(&chunk.bytes);
        reference = Some(chunk.reference);
        ack_content(peer, began, number)?;
        if chunk.complete {
            break;
        }
        let next = invitation_request(
            peer,
            began,
            UntrustedCommandV1::ReadContactInvitation {
                invitation: reference.as_ref().ok_or(())?.reference()?,
                offset: u32::try_from(result.len()).map_err(|_| ())?,
            },
        )?;
        (number, kind) = next;
    }
    Ok((reference.ok_or(())?, result))
}

fn invitation(peer: &mut LinuxGuiPeerV1, began: Instant, case: &str) -> Result<(), ()> {
    let direction = if case.ends_with("-response") {
        ContactInvitationDirectionV1::Response
    } else {
        ContactInvitationDirectionV1::Offer
    };
    let (number, kind) = invitation_request(
        peer,
        began,
        UntrustedCommandV1::IssueContactInvitation { direction },
    )?;
    if case.ends_with("-cancel") || case.ends_with("-source") {
        return invitation_loss(peer, began, number);
    }
    let (reference, result) = invitation_file(peer, began, number, kind)?;
    inspect_invitation(&result, direction)?;
    // Exercise an actual Read even when the issued file fits in its first chunk.
    let (number, kind) = invitation_request(
        peer,
        began,
        UntrustedCommandV1::ReadContactInvitation {
            invitation: reference.reference()?,
            offset: 0,
        },
    )?;
    let (read_reference, read_bytes) = invitation_file(peer, began, number, kind)?;
    if read_reference.bytes != reference.bytes || *read_bytes != *result {
        return Err(());
    }
    inspect_invitation(&read_bytes, direction)?;
    drop((read_reference, read_bytes, result));
    let (number, kind) = invitation_request(
        peer,
        began,
        UntrustedCommandV1::ReleaseContactInvitation {
            invitation: reference.reference()?,
        },
    )?;
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::Terminal { request_number, command,
        completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, refusal: None }
        if request_number == number && command == kind)
        || peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::NoView
        || peer
            .with_peer_view(number, |_| ())
            .map_err(|_| ())?
            .is_some()
    {
        return Err(());
    }
    ack_content(peer, began, number)?;
    stale_invitation(
        peer,
        began,
        UntrustedCommandV1::ReadContactInvitation {
            invitation: reference.reference()?,
            offset: 0,
        },
    )?;
    stale_invitation(
        peer,
        began,
        UntrustedCommandV1::ReleaseContactInvitation {
            invitation: reference.reference()?,
        },
    )?;
    complete(peer, began)
}

fn view(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    number: u64,
    command: UntrustedCommandV1<'_>,
    kind: ViewKindV1,
) -> Result<(), ()> {
    if !(6..=20).contains(&number) {
        return Err(());
    }
    std::fs::write("/native-peer-step", format!("content-request-{number}\n")).map_err(|_| ())?;
    let expected = command.kind();
    if peer.queue_command(command).map_err(|_| ())?
        != (GuiCommandQueuedV1::Queued {
            request_number: number,
        })
    {
        return Err(());
    }
    std::fs::write("/native-peer-phase", b"content-await-accepted").map_err(|_| ())?;
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::Accepted { request_number, command }
        if request_number == number && command == expected)
    {
        return Err(());
    }
    std::fs::write("/native-peer-phase", b"content-await-terminal").map_err(|_| ())?;
    let terminal = next_content(peer, began).map_err(|()| {
        let _ = std::fs::write("/native-peer-phase", b"content-closed");
    })?;
    if !matches!(terminal, PeerRequestEventV1::Terminal { request_number, command,
        completion: CompletionV1::Succeeded, effect: EffectDispositionV1::NotApplicable, refusal: None }
        if request_number == number && command == expected)
    {
        let phase: &[u8] = match terminal {
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated { .. }) => b"content-invalidated",
            PeerRequestEventV1::View(PeerViewEventV1::Ready { .. }) => b"content-ready-first",
            PeerRequestEventV1::Terminal {
                refusal: Some(RefusalV1::Stale),
                ..
            } => b"content-stale",
            PeerRequestEventV1::Terminal {
                refusal: Some(RefusalV1::Expired),
                ..
            } => b"content-expired",
            PeerRequestEventV1::Terminal {
                refusal: Some(RefusalV1::Unavailable),
                ..
            } => b"content-unavailable",
            PeerRequestEventV1::Terminal { .. } => b"content-terminal-shape",
            _ => b"content-other-event",
        };
        std::fs::write("/native-peer-phase", phase).map_err(|_| ())?;
        return Err(());
    }
    std::fs::write("/native-peer-phase", b"content-await-ready").map_err(|_| ())?;
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Ready { request_number, kind: actual })
        if request_number == number && actual == kind)
    {
        return Err(());
    }
    std::fs::write("/native-peer-phase", b"content-await-delivery").map_err(|_| ())?;
    if peer.consume_view(number).map_err(|_| ())? != ViewControlResultV1::Queued {
        return Err(());
    }
    if !matches!(next_content(peer, began)?, PeerRequestEventV1::View(PeerViewEventV1::Available { request_number, kind: actual })
        if request_number == number && actual == kind)
    {
        return Err(());
    }
    std::fs::write("/native-peer-phase", b"content-borrow").map_err(|_| ())?;
    Ok(())
}

struct Catalogue {
    entries: Vec<(Name, [u8; 32])>,
    cursor: Option<Name>,
}

fn catalogue(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    number: u64,
    cursor: Option<&Name>,
) -> Result<Catalogue, ()> {
    std::fs::write("/native-peer-phase", b"content-catalogue").map_err(|_| ())?;
    view(
        peer,
        began,
        number,
        UntrustedCommandV1::ListConversations {
            count: 1,
            cursor: cursor.map(Name::reference).transpose()?,
        },
        ViewKindV1::ConversationList,
    )?;
    let result = peer
        .with_peer_view(number, |payload| {
            let UntrustedViewV1::ConversationList { entries, cursor } = payload else {
                return Err(());
            };
            if entries.len() > 1 {
                return Err(());
            }
            let mut result = Catalogue {
                entries: Vec::new(),
                cursor: cursor.as_ref().map(Name::capture),
            };
            if let Some(entry) = entries.get(0) {
                if entry.ordinal != 1 {
                    return Err(());
                }
                result
                    .entries
                    .push((Name::capture(&entry.conversation), *entry.peer_identity));
            }
            Ok(result)
        })
        .map_err(|_| ())?
        .ok_or(())??;
    ack_content(peer, began, number)?;
    Ok(result)
}

fn messages(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    number: u64,
    conversation: &Name,
    cursor: Option<&Name>,
) -> Result<(u8, Option<Name>), ()> {
    std::fs::write("/native-peer-phase", b"content-message").map_err(|_| ())?;
    view(
        peer,
        began,
        number,
        UntrustedCommandV1::ReadPage {
            count: 1,
            conversation: conversation.reference()?,
            cursor: cursor.map(Name::reference).transpose()?,
        },
        ViewKindV1::MessagePage,
    )?;
    peer.with_peer_view(number, |payload| {
        let UntrustedViewV1::MessagePage {
            conversation: target,
            items,
            cursor,
        } = payload
        else {
            return Err(());
        };
        if target.opaque() != &*conversation.bytes || items.len() > 1 {
            return Err(());
        }
        let mut seen = 0;
        if let Some(item) = items.get(0) {
            if item.ordinal != 1
                || item.author != AuthorV1::SelfAuthored
                || item.owned_event.is_some()
            {
                return Err(());
            }
            seen = match item.body {
                "public supervised content first" => 1,
                "public supervised content second" => 2,
                _ => return Err(()),
            };
        }
        Ok((seen, cursor.as_ref().map(Name::capture)))
    })
    .map_err(|_| ())?
    .ok_or(())?
}

fn release(peer: &mut LinuxGuiPeerV1, began: Instant, name: &Name) -> Result<(), ()> {
    std::fs::write("/native-peer-phase", b"content-release").map_err(|_| ())?;
    if peer.release_resource(&name.reference()?).map_err(|_| ())? != ProtocolQueueResultV1::Queued {
        return Err(());
    }
    // An exact resource release also invalidates attachment-wide views. Require
    // both results of this control before issuing another release; this is not
    // permission to ignore lifecycle loss during a read or content delivery.
    let mut receipt = false;
    let mut invalidated = false;
    for _ in 0..2 {
        match next_event(peer, began)? {
            PeerRequestEventV1::ResourceReleaseReceipt {
                resource_kind,
                disposition: ControlDispositionV1::Applied,
                ..
            } if resource_kind == name.kind && !receipt => receipt = true,
            PeerRequestEventV1::View(PeerViewEventV1::Invalidated {
                state: LifecycleStateV1::Unavailable,
                terminal: false,
                ..
            }) if !invalidated => invalidated = true,
            _ => return Err(()),
        }
    }
    if receipt && invalidated {
        Ok(())
    } else {
        Err(())
    }
}

fn loss(peer: &mut LinuxGuiPeerV1, began: Instant, number: u64) -> Result<(), ()> {
    std::fs::write("/native-peer-step", b"content-held\n").map_err(|_| ())?;
    loop {
        if began.elapsed() >= SCRIPT_LIMIT {
            return Err(());
        }
        if peer.poll_once().is_err() {
            let mut borrowed = false;
            let result = peer.with_peer_view(number, |_| {
                borrowed = true;
            });
            if result.is_ok() || borrowed {
                return Err(());
            }
            std::fs::write("/native-peer-step", b"content-retired\n").map_err(|_| ())?;
            return Err(()); // Parent separately requires actual loss and terminal cleanup.
        }
        let _ = peer.with_next_event(|_| ()).map_err(|_| ())?;
        std::thread::sleep(Duration::from_millis(1));
    }
}

pub(super) fn run(peer: &mut LinuxGuiPeerV1, began: Instant, case: &str) -> Result<(), ()> {
    wait_release(peer, began)?;
    if case.starts_with("native-unlock-content-invitation-") {
        return invitation(peer, began, case);
    }
    if case == "native-unlock-content-journal" {
        return journal(peer, began);
    }
    let mut number = 6;
    let page = catalogue(peer, began, number, None)?;
    if matches!(
        case,
        "native-unlock-content-lock" | "native-unlock-content-source"
    ) {
        let conversation = &page.entries.first().ok_or(())?.0;
        number += 1;
        let (seen, cursor) = messages(peer, began, number, conversation, None)?;
        if seen == 0 || cursor.is_none() {
            return Err(());
        }
        return loss(peer, began, number);
    }
    if case == "native-unlock-content-catalogue" {
        return catalogue_chain(peer, began, number, page);
    }
    if page.entries.len() != 1 || page.cursor.is_none() {
        return Err(());
    }
    let conversation = &page.entries[0].0;
    let mut cursor = None;
    let mut total = 0;
    for _ in 0..3 {
        number += 1;
        let (seen, next) = messages(peer, began, number, conversation, cursor.as_ref())?;
        if total & seen != 0 {
            return Err(());
        }
        total |= seen;
        ack_content(peer, began, number)?;
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    if total != 3 || cursor.is_some() {
        return Err(());
    }
    release(peer, began, conversation)?;
    release(peer, began, page.cursor.as_ref().ok_or(())?)?;
    complete(peer, began)
}

fn journal(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<(), ()> {
    // Two actual reads prove normal empty-page disposal and intake reuse.
    // Native custody has no contact-ceremony journal in this exact fixture.
    for number in [6, 7] {
        view(
            peer,
            began,
            number,
            UntrustedCommandV1::ListContactOperations { cursor: None },
            ViewKindV1::ContactOperationList,
        )?;
        let empty = peer
            .with_peer_view(number, |payload| {
                matches!(payload, UntrustedViewV1::ContactOperationList { entries, cursor }
                if entries.is_empty() && cursor.is_none())
            })
            .map_err(|_| ())?
            .ok_or(())?;
        if !empty {
            return Err(());
        }
        ack_content(peer, began, number)?;
    }
    let unknown = [0xd8; 16];
    let command = UntrustedCommandV1::ListContactOperations {
        cursor: Some(UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &unknown).map_err(|_| ())?),
    };
    let kind = command.kind();
    if peer.queue_command(command).map_err(|_| ())?
        != (GuiCommandQueuedV1::Queued { request_number: 8 })
        || !matches!(next_content(peer, began)?, PeerRequestEventV1::Rejected {
            request_number: 8, command, refusal: RefusalV1::Stale,
        } if command == kind)
    {
        return Err(());
    }
    complete(peer, began)
}

fn catalogue_chain(
    peer: &mut LinuxGuiPeerV1,
    began: Instant,
    mut number: u64,
    mut page: Catalogue,
) -> Result<(), ()> {
    let mut conversations = Vec::new();
    for _ in 0..3 {
        conversations.append(&mut page.entries);
        if conversations.len() > 2 {
            return Err(());
        }
        let Some(cursor) = page.cursor.take() else {
            break;
        };
        number += 1;
        page = catalogue(peer, began, number, Some(&cursor))?;
    }
    if page.cursor.is_some()
        || conversations.len() != 2
        || conversations[0].1 == conversations[1].1
        || conversations[0].0.bytes == conversations[1].0.bytes
    {
        return Err(());
    }
    for (conversation, _) in &conversations {
        release(peer, began, conversation)?;
    }
    complete(peer, began)
}

fn complete(peer: &mut LinuxGuiPeerV1, began: Instant) -> Result<(), ()> {
    std::fs::write("/native-peer-step", b"content-complete\n").map_err(|_| ())?;
    loop {
        let _ = next_content(peer, began)?;
    }
}
