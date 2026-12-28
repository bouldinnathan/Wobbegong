//! Single-use DM mailbox acknowledgments on the submitting connection.
use super::*;
use crate::onion::{StorageRequest, build_onion_envelope, build_with_storage};
const MAX_WAITS: usize = 16;
const TRANSIT_WAIT: Duration = Duration::from_millis(1200);
const SENDER_WAIT: Duration = Duration::from_secs(2);
type Proof = [u8; 32];
type Ticket = [u8; 16];

struct PendingReply {
    peer: [u8; 32],
    sender: Option<oneshot::Sender<Proof>>,
}

#[derive(Clone, Default)]
pub(super) struct Pending(Arc<StdMutex<HashMap<Ticket, PendingReply>>>);

pub(super) struct Wait {
    table: Pending,
    ticket: Ticket,
    receiver: oneshot::Receiver<Proof>,
}

impl Drop for Wait {
    fn drop(&mut self) {
        self.table
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.ticket);
    }
}

impl Pending {
    pub(super) fn reserve(&self, request: StorageRequest, peer: [u8; 32]) -> Option<Wait> {
        if request.confirmation.is_some() {
            return None;
        }
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_WAITS || map.contains_key(&request.ticket) {
            return None;
        }
        let (tx, receiver) = oneshot::channel();
        map.insert(
            request.ticket,
            PendingReply {
                peer,
                sender: Some(tx),
            },
        );
        Some(Wait {
            table: self.clone(),
            ticket: request.ticket,
            receiver,
        })
    }

    pub(super) fn resolve(&self, peer: [u8; 32], ticket: Ticket, value: Proof) {
        // Leave the slot reserved until the original waiter's cleanup.
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = map.get_mut(&ticket)
            && slot.peer == peer
            && let Some(tx) = slot.sender.take()
        {
            let _ = tx.send(value);
        }
    }
}

impl Wait {
    async fn response(&mut self, limit: Duration) -> Option<Proof> {
        timeout(limit, &mut self.receiver).await.ok()?.ok()
    }

    pub(super) async fn forward<W: AsyncWrite + Unpin>(
        mut self,
        stream: Arc<Mutex<W>>,
        request: StorageRequest,
        anonymous: bool,
        io: Duration,
    ) -> Result<()> {
        // Leave time for the first router to relay the response. Keep the
        // reservation through the write so the slot limit also bounds tasks.
        let limit = if anonymous {
            TRANSIT_WAIT
        } else {
            Duration::from_millis(900)
        };
        let confirmation = self.response(limit).await;
        reply(&stream, request, confirmation, io).await
    }
}

pub(super) async fn reply<W: AsyncWrite + Unpin>(
    stream: &Arc<Mutex<W>>,
    request: StorageRequest,
    confirmation: Option<Proof>,
    io: Duration,
) -> Result<()> {
    // Only the sender knows which random value means "stored". Always
    // return a full-sized value so an intermediate router sees no status bit.
    let confirmation = match confirmation {
        Some(value) => value,
        None => {
            let mut padding = [0; 32];
            fill_random(&mut padding)?;
            padding
        }
    };
    let response = OverlayPacket::StorageResult {
        ticket: request.ticket,
        confirmation,
    };
    // No address from a report is ever dialed.
    let hop = RouteHop::new("reply", request.reply_pk);
    let env = build_onion_envelope(&[hop], &response.to_bytes()?)?;
    write_envelope_frame_shared(stream, &env, io).await
}

/// A fresh challenge addressed to the signed middle router. A can relay the
/// answer, but cannot read the requested next key or guess the success value.
pub(super) async fn probe(
    state: &NodeState,
    first: &RouteHop,
    middle: &RouteHop,
    entry: &RouteHop,
) -> Result<bool> {
    let key = HopKeyPair::generate()?;
    let mut ticket = [0; 16];
    let mut confirmation = [0; 32];
    fill_random(&mut ticket)?;
    fill_random(&mut confirmation)?;
    let query = OverlayPacket::TransitCheck {
        next_key: entry.hop_pk,
        ticket,
        confirmation,
    };
    let request = StorageRequest {
        ticket,
        reply_pk: key.public_key(),
        confirmation: None,
    };
    let env = build_with_storage(
        &[first.clone(), middle.router_session()],
        None,
        &query.to_bytes()?,
        Some(request),
    )?;
    state.check_router(Some(&middle.hop_pk))?;
    state.check_router(Some(&entry.hop_pk))?;
    let mut stream = state.submission_stream(first).await?;
    state.check_router(Some(&middle.hop_pk))?;
    state.check_router(Some(&entry.hop_pk))?;
    write_envelope_frame(&mut stream, &env, state.io_timeout).await?;
    stream.shutdown().await.map_err(frame_io_error)?;
    let response = read_client_envelope_frame(&mut stream, SENDER_WAIT).await?;
    for hop in [first, middle, entry] {
        state.check_router(Some(&hop.hop_pk))?;
    }
    Ok(check(&response, &key, &ticket, &confirmation))
}

/// Some(true) is a positive acknowledgment, Some(false) an unconfirmed
/// send, and None asks the caller to use the existing fragment transport.
pub(super) async fn send(
    state: &NodeState,
    hops: &[RouteHop],
    route_id: [u8; 16],
    packet: &OverlayPacket,
) -> Result<Option<bool>> {
    if !(2..=4).contains(&hops.len())
        || parse_tunnel_addr(&hops[hops.len() - 1].addr) != Some(hops[hops.len() - 1].hop_pk)
        || !matches!(
            packet,
            OverlayPacket::Message {
                message: AppMessage::DmRatchetFrame { .. },
                ..
            }
        )
    {
        return Ok(None);
    }
    let key = HopKeyPair::generate()?;
    let mut ticket = [0; 16];
    let mut proof = [0; 32];
    fill_random(&mut ticket)?;
    fill_random(&mut proof)?;
    let request = StorageRequest {
        ticket,
        confirmation: Some(proof),
        reply_pk: key.public_key(),
    };
    let env = match build_with_storage(hops, Some(route_id), &packet.to_bytes()?, Some(request)) {
        Ok(env) => env,
        Err(OverlayError::PayloadTooLarge(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    state.check_route(hops, packet)?;
    let mut stream = state.submission_stream(&hops[0]).await?;
    state.check_route(hops, packet)?;
    write_envelope_frame(&mut stream, &env, state.io_timeout).await?;
    // ADB reverse may drop the entire write on a TCP half-close. The
    // length-prefixed frame already tells the router when to reply.
    // Keep the same bounded wait and require the same proof of storage.
    if !state.android_loopback_submission(&hops[0]) {
        stream.shutdown().await.map_err(frame_io_error)?;
    }
    // Old routers ignore the optional request and close without a reply.
    let response = read_client_envelope_frame(&mut stream, SENDER_WAIT).await;
    state.check_route(hops, packet)?;
    Ok(Some(
        response.is_ok_and(|env| check(&env, &key, &ticket, &proof)),
    ))
}

fn check(env: &SealedEnvelope, key: &HopKeyPair, ticket: &Ticket, proof: &[u8; 32]) -> bool {
    let Ok(PeelOutcome::DeliverLocal {
        route_id: None,
        payload,
    }) = peel_onion_layer(key.secret_bytes(), env)
    else {
        return false;
    };
    matches!(OverlayPacket::from_bytes(&payload),
        Ok(OverlayPacket::StorageResult {ticket:echo,confirmation:value})
        if echo == *ticket && bool::from(value.ct_eq(proof)))
}

#[cfg(test)]
#[tokio::test]
async fn only_the_expected_peer_and_attempt_can_confirm_storage() {
    let key = HopKeyPair::generate().unwrap();
    let request = StorageRequest {
        ticket: [1; 16],
        confirmation: None,
        reply_pk: key.public_key(),
    };
    let pending = Pending::default();
    let mut wait = pending.reserve(request, [2; 32]).unwrap();
    pending.resolve([3; 32], request.ticket, [4; 32]);
    pending.resolve([2; 32], [9; 16], [4; 32]);
    pending.resolve([2; 32], request.ticket, [5; 32]);
    pending.resolve([2; 32], request.ticket, [4; 32]);
    assert!(pending.reserve(request, [2; 32]).is_none());
    assert_eq!(wait.response(TRANSIT_WAIT).await, Some([5; 32]));
    drop(wait);
    let (mut reader, writer) = tokio::io::duplex(8192);
    let writer = Arc::new(Mutex::new(writer));
    for proof in [Some([5; 32]), None] {
        reply(&writer, request, proof, SENDER_WAIT).await.unwrap();
        let env = read_client_envelope_frame(&mut reader, SENDER_WAIT)
            .await
            .unwrap();
        assert_eq!(
            check(&env, &key, &request.ticket, &[5; 32]),
            proof.is_some()
        );
        assert!(!check(&env, &key, &[9; 16], &[5; 32]));
        assert!(!check(&env, &key, &request.ticket, &[4; 32]));
    }
}
