//! Best-effort LAN hints only. Never dial, trust, or save a peer here.
//! A request carries a fresh random challenge and a zero port. A reply
//! echoes it with the router's TCP port. The UDP source supplies the IP.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use crate::LanReplyStatus;
use crate::relay_trust::ROUTER_PORT;

const MAGIC: &[u8; 8] = b"WBGLAN01";
const PORT_AT: usize = MAGIC.len() + 16;
const SIZE: usize = PORT_AT + 2;
const WINDOW: Duration = Duration::from_millis(450);
const MAX_HINTS: usize = 8;
const MAX_REPLIES_PER_SECOND: usize = 16;
const RETRY_DELAY: Duration = Duration::from_secs(15);

// Ask the OS which interface it would use, without sending a packet. A
// wildcard listener may receive broadcasts from several different networks.
fn private_source(target: SocketAddr) -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket.set_broadcast(true).ok()?;
    socket.connect(target).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if ip.is_private() => Some(ip),
        _ => None,
    }
}

fn hint(packet: &[u8], from: SocketAddr, request: &[u8; SIZE]) -> Option<SocketAddr> {
    if packet.len() != SIZE
        || packet[..PORT_AT] != request[..PORT_AT]
        || from.port() != ROUTER_PORT
        || !matches!(from.ip(), IpAddr::V4(ip) if ip.is_private())
    {
        return None;
    }
    let port = u16::from_be_bytes([packet[PORT_AT], packet[PORT_AT + 1]]);
    (port != 0).then(|| SocketAddr::new(from.ip(), port))
}

pub(crate) async fn discover() -> Vec<String> {
    let destination = SocketAddr::from((Ipv4Addr::BROADCAST, ROUTER_PORT));
    let Some(local) = private_source(destination) else {
        return Vec::new();
    };
    let Ok(socket) = UdpSocket::bind((local, 0)).await else {
        return Vec::new();
    };
    let mut request = [0; SIZE];
    request[..MAGIC.len()].copy_from_slice(MAGIC);
    let deadline = Instant::now() + WINDOW;
    if getrandom::getrandom(&mut request[MAGIC.len()..PORT_AT]).is_err()
        || socket.set_broadcast(true).is_err()
        || socket.set_ttl(1).is_err()
        || !matches!(
            timeout_at(deadline, socket.send_to(&request, destination)).await,
            Ok(Ok(SIZE))
        )
    {
        return Vec::new();
    }

    let mut hints = Vec::new();
    // Read one extra byte so oversized frames cannot pass by truncation.
    let mut packet = [0; SIZE + 1];
    for _ in 0..64 {
        let Ok(Ok((len, from))) = timeout_at(deadline, socket.recv_from(&mut packet)).await else {
            break;
        };
        if let Some(endpoint) = hint(&packet[..len], from, &request)
            && private_source(from) == Some(local)
            && !hints.contains(&endpoint)
        {
            hints.push(endpoint);
            if hints.len() == MAX_HINTS {
                break;
            }
        }
    }
    hints.into_iter().map(|addr| addr.to_string()).collect()
}

fn is_query(packet: &[u8], from: SocketAddr) -> bool {
    packet.len() == SIZE
        && packet.starts_with(MAGIC)
        && packet[PORT_AT..] == [0, 0]
        && from.port() >= 1024
        && matches!(from.ip(), IpAddr::V4(ip) if ip.is_private())
}

pub(crate) async fn respond(
    listen: SocketAddr,
    router_node: &wbg_overlay::OverlayNode,
    status: &watch::Sender<LanReplyStatus>,
) {
    let router = match listen {
        SocketAddr::V4(addr) if addr.ip().is_private() && addr.port() != 0 => addr,
        _ => {
            status.send_replace(LanReplyStatus::Unsupported);
            return;
        }
    };
    // Drop a failed socket before waiting. The daemon cancels both the
    // receive loop and the retry delay on shutdown.
    loop {
        let state = match serve(router, router_node, status).await {
            Err(err) if err.kind() == io::ErrorKind::AddrInUse => LanReplyStatus::PortInUse,
            _ => LanReplyStatus::Unavailable,
        };
        status.send_replace(state);
        tokio::time::sleep(RETRY_DELAY).await;
    }
}

async fn serve(
    router: SocketAddrV4,
    router_node: &wbg_overlay::OverlayNode,
    status: &watch::Sender<LanReplyStatus>,
) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, ROUTER_PORT)).await?;
    socket.set_ttl(1)?;
    status.send_replace(LanReplyStatus::Listening);
    let mut packet = [0; SIZE + 1];
    let mut window = Instant::now();
    let mut seen = Vec::with_capacity(MAX_REPLIES_PER_SECOND);
    loop {
        let (len, from) = socket.recv_from(&mut packet).await?;
        if !is_query(&packet[..len], from) || router_node.router_draining() {
            continue;
        }
        if window.elapsed() >= Duration::from_secs(1) {
            window = Instant::now();
            seen.clear();
        }
        if seen.len() == MAX_REPLIES_PER_SECOND || seen.contains(&from.ip()) {
            continue;
        }
        seen.push(from.ip());
        if private_source(from).as_ref() != Some(router.ip()) {
            continue;
        }
        packet[PORT_AT..SIZE].copy_from_slice(&router.port().to_be_bytes());
        let _ = socket.send_to(&packet[..SIZE], from).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestions_require_private_source_exact_size_and_current_challenge() {
        let mut request = [0; SIZE];
        request[..MAGIC.len()].copy_from_slice(MAGIC);
        let from = SocketAddr::from(([192, 168, 1, 7], ROUTER_PORT));
        assert!(is_query(&request, from));
        assert_eq!(hint(&request, from, &request), None);
        let mut reply = request;
        reply[PORT_AT..].copy_from_slice(&21122_u16.to_be_bytes());
        assert!(!is_query(&reply, from));
        assert_eq!(
            hint(&reply, from, &request),
            Some(SocketAddr::new(from.ip(), 21122))
        );
        for ip in [[127, 0, 0, 1], [203, 0, 113, 1], [255, 255, 255, 255]] {
            let other = SocketAddr::from((ip, ROUTER_PORT));
            assert!(!is_query(&request, other));
            assert_eq!(hint(&reply, other, &request), None);
        }
        assert_eq!(hint(&reply[..SIZE - 1], from, &request), None);
        let mut oversized = reply.to_vec();
        oversized.push(1);
        assert_eq!(hint(&oversized, from, &request), None);
        reply[MAGIC.len()] ^= 1;
        assert_eq!(hint(&reply, from, &request), None);
    }
}
