//! App-private native process driven by the Android Activity over inherited pipes.

#![forbid(unsafe_code)]

use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use wbg_daemon::{DaemonConfig, DaemonHandle};
use zeroize::Zeroizing;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    if start().await.is_ok() {
        ExitCode::SUCCESS
    } else {
        eprintln!("Wobbegong Android engine could not run.");
        ExitCode::FAILURE
    }
}

// The Android parent alone owns the socket bound to the approved Network.
// After the profile lease, pin and consent checks, give it one numeric
// endpoint. Exchange two framed requests over inherited pipes, then return
// the result on stdout. No listener, default route or DNS fallback.
async fn mailbox_pipe(
    addr: SocketAddr,
) -> io::Result<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    use tokio::io::AsyncWriteExt;

    let mut output = tokio::io::stdout();
    output.write_all(b"WMB1").await?;
    match addr.ip().to_canonical() {
        IpAddr::V4(ip) => {
            output.write_u8(4).await?;
            output.write_all(&ip.octets()).await?;
        }
        IpAddr::V6(ip) => {
            output.write_u8(6).await?;
            output.write_all(&ip.octets()).await?;
        }
    }
    output.write_u16(addr.port()).await?;
    output.flush().await?;
    Ok(tokio::io::join(tokio::io::stdin(), output))
}

async fn start() -> Result<(), ()> {
    let mut args = std::env::args_os().skip(1);
    let path = args.next().map(PathBuf::from).ok_or(())?;
    let mode = args.next();
    if !path.is_absolute() || args.next().is_some() {
        return Err(());
    }
    // Short-lived workers use a separate entry point. They never create
    // a profile, listen for IPC, start a WebView or acknowledge queued mail.
    if let Some(mode) = mode {
        match mode.to_str() {
            Some("--mailbox-target") => {
                let id = wbg_daemon::mobile_mailbox_target(&path).map_err(|_| ())?;
                println!("{id}");
            }
            Some(action @ ("--mailbox-pipe" | "--mailbox-copy-pipe")) => {
                let mut input = Zeroizing::new([0u8; 65]);
                io::stdin().read_exact(input.as_mut()).map_err(|_| ())?;
                if input[64] != b'\n'
                    || !input[..64]
                        .iter()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return Err(());
                }
                let target = std::str::from_utf8(&input[..64]).map_err(|_| ())?;
                use wbg_daemon::MobileMailboxResult;
                let result = if action == "--mailbox-copy-pipe" {
                    wbg_daemon::copy_mobile_mailbox(&path, target, mailbox_pipe).await
                } else {
                    wbg_daemon::check_mobile_mailbox(&path, target, mailbox_pipe)
                        .await
                        .map(|waiting| {
                            if waiting {
                                MobileMailboxResult::Waiting
                            } else {
                                MobileMailboxResult::Empty
                            }
                        })
                }
                .map_err(|_| ())?;
                println!(
                    "{}",
                    match result {
                        MobileMailboxResult::Empty => "empty",
                        MobileMailboxResult::Waiting => "waiting",
                        MobileMailboxResult::Copied => "copied",
                    }
                );
            }
            _ => return Err(()),
        }
        return Ok(());
    }

    let mut line = Zeroizing::new([0_u8; 65]);
    io::stdin().read_exact(line.as_mut()).map_err(|_| ())?;
    if line[64] != b'\n' || !line[..64].iter().all(u8::is_ascii_hexdigit) {
        return Err(());
    }
    let token = Zeroizing::new(std::str::from_utf8(&line[..64]).map_err(|_| ())?.to_owned());
    drop(line);

    let mut config = DaemonConfig::new(path);
    config.mobile_media_controls = true;
    config.reconnect_saved_relays = true;
    // The daemon applies the opt-in only when loading Router only for this vault.
    // Other modes keep the Android engine's loopback transport restriction.
    config.allow_pinned_relays_in_router_only = true;
    let mut daemon = DaemonHandle::spawn(config).await.map_err(|_| ())?;
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let ui = match daemon.spawn_private_ui_gateway(address, token).await {
        Ok(ui) => ui,
        Err(_) => {
            daemon.shutdown().await;
            return Err(());
        }
    };
    println!("http://{ui}/");

    // Only the native activity can grant this short-lived allowance. An old
    // wrapper that never sends observations leaves optional traffic paused.
    let daemon = tokio::task::spawn_blocking(move || {
        let mut input = io::stdin().lock();
        let mut signal = [0_u8];
        while input.read_exact(&mut signal).is_ok() {
            match signal[0] {
                b'0' => daemon.update_mobile_conditions(false),
                b'1' => daemon.update_mobile_conditions(true),
                _ => break,
            }
        }
        daemon.update_mobile_conditions(false);
        daemon
    })
    .await
    .map_err(|_| ())?;
    daemon.shutdown().await;
    Ok(())
}
